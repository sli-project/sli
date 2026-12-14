using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
using Sli.Server.Tests.Domains;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Agents;

internal static class WorkstationAppControlFixture
{
    private sealed class Journal : WorkstationAppControl.IJournal
    {
        internal bool Enabled;
        internal string Owner = "ok";
        internal int Writes;
        public WorkstationAppControl.Check Inspect(WorkstationAppControl.Log log) => new(Enabled, Owner, log.Ids);
        public void Change(WorkstationAppControl.Log log, bool expected, bool enabled)
        {
            if (Enabled != expected || log.Key != "integrity") throw new InvalidDataException();
            Writes++;
            Enabled = enabled;
        }
        public IEnumerable<WorkstationAppControl.Entry> Read(WorkstationAppControl.Log log, int[] ids, DateTimeOffset start, DateTimeOffset end)
        {
            Guid activity = Guid.NewGuid();
            return ids.Select((id, index) => new WorkstationAppControl.Entry(log.Channel, log.Provider, id, index + 1, end, activity));
        }
    }

    internal static async Task VerifyAsync(NpgsqlConnection db, SqlPostgresFixture fixture, Guid id, Guid host, ECDsa key,
        long revision, Func<bool, int, Task<JsonObject>> checkIn, Func<JsonObject, bool, HttpStatusCode, Task<JsonObject>> send, CancellationToken ct)
    {
        var journal = new Journal();
        int skew = -60;
        Task<JsonObject> Poll(bool capable) => checkIn(capable, skew);
        var audit = new AgentControlAudit();
        JsonObject Request(string action) => new()
        {
            ["agent_id"] = id.ToString("D"), ["expected_revision"] = revision,
            ["app_control"] = "integrity", ["action"] = action,
        };
        Task<JsonObject> Status() => send(Request("inspect"), false, HttpStatusCode.OK);
        async Task Apply(string action)
        {
            var input = Request(action);
            var plan = await send(input, false, HttpStatusCode.OK);
            Assert.True(plan["can_apply"]!.GetValue<bool>(), plan.ToJsonString());
            input["plan_sha256"] = new string('0', 64);
            await send(input, true, HttpStatusCode.Conflict);
            input["plan_sha256"] = plan["plan_sha256"]!.DeepClone();
            await send(input, true, HttpStatusCode.OK);
            await send(input, true, HttpStatusCode.Conflict);
        }
        async Task Receive(JsonObject packet)
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            using var doc = JsonDocument.Parse(packet.ToJsonString());
            var wire = Assert.IsType<JsonObject>(AgentClientJson.FromElement(doc.RootElement));
            await WorkstationAppControlService.ReceiveAsync(db, tx, id, wire, key, audit, ct);
            await tx.CommitAsync(ct);
        }
        async Task<JsonObject> Packet(string command)
        {
            var request = Assert.IsType<JsonObject>((await Poll(true))[WorkstationAppControl.Request]);
            Assert.Equal(command, request["command"]!.ToString());
            return Assert.IsType<JsonObject>(WorkstationAppControl.Collect(request, id.ToString(), host.ToString(), revision,
                Iso8601.ParseUtc(request["client_at"]!.ToString()), DateTimeOffset.UtcNow.AddSeconds(skew),
                WorkstationPolicy.Parse(new JsonObject()), new EcdsaPacketSigner(key),
                journal, new PhysicalDurableFiles(), Path.Combine(fixture.Pg.Root, "app-control")));
        }

        Assert.Equal("upgrade", (await Status())["state"]!.ToString());
        Assert.Null((await Poll(true))[WorkstationAppControl.Request]);
        Assert.Equal("off", (await Status())["state"]!.ToString());
        Assert.False((await send(Request("subscribe"), false, HttpStatusCode.OK))["can_apply"]!.GetValue<bool>());
        var invalid = Request("enable");
        invalid["policy"] = "forbidden";
        await send(invalid, false, HttpStatusCode.BadRequest);
        invalid = Request("probe");
        invalid["expected_revision"] = revision + 1;
        await send(invalid, false, HttpStatusCode.Conflict);

        await Apply("probe");
        var stale = await Packet("probe");
        Assert.Null((await Poll(false))[WorkstationAppControl.Request]);
        await Assert.ThrowsAsync<AgentControlException>(() => Receive(stale));
        Assert.Null((await Poll(true))[WorkstationAppControl.Request]);
        await Apply("probe");
        await Receive(await Packet("probe"));
        Assert.Equal(0, journal.Writes);
        var before = await Status();
        Assert.True(before["can_enable"]!.GetValue<bool>());
        Assert.False(before["can_subscribe"]!.GetValue<bool>());
        await Apply("enable");
        journal.Owner = "managed_by_gpo";
        await Receive(await Packet("enable"));
        Assert.False((await Status())["can_enable"]!.GetValue<bool>());
        Assert.Equal(0, journal.Writes);
        journal.Owner = "ok";
        await Apply("probe");
        await Receive(await Packet("probe"));
        await Apply("enable");
        await Receive(await Packet("enable"));
        Assert.Equal(1, journal.Writes);
        var enabled = await Status();
        Assert.True(enabled["can_subscribe"]!.GetValue<bool>());
        Assert.True(enabled["can_restore"]!.GetValue<bool>());
        await Apply("subscribe");
        var batch = await Packet("read");
        foreach (var name in new[] { "source_id", "challenge", "provider", "record", "extra", "id", "activity" })
        {
            var tampered = batch.DeepClone().AsObject();
            var report = tampered[WorkstationAppControl.Report]!;
            var row = report["observation"]!["events"]![0]!;
            if (name is "source_id" or "challenge") report["request"]![name] = Guid.NewGuid().ToString();
            else if (name == "provider") report["observation"]![name] = "foreign";
            else if (name == "id") row[name] = 8023;
            else row[name] = "forbidden";
            tampered["signature"] = Convert.ToBase64String(new EcdsaPacketSigner(key).Sign(CanonicalJson.ToBytes(report)));
            await Assert.ThrowsAsync<AgentControlException>(() => Receive(tampered));
        }
        var unsigned = batch.DeepClone().AsObject();
        unsigned[WorkstationAppControl.Report]!["observation"]!["events"]![0]!["record"] = "88";
        await Assert.ThrowsAsync<AgentControlException>(() => Receive(unsigned));
        await Receive(batch);
        await Assert.ThrowsAsync<AgentControlException>(() => Receive(batch));
        Assert.Null((await Poll(true))[WorkstationAppControl.Request]);
        var status = await Status();
        Assert.False(status["can_restore"]!.GetValue<bool>());
        Assert.InRange(status["observation"]!["clock_difference_seconds"]!.GetValue<int>(), -90, -59);
        Assert.Equal(new[] { 3076, 3077, 3089 }, status["observation"]!["events"]!.AsArray().Select(item => item!["id"]!.GetValue<int>()));
        Assert.DoesNotContain("challenge", status.ToJsonString());
        Assert.DoesNotContain(host.ToString(), status.ToJsonString());
        Assert.DoesNotContain("lease", status.ToJsonString());
        Assert.Equal(1, journal.Writes);

        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner,
            "update public.sli_workstation_app_control604 set received_at=now()-interval '25 hours';", ct);
        Assert.Null((await Status())["observation"]);
        await PostCollectionPostgres.Sql(owner, "set role adlog_storage_lifecycle_delete", ct);
        await using (var expire = new NpgsqlCommand("select public.expire_workstation_app_control604()", owner))
            Assert.Equal(1, await expire.ExecuteScalarAsync(ct));
        await PostCollectionPostgres.Sql(owner, "reset role", ct);
        var delayed = await Packet("read");
        await Apply("stop");
        await Assert.ThrowsAsync<AgentControlException>(() => Receive(delayed));
        Assert.Null((await Status())["observation"]);
        Assert.True(journal.Enabled);
        skew = 60;
        await Apply("probe");
        await Receive(await Packet("probe"));
        Assert.InRange((await Status())["observation"]!["clock_difference_seconds"]!.GetValue<int>(), 50, 60);
        await Apply("restore");
        await Receive(await Packet("restore"));
        Assert.False((await Status())["restore_required"]!.GetValue<bool>());
        Assert.False(journal.Enabled);
        Assert.Equal(2, journal.Writes);
    }
}

public sealed class WorkstationAppControlSchemaTests
{
    [Fact]
    public async Task App_control_rollback_preserves_603_and_does_not_expose_expiry_to_application_role()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 602);
        var previous = Path.Combine(PostCollectionPostgres.Repository(), "config", "postgres_migrations", "603_workstation_firewall_audit.sql");
        await fixture.Pg.ApplyFileAsync(previous, null, ct);
        var migration = Path.Combine(PostCollectionPostgres.Repository(), "config", "postgres_migrations", "604_workstation_app_control.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        await using var db = await fixture.Pg.OpenAsync(ct, "adlog_user");
        await using var check = new NpgsqlCommand("""
            select to_regclass('public.sli_workstation_app_control604') is null
                and to_regprocedure('public.workstation_firewall603()') is not null
                and to_regprocedure('public.workstation_journal_scope412(uuid,text,text)') is not null
            """, db);
        Assert.True((bool)(await check.ExecuteScalarAsync(ct))!);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(previous, ".rollback.sql"), null, ct);
        await fixture.Pg.ApplyFileAsync(previous, null, ct);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await using var expiry = new NpgsqlCommand("""
            select has_function_privilege('adlog_user','public.expire_workstation_app_control604()','execute')
            """, db);
        Assert.False((bool)(await expiry.ExecuteScalarAsync(ct))!);
    }
}
