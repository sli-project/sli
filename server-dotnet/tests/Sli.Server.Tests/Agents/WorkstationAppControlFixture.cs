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
    private sealed class Journal(string logKey) : WorkstationAppControl.IJournal
    {
        internal bool Enabled;
        internal string Owner = "ok";
        internal int Writes;
        public bool? Enhanced = true;
        public int SmbVersion = 3;
        public WorkstationAppControl.Check Inspect(WorkstationAppControl.Log log) => new(Enabled, Owner, log.Ids, Enhanced,
            log.Key == WorkstationSmbClient.Key ? SmbVersion : null);
        public void Change(WorkstationAppControl.Log log, bool expected, bool enabled, int? version)
        {
            if (Enabled != expected || log.Key != logKey) throw new InvalidDataException();
            Writes++;
            Enabled = enabled;
        }
        public IEnumerable<WorkstationAppControl.Entry> Read(WorkstationAppControl.Log log, int[] ids, DateTimeOffset start, DateTimeOffset end)
        {
            Guid activity = Guid.NewGuid();
            return ids.Select((id, index) => new WorkstationAppControl.Entry(log.Channel, log.Provider, id, index + 1,
                end, activity, id == 4020 ? "classic_path" : "new_name", SmbVersion, 2));
        }
    }

    internal static async Task VerifyAsync(NpgsqlConnection db, SqlPostgresFixture fixture, Guid id, Guid host, ECDsa key,
        long revision, Func<bool, int, Task<JsonObject>> checkIn, Func<JsonObject, bool, HttpStatusCode, Task<JsonObject>> send,
        CancellationToken ct, bool outlook = false, bool smb = false)
    {
        string logKey = smb ? WorkstationSmbClient.Key : outlook ? WorkstationOutlookNtlm.Key : "integrity";
        var journal = new Journal(logKey);
        int skew = -60;
        Task<JsonObject> Poll(bool capable) => checkIn(capable, skew);
        var audit = new AgentControlAudit();
        JsonObject Request(string action) => new()
        {
            ["agent_id"] = id.ToString("D"), ["expected_revision"] = revision,
            ["app_control"] = logKey, ["action"] = action,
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
            Assert.Equal(logKey, request["log"]!.ToString());
            Assert.Equal(command, request["command"]!.ToString());
            return Assert.IsType<JsonObject>(WorkstationAppControl.Collect(request, id.ToString(), host.ToString(), revision,
                Iso8601.ParseUtc(request["client_at"]!.ToString()), DateTimeOffset.UtcNow.AddSeconds(skew),
                WorkstationPolicy.Parse(AgentModuleAssignmentRules.NormalizeWorkstation(new JsonObject())), new EcdsaPacketSigner(key),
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
        if (outlook)
        {
            journal.Enhanced = false;
            await Apply("probe");
            await Receive(await Packet("probe"));
            var disabled = await Status();
            Assert.Equal("policy_disabled", disabled["observation"]!["status"]!.ToString());
            Assert.False(disabled["can_enable"]!.GetValue<bool>());
            Assert.False(disabled["can_subscribe"]!.GetValue<bool>());
            journal.Enhanced = true;
        }
        await Apply("probe");
        await Receive(await Packet("probe"));
        Assert.Equal(0, journal.Writes);
        var before = await Status();
        Assert.True(before["can_enable"]!.GetValue<bool>(), before.ToJsonString());
        Assert.False(before["can_subscribe"]!.GetValue<bool>());
        if (smb)
        {
            Assert.Equal(3, before["observation"]!["event_version"]!.GetValue<int>());
            await Apply("enable");
            journal.SmbVersion = 4;
            await Receive(await Packet("enable"));
            Assert.Equal("changed", (await Status())["observation"]!["status"]!.ToString());
            Assert.Equal(0, journal.Writes);
            await Apply("probe");
            await Receive(await Packet("probe"));
        }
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
        foreach (var name in new[] { "source_id", "challenge", "provider", "record", "extra", "id", "activity",
            "process_match", "ProcessName", "TargetIP", "enhanced_logging", "event_version", "ServerName", "UserName" })
        {
            var tampered = batch.DeepClone().AsObject();
            var report = tampered[WorkstationAppControl.Report]!;
            var row = report["observation"]!["events"]![0]!;
            if (name is "source_id" or "challenge") report["request"]![name] = Guid.NewGuid().ToString();
            else if (name == "provider") report["observation"]![name] = "foreign";
            else if (name == "id") row[name] = outlook ? 4022 : 8023;
            else if (name == "enhanced_logging") report["observation"]![name] = false;
            else if (name == "event_version") report["observation"]![name] = 8;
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
        Assert.Equal(smb ? new[] { 31017 } : outlook ? new[] { 4020, 4021 } : [3076, 3077, 3089],
            status["observation"]!["events"]!.AsArray().Select(item => item!["id"]!.GetValue<int>()));
        Assert.DoesNotContain("challenge", status.ToJsonString());
        Assert.DoesNotContain(host.ToString(), status.ToJsonString());
        Assert.DoesNotContain("lease", status.ToJsonString());
        Assert.Equal(1, journal.Writes);
        if (smb)
        {
            Assert.Equal(4, status["observation"]!["event_version"]!.GetValue<int>());
            Assert.Equal(["at", "id", "record"], status["observation"]!["events"]![0]!.AsObject().Select(x => x.Key).Order());
        }
        if (outlook || smb)
        {
            if (outlook) Assert.Equal("classic_path", status["observation"]!["events"]![0]!["process_match"]!.ToString());
            Assert.DoesNotContain("activity", status.ToJsonString());
            Assert.Null((await Poll(false))[WorkstationAppControl.Request]);
            var downgraded = await Status();
            Assert.Equal("upgrade", downgraded["state"]!.ToString());
            Assert.Null(downgraded["observation"]);
            Assert.False(downgraded["subscribed"]!.GetValue<bool>());
            Assert.True(downgraded["restore_required"]!.GetValue<bool>());
            Assert.Null((await Poll(true))[WorkstationAppControl.Request]);
            await Apply("probe");
            await Receive(await Packet("probe"));
            await Apply("subscribe");
            await Receive(await Packet("read"));
        }

        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using (var age = new NpgsqlCommand(
            "update public.sli_workstation_app_control604 set received_at=now()-interval '25 hours' where log_key=@log", owner))
        {
            age.Parameters.AddWithValue("log", logKey);
            await age.ExecuteNonQueryAsync(ct);
        }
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
    public async Task Outlook_rollback_restores_the_original_604_check_then_allows_604_rollback_and_reapplication()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 604);
        string folder = Path.Combine(PostCollectionPostgres.Repository(), "config", "postgres_migrations");
        string app = Path.Combine(folder, "604_workstation_app_control.sql");
        string outlook = Path.Combine(folder, "605_workstation_outlook_ntlm.sql");
        await fixture.Pg.ApplyFileAsync(outlook, null, ct);
        string rollback = Path.ChangeExtension(outlook, ".rollback.sql");
        // Exercise the guard on exactly 605, independently of later migrations.
        await using (var seed = await fixture.Pg.OpenAsync(ct))
        {
            await PostCollectionPostgres.Sql(seed, """
                with station as (
                    insert into public.sli_agents(id, host_id, key_fingerprint)
                    values(gen_random_uuid(), gen_random_uuid(), repeat('a',64)) returning id
                )
                insert into public.sli_workstation_app_control604
                    (agent_id,log_key,binding_sha256,generation,subscribed,event_ids,changed_at)
                select station.id,k,repeat('b',64),1,k='outlook_ntlm',
                    case when k='outlook_ntlm' then array[4020,4021] else array[]::integer[] end,now()
                from station cross join (values ('outlook_ntlm'),('integrity')) as logs(k);
                """, ct);
            async Task RollbackBlocked()
            {
                var refused = await Assert.ThrowsAsync<InvalidOperationException>(() => fixture.Pg.ApplyFileAsync(rollback, null, ct));
                Assert.Contains("stop_and_restore_first", refused.Message);
            }
            await RollbackBlocked();
            await PostCollectionPostgres.Sql(seed, """
                update public.sli_workstation_app_control604 set subscribed=false,lease=gen_random_uuid()
                where log_key='outlook_ntlm'
                """, ct);
            await RollbackBlocked();
            await PostCollectionPostgres.Sql(seed,
                "update public.sli_workstation_app_control604 set lease=null where log_key='outlook_ntlm'", ct);
        }
        await fixture.Pg.ApplyFileAsync(rollback, null, ct);
        await using var db = await fixture.Pg.OpenAsync(ct, "adlog_user");
        await using (var rows = new NpgsqlCommand("select string_agg(log_key, ',') from public.sli_workstation_app_control604", db))
            Assert.Equal("integrity", await rows.ExecuteScalarAsync(ct));
        await using var check = new NpgsqlCommand("""
            select pg_get_constraintdef(oid) from pg_catalog.pg_constraint
            where conrelid=to_regclass('public.sli_workstation_app_control604')
                and conname='sli_workstation_app_control604_log_key_check'
            """, db);
        string definition = Assert.IsType<string>(await check.ExecuteScalarAsync(ct));
        Assert.Contains("integrity", definition);
        Assert.DoesNotContain(WorkstationOutlookNtlm.Key, definition);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(app, ".rollback.sql"), null, ct);
        await fixture.Pg.ApplyFileAsync(app, null, ct);
        await fixture.Pg.ApplyFileAsync(outlook, null, ct);
    }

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
