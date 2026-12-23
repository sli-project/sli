using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Access;
using Sli.Server.Auth;
using Sli.Server.Agents.Ingress;
using Sli.Server.Tests.Workstations;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
using Sli.Server.Tests.Domains;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Agents;

internal static class WorkstationDefenderFixture
{
    // Shares the already enrolled synthetic workstation and HTTP access checks. Does not assign a module.
    internal static async Task VerifyAsync(NpgsqlConnection db,SqlPostgresFixture fixture,Guid id,Guid host,ECDsa key,long revision,
        Func<bool,bool,Task<JsonObject>> checkIn,Func<JsonObject,bool,HttpStatusCode,Task<JsonObject>> send,CancellationToken ct)
    {
        Task<JsonObject> poll(bool capable) => checkIn(capable, true);
        JsonObject Request(bool? value) => new()
        {
            ["agent_id"] = id.ToString("D"), ["expected_revision"] = revision, ["defender_observation"] = value,
        };
        Task<JsonObject> Status() => send(Request(null),false,HttpStatusCode.OK);
        async Task Change(bool value)
        {
            var input = Request(value);
            var plan = await send(input,false,HttpStatusCode.OK);
            Assert.True(plan["can_apply"]!.GetValue<bool>());
            input["plan_sha256"] = plan["plan_sha256"]!.DeepClone();
            var saved = await send(input,true,HttpStatusCode.OK);
            Assert.Equal(value,saved["enabled"]!.GetValue<bool>());
            await send(input,true,HttpStatusCode.Conflict);
        }
        async Task Receive(JsonObject packet)
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            using var doc = JsonDocument.Parse(packet.ToJsonString());
            var wire = Assert.IsType<JsonObject>(AgentClientJson.FromElement(doc.RootElement));
            await WorkstationDefenderControl.ReceiveAsync(db,tx,id,wire,key,ct);
            await tx.CommitAsync(ct);
        }
        JsonObject Observe(JsonObject request)
        {
            var now = DateTimeOffset.UtcNow;
            var components = ProtectionSnapshot.Unavailable()["components"]!.DeepClone().AsObject();
            components["tamper_protected"] = true;
            components["engine_version"] = "1.1.12345.1";
            return WorkstationDefender.Collect(request,id.ToString(),host.ToString(),revision,now,new EcdsaPacketSigner(key),
                ()=>WorkstationDefender.FromOutput(0,components.ToJsonString()),(_,_)=>new(true,[
                    new(WorkstationDefender.Channel,WorkstationDefender.Provider,1116,now)]), () => new(true,true,true,true,false,5))!;
        }

        Assert.Equal("upgrade",(await Status())["state"]!.ToString());
        Assert.False((await send(Request(true),false,HttpStatusCode.OK))["can_apply"]!.GetValue<bool>());
        Assert.Null((await poll(true))[WorkstationDefender.Request]);
        Assert.Equal("off",(await Status())["state"]!.ToString());
        await Change(true);
        var request = Assert.IsType<JsonObject>((await poll(true))[WorkstationDefender.Request]);
        Assert.Null((await poll(false))[WorkstationDefender.Request]);
        Assert.Null((await Status())["observation"]);
        await Assert.ThrowsAsync<AgentControlException>(()=>Receive(Observe(request)));
        request = Assert.IsType<JsonObject>((await poll(true))[WorkstationDefender.Request]);
        Assert.True(request[WorkstationDefender.FirewallOffer]!.GetValue<bool>());
        var batch = Observe(request);
        var altered = batch.DeepClone().AsObject();
        altered[WorkstationDefender.Report]!["firewall"]!["public"] = false;
        await Assert.ThrowsAsync<AgentControlException>(()=>Receive(altered));
        foreach (var field in new[] { "extra", "active_profiles", "domain" })
        {
            var invalid = batch.DeepClone().AsObject();
            var report = invalid[WorkstationDefender.Report]!.AsObject();
            report["firewall"]![field] = 8;
            invalid["signature"] = Convert.ToBase64String(new EcdsaPacketSigner(key).Sign(CanonicalJson.ToBytes(report)));
            await Assert.ThrowsAsync<AgentControlException>(()=>Receive(invalid));
        }
        foreach (var field in new[] { "extra","engine_version","source_id","agent_id" })
        {
            var changed = batch.DeepClone().AsObject();
            changed[WorkstationDefender.Report]![field] = "forbidden";
            changed["signature"] = Convert.ToBase64String(new EcdsaPacketSigner(key)
                .Sign(CanonicalJson.ToBytes(changed[WorkstationDefender.Report]!.AsObject())));
            await Assert.ThrowsAsync<AgentControlException>(()=>Receive(changed));
        }
        var badSignature = batch.DeepClone().AsObject();
        badSignature[WorkstationDefender.Report]!["counts"]!["1116"] = 2;
        await Assert.ThrowsAsync<AgentControlException>(()=>Receive(badSignature));
        await Receive(batch);
        await Assert.ThrowsAsync<AgentControlException>(()=>Receive(batch));
        Assert.Null((await poll(true))[WorkstationDefender.Request]);
        var status = await Status();
        Assert.Equal("observed",status["state"]!.ToString());
        Assert.Equal("1",status["observation"]!["counts"]!["1116"]!.ToString());
        Assert.Equal("1.1.12345.1",status["observation"]!["engine_version"]!.ToString());
        Assert.DoesNotContain("challenge",status.ToJsonString());
        Assert.DoesNotContain(id.ToString(),status.ToJsonString());
        Assert.DoesNotContain(host.ToString(),status.ToJsonString());

        Assert.False(status["observation"]!.AsObject().ContainsKey("firewall"));
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var stored = new NpgsqlCommand("select observation ? 'firewall' from public.sli_workstation_defender597 where agent_id=@id",owner);
        stored.Parameters.AddWithValue("id",id);
        Assert.Equal(true,await stored.ExecuteScalarAsync(ct));
        var maximum = batch[WorkstationDefender.Report]!.DeepClone().AsObject();
        foreach (var name in new[] { "agent_id","source_id","challenge" }) maximum.Remove(name);
        maximum["revision"] = long.MaxValue;
        maximum["engine_version"] = "99999.99999.99999.99999";
        maximum["firewall"] = new WorkstationDefender.Firewall(false,false,false,false,false,null).ToJson();
        foreach (var name in maximum["snapshot"]!["components"]!.AsObject().Select(p => p.Key).ToArray())
            maximum["snapshot"]!["components"]![name] = false;
        maximum["counts"] = new JsonObject();
        maximum["journal"] = "partial";
        maximum["observed_at"] = "2026-12-23T12:00:00.123456+00:00";
        maximum["from_utc"] = "2026-12-22T12:00:00.123456+00:00";
        int remaining = WorkstationDefender.Limit;
        foreach (var eventId in WorkstationDefender.Events)
        {
            int count = Math.Min(10, remaining - (WorkstationDefender.Events.Length - 1 - maximum["counts"]!.AsObject().Count));
            maximum["counts"]![eventId.ToString(System.Globalization.CultureInfo.InvariantCulture)] = count;
            remaining -= count;
        }
        await using var size = new NpgsqlCommand("select octet_length(@value::jsonb::text)",owner);
        size.Parameters.AddWithValue("value",maximum.ToJsonString());
        Assert.InRange(Assert.IsType<int>(await size.ExecuteScalarAsync(ct)),1,4096);
        await PostCollectionPostgres.Sql(owner,"update public.sli_workstation_defender597 set received_at=now()-interval '6 minutes'",ct);
        var legacy = Assert.IsType<JsonObject>((await checkIn(true,false))[WorkstationDefender.Request]);
        Assert.False(legacy.ContainsKey(WorkstationDefender.FirewallOffer));
        await Receive(Observe(legacy));
        Assert.Equal(false,await stored.ExecuteScalarAsync(ct));
        await PostCollectionPostgres.Sql(owner,"""
            update public.sli_workstation_defender597 set received_at=now()-interval '25 hours';
            """,ct);
        Assert.Equal("no_current_report",(await Status())["state"]!.ToString());
        Assert.Null((await Status())["observation"]);
        await PostCollectionPostgres.Sql(owner,"set role adlog_storage_lifecycle_delete",ct);
        await using (var expire = new NpgsqlCommand("select public.expire_workstation_defender597()",owner))
            Assert.Equal(1,await expire.ExecuteScalarAsync(ct));
        await PostCollectionPostgres.Sql(owner,"reset role",ct);
        var delayed = Observe(Assert.IsType<JsonObject>((await poll(true))[WorkstationDefender.Request]));
        await Change(false);
        await Assert.ThrowsAsync<AgentControlException>(()=>Receive(delayed));
        Assert.Null((await Status())["observation"]);
        Assert.Null((await poll(true))[WorkstationDefender.Request]);
        Assert.Equal("off",(await Status())["state"]!.ToString());
    }
}

public sealed class WorkstationDefenderSchemaTests
{
    [Fact]
    public void Workstation_and_channel_reports_and_security_fields_are_all_required()
    {
        var admin = new Principal("session",7,"admin");
        var station = new WorkstationJournalScope(21,12,"fixture","fixture",new JsonObject(),false);
        AccessDecision Grants(string scope, bool journal = true)
        {
            var facts = WorkstationWorkspaceTests.AuthorizedFacts(scope,journal);
            facts = facts with { Role = "admin", DirectCapabilities = [..facts.DirectCapabilities,
                ..new[] { "access.manage","events.view" }.Select(key =>
                    JsonSerializer.SerializeToElement(new { capability_key=key,effect="allow",scope_json=new { kind="all" } }))] };
            return new ReportEligibility().Compose(facts,new CapabilityComposer().Compose(facts));
        }
        var allowed = Grants("""{"kind":"all"}""");
        Assert.True(WorkstationDefenderControl.CanRead(allowed,admin,station));
        foreach (var log in WorkstationAppControl.Logs)
        {
            Assert.True(WorkstationDefenderControl.CanRead(allowed, admin, station, log.Channel));
            Assert.False(WorkstationDefenderControl.CanRead(allowed, new Principal("api_key", 7, "admin"), station, log.Channel));
            Assert.False(WorkstationDefenderControl.CanRead(Grants("""{"kind":"domain","ids":[13]}"""), admin, station, log.Channel));
        }
        Assert.False(WorkstationDefenderControl.CanRead(allowed,new Principal("api_key",7,"admin"),station));
        Assert.False(WorkstationDefenderControl.CanRead(Grants("""{"kind":"all"}""",false),admin,station));
        Assert.False(WorkstationDefenderControl.CanRead(Grants("""{"kind":"domain","ids":[13]}"""),admin,station));
        foreach (string field in new[] { "field.technical","field.security","workstations.read","events.view" })
        {
            var denied = allowed with { Capabilities = allowed.Capabilities with { Policies = [
                ..allowed.Capabilities.Policies, new(field,"deny",true,false,
                    JsonSerializer.SerializeToElement(new { kind="channel", values=new[] { WorkstationDefender.Channel } }))] } };
            Assert.False(WorkstationDefenderControl.CanRead(denied,admin,station));
            foreach (var log in WorkstationAppControl.Logs)
                Assert.False(WorkstationDefenderControl.CanRead(denied, admin, station, log.Channel));
        }
    }

    [Fact]
    public async Task Rollback_preserves_workstation_journal_and_previous_capability()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct,throughVersion:596);
        var migration = Path.Combine(PostCollectionPostgres.Repository(),"config/postgres_migrations/597_workstation_defender_status.sql");
        await fixture.Pg.ApplyFileAsync(migration,null,ct);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration,".rollback.sql"),null,ct);
        await using var db = await fixture.Pg.OpenAsync(ct,"adlog_user");
        await using var check = new NpgsqlCommand("""
            select to_regclass('public.sli_workstation_defender597') is null
               and to_regprocedure('public.workstation_host_integrity596()') is not null
               and to_regprocedure('public.workstation_journal_scope412(uuid,text,text)') is not null
            """,db);
        Assert.True((bool)(await check.ExecuteScalarAsync(ct))!);
        await fixture.Pg.ApplyFileAsync(migration,null,ct);
    }
}
