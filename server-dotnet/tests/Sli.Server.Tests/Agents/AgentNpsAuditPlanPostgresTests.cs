using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Ingress;
using Xunit;
using AgentIdentity = Sli.Server.Agents.AgentIdentity;

namespace Sli.Server.Tests.Agents;

public sealed class AgentNpsAuditPlanPostgresTests
{
    [Fact]
    public async Task Beta_gate_preview_and_agent_revocation_preserve_the_assignment_and_scope()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        Guid agent = Guid.NewGuid(), replacement = Guid.NewGuid();
        const string fingerprint = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const string assignment = """
            [{"module_id":"sli.vpn-nps","enabled":true,"config":{"source_instance_id":"nps-example","source_name":"nps.example.test",
            "connect_address":"nps.example.test","policy_revision":"1","event_generation":"1"}}]
            """;
        string actor = "session:151";
        var previewConfig = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["modules:preview"] = "true" }).Build();
        var betaConfig = new ConfigurationBuilder().Build();
        var audit = new AgentControlAudit();
        var service = new AgentNpsAuditPlanService(audit, previewConfig);
        var client = new AgentClientControlService(audit, TimeProvider.System, previewConfig);
        await using (var seed = new NpgsqlCommand("""
            insert into sli_agents(id,host_id,key_fingerprint,status,machine_role,assigned_modules)
            values (@agent,@agent,@fingerprint,'active','file_server',@assignment::jsonb),
                   (@replacement,@replacement,repeat('b',64),'active','file_server',@assignment::jsonb);
            update plugin_installations_v1 set package_lifecycle='registered', desired_activation='enabled_manual', component_runtime='running'
                where plugin_id='sli.remote-access';
            insert into plugin_state_v1(plugin_id, configured) values('sli.remote-access', true)
                on conflict(plugin_id) do update set configured=true;
            """, owner))
        {
            seed.Parameters.AddWithValue("agent", agent);
            seed.Parameters.AddWithValue("replacement", replacement);
            seed.Parameters.AddWithValue("fingerprint", fingerprint);
            seed.Parameters.AddWithValue("assignment", assignment);
            await seed.ExecuteNonQueryAsync(ct);
        }
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);

        JsonObject Body(string action, long revision) => new() {
            ["agent_id"] = agent.ToString("D"), ["expected_revision"] = revision, ["action"] = action,
        };
        async Task<JsonElement> Send(JsonObject body, bool apply = false, AgentNpsAuditPlanService? selected = null)
        {
            await using var tx = await app.BeginTransactionAsync(ct);
            var result = await (selected ?? service).ExecuteAsync(app, tx, JsonSerializer.SerializeToElement(body), actor, apply, ct);
            await tx.CommitAsync(ct);
            return result;
        }
        async Task<JsonObject> CheckIn(Guid id, bool npsSupport = true, bool workstationSupport = true)
        {
            await using var tx = await app.BeginTransactionAsync(ct);
            await AgentClientControlService.LockUpdateWavesAsync(app, tx, ct);
            var wire = await client.CheckInAsync(app, tx, new AgentIdentity(id, id, fingerprint, "active"), ct,
                dcAuditClientV1: true, workstationAuditClientV1: workstationSupport, npsAuditClientV1: npsSupport);
            await tx.CommitAsync(ct);
            return wire;
        }
        async Task Report(long revision, string state = "missing", int mask = 1, int? original = null)
        {
            await using var tx = await app.BeginTransactionAsync(ct);
            var report = new JsonObject {
                ["applied_policy_revision"] = revision, ["collection_state"] = "active",
                ["nps_audit"] = new JsonObject {
                    ["windows"] = new JsonObject {
                        ["service"] = "running", ["state"] = state, ["actual_mask"] = mask, ["original_mask"] = original,
                        ["policy_name"] = state == "managed_by_gpo" ? "Example NPS GPO" : null,
                        ["enabled_at"] = state == "ok" ? Iso8601.Format(DateTimeOffset.UtcNow) : null,
                    },
                    ["accounting_state"] = "not_assigned", ["accounting_checked_at"] = null,
                },
            };
            await client.ReportAsync(app, tx, new AgentIdentity(agent, agent, fingerprint, "active"), report, ct);
            await tx.CommitAsync(ct);
        }
        async Task<JsonObject> Preview(string action, long revision, bool allowed)
        {
            var body = Body(action, revision);
            var preview = await Send(body);
            Assert.Equal(allowed, preview.GetProperty("can_apply").GetBoolean());
            body["plan_sha256"] = preview.GetProperty("plan_sha256").GetString();
            return body;
        }

        Assert.Equal("hidden", (await Send(Body("inspect", 1), selected: new AgentNpsAuditPlanService(audit, betaConfig)))
            .GetProperty("availability").GetString());
        var blocked = await Send(Body("enable", 1));
        Assert.Equal("module_disabled", blocked.GetProperty("availability").GetString());
        Assert.False(blocked.GetProperty("can_apply").GetBoolean());
        Assert.False((await Send(Body("inspect", 1))).TryGetProperty("security_packet",out _));

        // Model a future admitted NPS assignment only in this disposable fixture.
        // The standard product's SQL gate is exercised above and remains unchanged.
        await PostCollectionPostgres.Sql(owner, """
            create or replace function public.agent_module_enabled_v380(p_module text) returns boolean
            language sql stable security definer set search_path=pg_catalog,pg_temp
            as $$ select p_module not in ('sli.file-audit','sli.workstations','sli.radius-accounting') $$;
            """, ct);

        var wire = await CheckIn(agent);
        var policy = AgentPolicy.Parse(wire, agent.ToString("D"), EventCatalog.Load());
        Assert.True(policy.DcAuditReportV1);
        Assert.True(policy.WorkstationAuditReportV1);
        Assert.True(policy.NpsAuditReportV1);
        Assert.Null(policy.Workstations);
        Assert.Null(wire[NpsWindowsAudit.Consent]);
        async Task AssertMarkers(bool workstation, bool nps)
        {
            await using var marker = new NpgsqlCommand("select rights_probe::text from sli_agents where id=@id", owner);
            marker.Parameters.AddWithValue("id", agent);
            var probe = JsonNode.Parse((string)(await marker.ExecuteScalarAsync(ct))!)!.AsObject();
            Assert.True(probe["dc_audit_client_v1"]!.GetValue<bool>());
            Assert.Equal(workstation, probe["workstation_audit_client_v1"]?.GetValue<bool>() == true);
            Assert.Equal(nps, probe["nps_audit_client_v1"]?.GetValue<bool>() == true);
        }
        await AssertMarkers(workstation: true, nps: true);
        Assert.False((await Send(Body("inspect", 1))).GetProperty("can_enable").GetBoolean());
        await Report(1);
        var first = await Preview("enable", 1, true);
        async Task<JsonElement> Inspect() => (await Send(Body("inspect", 1))).GetProperty("security_packet");
        Assert.Equal("unconfirmed",(await Inspect()).GetProperty("state").GetString());
        async Task Packet(long sequence, string revision = "1", int age = 0, string source = "nps-example",
            int pollAge = 0, Guid? registration = null, RadiusCursor? accounting = null)
        {
            var now = DateTimeOffset.UtcNow;
            var committed = now.AddMinutes(-age);
            string id = (registration ?? agent).ToString("D");
            var cursor = accounting is null ? new Cursor("bookmark", """{"record_id":null,"bookmark":"","generation":"1"}""")
                : new Cursor("file_offset",accounting.ToJson().ToJsonString());
            string module = accounting is null ? NpsPolicy.Nps : NpsPolicy.Accounting;
            var envelope = new Envelope(Guid.NewGuid().ToString("D"), id, source, module, "1.0.0", revision,
                accounting?.StreamId ?? "Security", id, sequence, Cursor.Start(cursor.Strategy), cursor,
                CollectionPacket.Contract,new string('c',64),0,40,Iso8601.Format(committed.AddMinutes(-pollAge)), "not_proven",0,0);
            await using var write = new NpgsqlCommand("""
                insert into public.sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt,received_at)
                values(@registration,@module,@seq,@id,@digest,@env::jsonb,@receipt::jsonb,@at)
                """,owner);
            write.Parameters.AddWithValue("registration",registration ?? agent);
            write.Parameters.AddWithValue("module",module);
            write.Parameters.AddWithValue("seq",sequence);
            write.Parameters.AddWithValue("id",Guid.Parse(envelope.PacketId));
            write.Parameters.AddWithValue("digest",Packets.Digest(envelope.ToJson()));
            write.Parameters.AddWithValue("env",envelope.ToJson().ToJsonString());
            write.Parameters.AddWithValue("receipt",AgentReceipt.Make(envelope,"committed",null,committed).ToJsonString());
            write.Parameters.AddWithValue("at",committed);
            await write.ExecuteNonQueryAsync(ct);
        }

        await Packet(1,registration:replacement);
        Assert.Equal("unconfirmed",(await Inspect()).GetProperty("state").GetString());
        await Packet(1,pollAge:70);
        var empty = await Inspect();
        Assert.Equal("received",empty.GetProperty("state").GetString());
        Assert.True(empty.GetProperty("observation_stale").GetBoolean());
        Assert.Equal(new[]{"observation_stale","observed_at","received_at","state"},
            empty.EnumerateObject().Select(p=>p.Name).Order(StringComparer.Ordinal));
        Assert.False((await Send(Body("inspect", 1), selected: new AgentNpsAuditPlanService(audit,betaConfig)))
            .TryGetProperty("security_packet",out _));
        await Packet(2,source:"old-assignment");
        Assert.Equal("unconfirmed",(await Inspect()).GetProperty("state").GetString());
        await Packet(3,revision:"2");
        Assert.Equal("unconfirmed",(await Inspect()).GetProperty("state").GetString());
        await Packet(4,age:70);
        Assert.Equal("stale",(await Inspect()).GetProperty("state").GetString());
        // The transport lookup is independent of route admission. An Accounting
        // receipt must never appear on a Security-only assignment.
        var initial = new RadiusCursor("radius-one","radius-accounting","binding-one","file-one",0,null);
        await Packet(1,source:initial.SourceId,accounting:initial);
        Assert.False((await Send(Body("inspect",1))).TryGetProperty("accounting_packet",out _));
        var account = new JsonObject
        {
            ["status"]="active", ["applied_collection_state"]="active", ["policy_revision"]=1L, ["applied_policy_revision"]=1L,
            ["host_id"]=agent.ToString("D"), ["assigned_modules"]=new JsonArray(new JsonObject
            {
                ["enabled"]=true, ["module_id"]=NpsPolicy.Accounting, ["config"]=new JsonObject
                {
                    ["source_instance_id"]=initial.SourceId, ["accounting_directory"]="synthetic",
                    ["subscription_id"]="synthetic", ["source_timezone_id"]="UTC", ["source_utc_offset_minutes"]=0,
                    ["initial_cursor"]=initial.ToJson(),
                }
            }),
        };
        async Task<JsonObject> Accounting()
        {
            await using var tx = await app.BeginTransactionAsync(ct);
            return await NpsPacketStatus.ReadAsync(app, tx, agent, account, NpsPolicy.Accounting, true, DateTimeOffset.UtcNow, ct);
        }
        Assert.Equal("received",(await Accounting())["state"]!.ToString());
        Assert.False((await Accounting()).ContainsKey("observed_at"));
        await Packet(2,source:initial.SourceId,accounting:initial with { TransportBinding="another" });
        Assert.Equal("unconfirmed",(await Accounting())["state"]!.ToString());
        account["applied_collection_state"]="paused";
        account["collection_policy"]=new JsonObject { ["state"]="paused" };
        Assert.Equal("paused",(await Accounting())["state"]!.ToString());
        account["applied_policy_revision"]=0L;
        Assert.Equal("pending",(await Accounting())["state"]!.ToString());
        await Report(1); // polling time alone leaves the preview applicable
        Assert.True(JsonNode.DeepEquals(first, await Preview("enable", 1, true)));
        await Report(1, "managed_by_gpo");
        Assert.False((await Send(Body("inspect", 1))).GetProperty("can_enable").GetBoolean());
        Assert.Equal("agent_nps_audit_changed", (await Assert.ThrowsAsync<AgentControlException>(() => Send(first, true))).Message);
        await Report(1);
        var enabled = await Send(await Preview("enable", 1, true), true);
        Assert.Equal(2, enabled.GetProperty("policy_revision").GetInt64());
        var running = await CheckIn(agent);
        Assert.True(running[NpsWindowsAudit.Consent]!.GetValue<bool>());
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(assignment), running["assigned_modules"]));
        var withoutWorkstation = await CheckIn(agent, workstationSupport: false);
        Assert.Null(withoutWorkstation["workstation_audit_report_v1"]);
        Assert.True(withoutWorkstation[NpsWindowsAudit.Consent]!.GetValue<bool>());
        await AssertMarkers(workstation: false, nps: true);
        await Report(2, "ok", 3, 1);

        await using (var copy = new NpgsqlCommand("""
            update sli_agents n set rights_probe=a.rights_probe from sli_agents a where a.id=@old and n.id=@new
            """, owner))
        {
            copy.Parameters.AddWithValue("old", agent);
            copy.Parameters.AddWithValue("new", replacement);
            await copy.ExecuteNonQueryAsync(ct);
        }
        Assert.Null((await CheckIn(replacement))[NpsWindowsAudit.Consent]);
        var restore = await Send(await Preview("restore", 2, true), true);
        Assert.Equal(3, restore.GetProperty("policy_revision").GetInt64());
        Assert.Null((await CheckIn(agent))[NpsWindowsAudit.Consent]);
        await Report(3, "restored", 1, 1);
        var restored = await Send(Body("inspect", 3));
        Assert.Equal("restored", restored.GetProperty("windows").GetProperty("state").GetString());
        Assert.False(restored.GetProperty("can_restore").GetBoolean());
        Assert.Null((await CheckIn(agent, npsSupport: false))[NpsWindowsAudit.Capability]);
        await AssertMarkers(workstation: true, nps: false);
        var inactive = await Send(Body("inspect", 3));
        Assert.Equal("pending",inactive.GetProperty("security_packet").GetProperty("state").GetString());
        Assert.False(inactive.GetProperty("security_packet").TryGetProperty("received_at",out _));
    }

    [Fact]
    public void Accounting_report_accepts_only_expected_probe_fields_and_never_accepts_a_path()
    {
        var probe = new JsonObject { ["nps_audit_client_v1"] = true };
        var now = DateTimeOffset.UtcNow;
        var report = new JsonObject {
            ["windows"] = null, ["accounting_state"] = "readable", ["accounting_checked_at"] = Iso8601.Format(now),
        };
        AgentNpsAuditPlanService.Record(probe, report, 1, 1, now);
        Assert.Equal("readable", probe["nps_audit"]!["accounting_state"]!.GetValue<string>());
        report["path"] = @"C:\fixture\accounting";
        Assert.Throws<AgentControlException>(() => AgentNpsAuditPlanService.Record(probe, report, 1, 1, now));
    }
}
