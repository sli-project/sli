using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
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
