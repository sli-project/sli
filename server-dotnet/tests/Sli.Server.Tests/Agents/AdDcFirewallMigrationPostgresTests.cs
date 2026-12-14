using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class AdDcFirewallMigrationPostgresTests
{
    [Fact]
    public async Task Firewall_migration_preserves_older_shapes_and_signed_history_on_rollback()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 600);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        var assignments = new AgentModuleAssignmentService(new AgentControlAudit());
        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config", "postgres_migrations", "601_dc_firewall_audit.sql");
        string rollback = Path.Combine(PostCollectionPostgres.Repository(), "config", "postgres_migrations", "601_dc_firewall_audit.rollback.sql");

        async Task<Guid> Register()
        {
            var id = Guid.NewGuid();
            await using var command = new NpgsqlCommand("""
                insert into sli_agents(id,host_id,key_fingerprint,machine_role,registration_host_name,rights_probe)
                values(@id,@id,@key,'domain_controller',@name,
                    '{"dc_audit_client_v1":true,"dc_optional_logs":true,"dc_ntlm_v1":true,"dc_auth_smb_v1":true,"dc_firewall_audit_v1":true}'::jsonb)
                """, owner);
            command.Parameters.AddWithValue("id", id);
            command.Parameters.AddWithValue("key", id.ToString("N") + id.ToString("N"));
            command.Parameters.AddWithValue("name", id + ".example.test");
            await command.ExecuteNonQueryAsync(ct);
            return id;
        }

        async Task Assign(Guid id, long revision, int core, bool approval, int[] ids, params string[] extensions)
        {
            var channels = DcCursor.SupportedChannels.Take(core).Concat(extensions).ToDictionary(name => name, _ => true);
            await using var tx = await app.BeginTransactionAsync(ct);
            var result = await assignments.AssignAsync(app, tx, JsonSerializer.SerializeToElement(new
            {
                agent_id = id, expected_revision = revision, module_id = AdDcModule.ModuleId, enabled = true,
                config = new { source_name = id + ".example.test", connect_address = id + ".example.test", channels, allow_event_ids = ids },
            }), "session:1", ct, optionalPlan: approval, firewallPlan: approval);
            Assert.Equal(revision + 1, result.GetProperty("policy_revision").GetInt64());
            await tx.CommitAsync(ct);
        }

        async Task<JsonObject> Read(Guid id)
        {
            await using var command = new NpgsqlCommand("select to_jsonb(a)::text from sli_agents a where id=@id", owner);
            command.Parameters.AddWithValue("id", id);
            return JsonNode.Parse(Assert.IsType<string>(await command.ExecuteScalarAsync(ct)))!.AsObject();
        }

        async Task<string> History(Guid id, long revision)
        {
            await using var command = new NpgsqlCommand("select assigned_modules::text from sli_agent_policy_history where agent_id=@id and revision=@revision", owner);
            command.Parameters.AddWithValue("id", id);
            command.Parameters.AddWithValue("revision", revision);
            return Assert.IsType<string>(await command.ExecuteScalarAsync(ct));
        }

        var prior = await Register();
        await Assign(prior, 1, 3, true, [4624], DcCursor.Ntlm);
        var legacy = await History(prior, 2);
        var denied = await Assert.ThrowsAsync<PostgresException>(() => Assign(prior, 2, 3, true, [4624, 2004], DcCursor.Ntlm, DcFirewallAudit.Channel));
        Assert.Equal("agent_ad_issuer_shape", denied.MessageText);

        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await Assert.ThrowsAsync<AgentControlException>(() => Assign(prior, 2, 3, false, [4624, 5157], DcCursor.Ntlm));
        await Assign(prior, 2, 3, true, [4624, 5157], DcCursor.Ntlm);
        var oldClient = AgentClientPolicy.CheckIn(await Read(prior), true, dcAuditClientV1: true, optionalLogs: true, ntlm: true);
        var oldIds = oldClient["assigned_modules"]!.AsArray().Single()!["config"]!["allow_event_ids"]!.AsArray();
        Assert.Equal(new[] { 4624 }, oldIds.Select(id => id!.GetValue<int>()));
        await Assign(prior, 3, 3, true, [4624, 5157, 2004], DcCursor.Ntlm, DcFirewallAudit.Channel);
        var captured = await History(prior, 4);
        Assert.Contains(DcFirewallAudit.Channel, captured);
        var current = await Read(prior);
        Assert.Empty(AgentClientPolicy.CheckIn(current, true, dcAuditClientV1: true, optionalLogs: true, ntlm: true)["assigned_modules"]!.AsArray());
        var compatible = AgentClientPolicy.CheckIn(current, true, dcAuditClientV1: true, optionalLogs: true, ntlm: true, firewall: true);
        Assert.Equal(true, compatible[DcFirewallAudit.Capability]!.GetValue<bool>());
        Assert.Single(compatible["assigned_modules"]!.AsArray());
        foreach (int core in new[] { 3, 6, 7, 9 })
        {
            var other = await Register();
            await Assign(other, 1, core, true, [4624, 2004], DcCursor.Ntlm, DcCursor.AuthenticationPolicy, DcCursor.SmbAudit, DcFirewallAudit.Channel);
        }

        await fixture.Pg.ApplyFileAsync(rollback, null, ct);
        Assert.Equal(legacy, await History(prior, 2));
        Assert.Equal(captured, await History(prior, 4));
        var refused = await Assert.ThrowsAsync<PostgresException>(() => Assign(prior, 4, 3, true, [4624, 5157, 2004],
            DcCursor.Ntlm, DcCursor.AuthenticationPolicy, DcFirewallAudit.Channel));
        Assert.Equal("agent_ad_issuer_shape", refused.MessageText);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await Assign(prior, 4, 3, true, [4624, 5157, 2004], DcCursor.Ntlm, DcCursor.AuthenticationPolicy, DcFirewallAudit.Channel);
        Assert.Equal(captured, await History(prior, 4));
    }
}
