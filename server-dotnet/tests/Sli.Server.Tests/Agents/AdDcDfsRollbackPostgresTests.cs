using System.Text.Json;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Agents.Control;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class AdDcDfsRollbackPostgresTests
{
    [Fact]
    public async Task Retained_seven_channel_policies_survive_a_full_downgrade_without_granting_new_channels()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 588);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        var audit = new AgentControlAudit();
        var assignments = new AgentModuleAssignmentService(audit);

        async Task<Guid> Seed(int width)
        {
            var id = Guid.NewGuid();
            await using var command = new NpgsqlCommand("""
                insert into sli_agents(id,host_id,key_fingerprint,machine_role,registration_host_name,rights_probe)
                values(@id,@id,@key,'domain_controller',@name,'{"dc_audit_client_v1":true}'::jsonb)
                """, owner);
            command.Parameters.AddWithValue("id", id);
            command.Parameters.AddWithValue("key", id.ToString("N") + id.ToString("N"));
            command.Parameters.AddWithValue("name", $"fixture-{width}.example.test");
            await command.ExecuteNonQueryAsync(ct);
            await Edit(id, 1, width);
            return id;
        }
        async Task Edit(Guid id, long revision, int width)
        {
            await using var tx = await app.BeginTransactionAsync(ct);
            var channels = DcCursor.SupportedChannels.Take(width).ToDictionary(c => c, _ => true);
            var result = await assignments.UpdateCollectionAsync(app, tx, new AgentPolicyService(audit),
                JsonSerializer.SerializeToElement(new {
                    agent_id = id, expected_revision = revision, collection_editor = new {
                        modules = new[] { new { module_id = AdDcModule.ModuleId, enabled = true,
                            config = new { source_name = id.ToString(), connect_address = id.ToString(),
                                channels, batch_size = (int)revision + 10 } } },
                    },
                }), "session:1", ct);
            Assert.Equal(revision + 1, result.GetProperty("policy_revision").GetInt64());
            await tx.CommitAsync(ct);
        }
        async Task CheckRejected(Guid id, int width)
        {
            var error = await Assert.ThrowsAsync<PostgresException>(() => Edit(id, 2, width));
            Assert.Equal("agent_ad_issuer_shape", error.MessageText);
        }
        async Task<string> OriginalPolicy(Guid id)
        {
            await using var command = new NpgsqlCommand(
                "select assigned_modules::text from sli_agent_policy_history where agent_id=@id and revision=2", owner);
            command.Parameters.AddWithValue("id", id);
            return Assert.IsType<string>(await command.ExecuteScalarAsync(ct));
        }

        Guid three = await Seed(3), six = await Seed(6), seven = await Seed(7);
        async Task SetPlanSupport(bool supported)
        {
            await using var command = new NpgsqlCommand(
                "update sli_agents set rights_probe=jsonb_build_object('dc_audit_client_v1',@supported) where id=@id", owner);
            command.Parameters.AddWithValue("id", six);
            command.Parameters.AddWithValue("supported", supported);
            Assert.Equal(1, await command.ExecuteNonQueryAsync(ct));
        }
        await SetPlanSupport(false);
        var denied = await Assert.ThrowsAsync<AgentControlException>(() => Edit(six, 2, 7));
        Assert.Equal("agent_audit_plan_agent_upgrade", denied.Message);
        await SetPlanSupport(true);
        var original = await OriginalPolicy(seven);
        Assert.Contains(DcCursor.DfsReplication, original);
        string[] restore = await fixture.RollbackAfterAsync(585, ct);
        Assert.Equal(3, restore.Length);
        Assert.Equal(original, await OriginalPolicy(seven));
        await CheckRejected(three, 6);
        await CheckRejected(three, 7);
        await CheckRejected(six, 7);
        await Edit(seven, 2, 7);
        await fixture.Pg.ApplyMigrationsAsync([restore[2], restore[1]], ct);
        await CheckRejected(six, 7);
        await Edit(three, 2, 6);
        await Edit(seven, 3, 7);
        await fixture.Pg.ApplyMigrationsAsync([restore[0]], ct);
        await Edit(six, 2, 7);
        await Edit(seven, 4, 7);
        Assert.Equal(original, await OriginalPolicy(seven));
    }
}
