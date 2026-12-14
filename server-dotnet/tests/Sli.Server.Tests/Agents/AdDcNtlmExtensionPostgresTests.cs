using System.Text.Json;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Agents.Control;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class AdDcNtlmExtensionPostgresTests
{
    [Fact]
    public async Task Ntlm_requires_capability_and_opt_in_and_cannot_expand_on_rollback()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 590);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        var audit = new AgentControlAudit();
        var assignments = new AgentModuleAssignmentService(audit);

        var id = Guid.NewGuid();
        await using (var command = new NpgsqlCommand("""
            insert into sli_agents(id,host_id,key_fingerprint,machine_role,registration_host_name,rights_probe)
            values(@id,@id,@key,'domain_controller','optional.example.test','{"dc_audit_client_v1":true}'::jsonb)
            """, owner))
        {
            command.Parameters.AddWithValue("id", id);
            command.Parameters.AddWithValue("key", id.ToString("N") + id.ToString("N"));
            await command.ExecuteNonQueryAsync(ct);
        }

        async Task Edit(long revision, int count, bool ntlm = false, bool plan = false)
        {
            await using var tx = await app.BeginTransactionAsync(ct);
            var channels = DcCursor.SupportedChannels.Take(count)
                .ToDictionary(c => c, c => c == "Security");
            if (ntlm) channels[DcCursor.Ntlm] = true;
            var result = await assignments.AssignAsync(app, tx, JsonSerializer.SerializeToElement(new {
                agent_id = id, expected_revision = revision, module_id = AdDcModule.ModuleId, enabled = true,
                config = new { source_name = id.ToString(), connect_address = id.ToString(),
                    channels, batch_size = (int)revision + 10 },
            }), "session:1", ct, optionalPlan: plan);
            Assert.Equal(revision + 1, result.GetProperty("policy_revision").GetInt64());
            await tx.CommitAsync(ct);
        }

        async Task<string> OriginalPolicy()
        {
            await using var command = new NpgsqlCommand(
                "select assigned_modules::text from sli_agent_policy_history where agent_id=@id and revision=3", owner);
            command.Parameters.AddWithValue("id", id);
            return Assert.IsType<string>(await command.ExecuteScalarAsync(ct));
        }

        await Edit(1, 3);
        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/591_ad_dc_ntlm.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await Assert.ThrowsAsync<AgentControlException>(() => Edit(2, 3, ntlm:true, plan:true));
        await using (var update = new NpgsqlCommand("""
            update sli_agents set rights_probe=rights_probe || '{"dc_audit_client_v1":true,"dc_optional_logs":true,"dc_ntlm_v1":true}'::jsonb where id=@id
            """, owner))
        {
            update.Parameters.AddWithValue("id", id);
            Assert.Equal(1, await update.ExecuteNonQueryAsync(ct));
        }
        await Assert.ThrowsAsync<AgentControlException>(() => Edit(2, 3, ntlm:true));
        await Assert.ThrowsAsync<AgentControlException>(() => Edit(2, 8, ntlm:true, plan:true));
        await Edit(2, 3, ntlm:true, plan:true);
        string original = await OriginalPolicy();
        Assert.Contains(DcCursor.Ntlm, original);
        var restore = await fixture.RollbackAfterAsync(585, ct);
        Assert.Equal(original, await OriginalPolicy());
        await Edit(3, 3, ntlm:true);
        var error = await Assert.ThrowsAsync<PostgresException>(() => Edit(4, 9, ntlm:true, plan:true));
        Assert.Equal("agent_ad_issuer_shape", error.MessageText);
        await fixture.Pg.ApplyMigrationsAsync(restore.Reverse().ToArray(), ct);
        await Edit(4, 6, ntlm:true, plan:true);
        await Edit(5, 7, ntlm:true, plan:true);
        await Edit(6, 9, ntlm:true, plan:true);
        Assert.Equal(original, await OriginalPolicy());
    }
}
