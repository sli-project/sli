
using System.Text.Json;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Agents.Control;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class AdDcAuthSmbMigrationPostgresTests
{
    [Fact]
    public async Task Independent_extensions_preserve_signed_history_across_rollback_and_reapply()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 591);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        var assignments = new AgentModuleAssignmentService(new AgentControlAudit());

        async Task<Guid> Register()
        {
            var id = Guid.NewGuid();
            await using var seed = new NpgsqlCommand("""
                insert into sli_agents(id,host_id,key_fingerprint,machine_role,registration_host_name,rights_probe)
                values(@id,@id,@key,@role,@name,
                    '{"dc_audit_client_v1":true,"dc_optional_logs":true,"dc_ntlm_v1":true,"dc_auth_smb_v1":true}'::jsonb)
                """, owner);
            seed.Parameters.AddWithValue("id", id);
            seed.Parameters.AddWithValue("key", id.ToString("N") + id.ToString("N"));
            seed.Parameters.AddWithValue("role", "domain_controller");
            seed.Parameters.AddWithValue("name", id + ".example.test");
            await seed.ExecuteNonQueryAsync(ct);
            return id;
        }

        async Task Assign(Guid id, long revision, int count, bool plan, params string[] extras)
        {
            await using var tx = await app.BeginTransactionAsync(ct);
            var channels = DcCursor.SupportedChannels.Take(count).ToDictionary(name => name, name => name == "Security");
            foreach (var name in extras) channels.Add(name, true);
            var result = await assignments.AssignAsync(app, tx, JsonSerializer.SerializeToElement(new {
                agent_id = id, expected_revision = revision, module_id = AdDcModule.ModuleId, enabled = true,
                config = new { source_name = id + ".example.test", connect_address = id + ".example.test",
                    channels, allow_event_ids = new[] { 4624 }, batch_size = (int)revision + 10 },
            }), "session:1", ct, optionalPlan: plan);
            Assert.Equal(revision + 1, result.GetProperty("policy_revision").GetInt64());
            await tx.CommitAsync(ct);
        }

        async Task<string> History(Guid id, int revision)
        {
            await using var query = new NpgsqlCommand("select assigned_modules::text from sli_agent_policy_history where agent_id=@id and revision=@revision", owner);
            query.Parameters.AddWithValue("id", id);
            query.Parameters.AddWithValue("revision", revision);
            return Assert.IsType<string>(await query.ExecuteScalarAsync(ct));
        }

        var prior = await Register();
        await Assign(prior, 1, 3, true, DcCursor.Ntlm);
        var rejected = await Assert.ThrowsAsync<PostgresException>(() =>
            Assign(prior, 2, 3, true, DcCursor.Ntlm, DcCursor.AuthenticationPolicy));
        Assert.Equal("agent_ad_issuer_shape", rejected.MessageText);
        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config", "postgres_migrations", "592_ad_dc_auth_smb.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await Assert.ThrowsAsync<AgentControlException>(() =>
            Assign(prior, 2, 3, false, DcCursor.Ntlm, DcCursor.AuthenticationPolicy));
        await Assign(prior, 2, 3, true, DcCursor.Ntlm, DcCursor.AuthenticationPolicy);
        var saved = await History(prior, 3);
        Assert.Contains(DcCursor.AuthenticationPolicy, saved);
        Assert.DoesNotContain(DcCursor.SmbAudit, saved);

        foreach (int size in new[] { 3, 6, 7, 9 })
        for (int mask = 2; mask < 8; mask++)
        {
            var candidate = await Register();
            var flags = DcCursor.Extensions.Where((_, index) => (mask & (1 << index)) != 0).ToArray();
            await Assign(candidate, 1, size, true, flags);
        }

        var restore = await fixture.RollbackAfterAsync(591, ct);
        Assert.Equal(saved, await History(prior, 3));
        await Assign(prior, 3, 3, false, DcCursor.Ntlm, DcCursor.AuthenticationPolicy);
        var blocked = await Assert.ThrowsAsync<PostgresException>(() =>
            Assign(prior, 4, 3, true, DcCursor.Ntlm, DcCursor.AuthenticationPolicy, DcCursor.SmbAudit));
        Assert.Equal("agent_ad_issuer_shape", blocked.MessageText);
        await fixture.Pg.ApplyMigrationsAsync(restore.Reverse().ToArray(), ct);
        await Assign(prior, 4, 3, true, DcCursor.Ntlm, DcCursor.AuthenticationPolicy, DcCursor.SmbAudit);
        Assert.Equal(saved, await History(prior, 3));
        Assert.Contains(DcCursor.SmbAudit, await History(prior, 5));
    }
}
