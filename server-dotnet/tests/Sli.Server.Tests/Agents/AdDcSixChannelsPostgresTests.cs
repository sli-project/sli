using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Registry;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class AdDcSixChannelsPostgresTests
{
    [Fact]
    public async Task Existing_and_new_dc_assignments_survive_585_586_rollback_and_reapply()
    {
        const string source = "six-channel-fixture.example.test";
        const string sqlIssuer = "public.agent_ad_issue_binding()";
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 585);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        string migration = MigrationDirectory.Read(586).Single(item => item.Version == 586).Path;
        var audit = new AgentControlAudit();
        var assignments = new AgentModuleAssignmentService(audit);

        var legacyId = await SeedAgentAsync(owner, "legacy-policy-fixture.example.test", ct);
        var coldId = await SeedAgentAsync(owner, "still-legacy-fixture.example.test", ct);
        var legacy = new JsonObject { ["Security"] = true, ["System"] = false, ["Directory Service"] = true };
        var selected = legacy.DeepClone().AsObject();
        selected["Microsoft-Windows-PowerShell/Operational"] = true;
        selected["Microsoft-Windows-TaskScheduler/Operational"] = false;
        selected["DNS Server"] = true;
        await Edit(legacyId, 1, legacy, [4624]);
        await Edit(coldId, 1, legacy, [4624]);
        var earlier = await History(legacyId, 2);
        AssertJson(legacy, earlier["channels"]);

        string legacyIssuer = (string)(await Scalar($"select pg_get_functiondef('{sqlIssuer}'::regprocedure)"))!;
        await AssertUnprivilegedMigration(migration, "agent_ad_six_channels586_preflight");
        await fixture.Pg.ApplyMigrationsAsync([migration], ct);
        await fixture.RollbackAfterAsync(585, ct);
        Assert.Equal(legacyIssuer, await Scalar($"select pg_get_functiondef('{sqlIssuer}'::regprocedure)"));
        await fixture.Pg.ApplyMigrationsAsync([migration], ct);

        await Edit(legacyId, 2, selected, [4624]);
        var retainedSelection = await History(legacyId, 3);
        AssertJson(selected, retainedSelection["channels"]);
        AssertJson(new JsonArray(4624), retainedSelection["allow_event_ids"]);
        AssertJson(earlier, await History(legacyId, 2));

        var (newId, host) = await EnrollNewDcAsync(owner, app, source, ct);
        var newPolicy = await History(newId, 2);
        AssertJson(new JsonObject
        {
            ["Security"] = true, ["System"] = true, [DcAuditPlan.DirectoryService] = true,
            [DcAuditPlan.Scheduler] = true, [DcAuditPlan.PowerShell] = false, [DcAuditPlan.DnsServer] = false,
        }, newPolicy["channels"]);
        var defaultIds = newPolicy["allow_event_ids"]!.AsArray().Select(value => value!.GetValue<int>());
        Assert.Contains(140, defaultIds);
        Assert.DoesNotContain(4104, defaultIds);
        Assert.DoesNotContain(4016, defaultIds);

        await AssertUnprivilegedMigration(Path.ChangeExtension(migration, ".rollback.sql"), "agent_ad_six_channels586_rollback_preflight");
        await fixture.RollbackAfterAsync(585, ct);
        Assert.Equal(585, await Scalar("select max(version) from schema_migrations"));
        AssertJson(earlier, await History(legacyId, 2));
        AssertJson(retainedSelection, await History(legacyId, 3));
        AssertJson(newPolicy, await History(newId, 2));
        Assert.Equal(3L, await Scalar("select policy_revision from sli_agents where id=@id", legacyId));
        Assert.Equal(2L, await Scalar("select policy_revision from sli_agents where id=@id", newId));

        selected["DNS Server"] = false;
        await Edit(legacyId, 3, selected, [4624, 4104]);
        var editWhileRolledBack = await History(legacyId, 4);
        AssertJson(selected, editWhileRolledBack["channels"]);
        AssertJson(new JsonArray(4624, 4104), editWhileRolledBack["allow_event_ids"]);
        var failure = await Assert.ThrowsAsync<PostgresException>(() => Edit(coldId, 2, selected, [4624]));
        Assert.Equal("agent_ad_issuer_shape", failure.MessageText);
        Assert.Equal(2L, await Scalar("select policy_revision from sli_agents where id=@id", coldId));

        await fixture.Pg.ApplyMigrationsAsync([migration], ct);
        await Edit(coldId, 2, selected, [4624, 4104]);
        AssertJson(selected, (await History(coldId, 3))["channels"]);
        AssertJson(editWhileRolledBack, await History(legacyId, 4));
        Assert.Equal(586, await Scalar("select max(version) from schema_migrations"));
        Assert.Equal(false, await Scalar($"select has_function_privilege('adlog_user','{sqlIssuer}','EXECUTE')"));
        const string binding = "select source_instance_id from sli_agent_module_bindings where agent_id=@id and module_id='sli.windows.ad-dc' and channel='ad-dc'";
        Assert.Equal(legacyId.ToString(), await Scalar(binding, legacyId));
        Assert.Equal(coldId.ToString(), await Scalar(binding, coldId));
        Assert.Equal(host.ToString(), await Scalar(binding, newId));

        async Task Edit(Guid id, long revision, JsonObject channels, int[] allowedIds)
        {
            await using var tx = await app.BeginTransactionAsync(ct);
            var result = await assignments.UpdateCollectionAsync(app, tx, new AgentPolicyService(audit),
                JsonSerializer.SerializeToElement(new
                {
                    agent_id = id, expected_revision = revision, collection_editor = new
                    {
                        modules = new[] { new { module_id = AdDcModule.ModuleId, enabled = true,
                            config = new { source_name = id.ToString(), connect_address = id.ToString(), channels, allow_event_ids = allowedIds } } },
                    },
                }), "session:1", ct);
            Assert.Equal(revision + 1, result.GetProperty("policy_revision").GetInt64());
            await tx.CommitAsync(ct);
        }

        async Task<JsonObject> History(Guid id, long revision)
        {
            await using var query = new NpgsqlCommand("""
                select (module->'config')::text from sli_agent_policy_history h
                cross join lateral jsonb_array_elements(h.assigned_modules) module
                where h.agent_id=@id and h.revision=@revision and module->>'module_id'='sli.windows.ad-dc'
                """, owner);
            query.Parameters.AddWithValue("id", id);
            query.Parameters.AddWithValue("revision", revision);
            return JsonNode.Parse(Assert.IsType<string>(await query.ExecuteScalarAsync(ct)))!.AsObject();
        }

        async Task<object?> Scalar(string sql, Guid? id = null)
        {
            await using var query = new NpgsqlCommand(sql, owner);
            if (id is { } agent) query.Parameters.AddWithValue("id", agent);
            return await query.ExecuteScalarAsync(ct);
        }

        async Task AssertUnprivilegedMigration(string path, string expected)
        {
            await using var restricted = new NpgsqlConnection(fixture.Dsn("adlog_user"));
            await restricted.OpenAsync(ct);
            await using var command = new NpgsqlCommand(await File.ReadAllTextAsync(path, ct), restricted);
            var error = await Assert.ThrowsAsync<PostgresException>(() => command.ExecuteNonQueryAsync(ct));
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, error.SqlState);
            Assert.Equal(expected, error.MessageText);
        }
    }

    private static void AssertJson(JsonNode expected, JsonNode? actual) =>
        Assert.True(JsonNode.DeepEquals(expected, actual), $"Expected {expected.ToJsonString()}, got {actual?.ToJsonString()}");

    private static async Task<Guid> SeedAgentAsync(NpgsqlConnection owner, string name, CancellationToken ct)
    {
        var id = Guid.NewGuid();
        await using var command = new NpgsqlCommand("""
            insert into sli_agents(id,host_id,key_fingerprint,machine_role,registration_host_name)
            values(@id,@id,@key,'domain_controller',@name)
            """, owner);
        command.Parameters.AddWithValue("id", id);
        command.Parameters.AddWithValue("key", id.ToString("N") + id.ToString("N"));
        command.Parameters.AddWithValue("name", name);
        await command.ExecuteNonQueryAsync(ct);
        return id;
    }

    private static async Task<(Guid Agent, Guid Host)> EnrollNewDcAsync(NpgsqlConnection owner, NpgsqlConnection app,
        string source, CancellationToken ct)
    {
        var host = Guid.NewGuid();
        using var certificates = new WriteSqlPostgresTests.Certificates();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest($"CN={host}", key, HashAlgorithmName.SHA256);
        string token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        await using (var seed = new NpgsqlCommand("""
            insert into servers(domain_id,hostname,fqdn,role)
            select id,@source,@source,'domain_controller' from domains where fqdn='example.test';
            insert into sli_agent_enrollment_tokens(id,token_hash,host_id,key_fingerprint,created_at,expires_at)
            values(@token,@hash,@host,@key,clock_timestamp(),clock_timestamp()+interval '15 minutes');
            """, owner))
        {
            seed.Parameters.AddWithValue("source", source);
            seed.Parameters.AddWithValue("token", Guid.NewGuid());
            seed.Parameters.AddWithValue("hash", Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(token))));
            seed.Parameters.AddWithValue("host", host);
            seed.Parameters.AddWithValue("key", Convert.ToHexStringLower(SHA256.HashData(csr.PublicKey.ExportSubjectPublicKeyInfo())));
            await seed.ExecuteNonQueryAsync(ct);
        }
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["Sli:CollectionProfile"] = "beta" }).Build();
        var service = new AgentEnrollmentService(certificates.Ca, new AgentIdentityService(certificates.Ca), config);
        await using var tx = await app.BeginTransactionAsync(ct);
        var enrolled = await service.EnrollAsync(app, tx, new JsonObject
        {
            ["token"] = token, ["csr_pem"] = csr.CreateSigningRequestPem(), ["machine_role"] = "domain_controller", ["reported_hostname"] = source,
        }, ct);
        await tx.CommitAsync(ct);
        return (Guid.Parse(enrolled["agent_id"]!.GetValue<string>()), host);
    }
}
