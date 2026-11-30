using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Npgsql;
using Sli.Server.Agents.Control;
using Sli.Server.Reporting.V2;
using Sli.Server.Tests.Domains;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class AgentCollectionWalkPostgresTests(ITestOutputHelper output)
{
    private const string Agents = "/api/v1/admin/agents";
    private static readonly Guid Agent = Guid.Parse("00000000-0000-4000-8000-000000000101");

    [Fact]
    public async Task OlderPolicyPagesUseBoundedReadsWithInterleavedAgentAndUnrelatedAudit()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await using (var seed = new NpgsqlCommand("""
            insert into sli_agent_audit(action,actor,target,details)
            select case when n % 5 = 0 then 'policy_ack' else 'agent_list' end, 'system:fixture',
                case when n % 10 = 0 or n % 5 <> 0 then @agent else md5(n::text) end, '{}'::jsonb
            from generate_series(1,200000) n;
            analyze sli_agent_audit;
            """, db))
        {
            seed.Parameters.AddWithValue("agent", Agent.ToString("D"));
            await seed.ExecuteNonQueryAsync(ct);
        }
        foreach (long before in new[] { long.MaxValue, 100_000L })
        {
            await using var query = new NpgsqlCommand(
                "explain (analyze, buffers, format json) select to_jsonb(r) from (" + AgentManagementService.PolicyHistorySql + ") r", db);
            query.Parameters.AddWithValue("id", Agent.ToString("D"));
            query.Parameters.AddWithValue("before", before);
            query.Parameters.AddWithValue("limit", 21);
            var plan = JsonNode.Parse((string)(await query.ExecuteScalarAsync(ct))!)![0]!["Plan"]!;
            Assert.Equal(21, plan["Actual Rows"]!.GetValue<double>());
            var buffers = plan["Shared Hit Blocks"]!.GetValue<int>() + plan["Shared Read Blocks"]!.GetValue<int>();
            output.WriteLine("History page before {0}: {1} shared buffers", before, buffers);
            Assert.InRange(buffers, 1, 64);
        }
    }

    [Fact]
    public async Task CatalogLookupBoundsReadsWithThousandsOfUnrelatedAgents()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await using (var seed = new NpgsqlCommand("""
            insert into sli_agents(id,host_id,key_fingerprint)
            select md5('agent'||n)::uuid,md5('host'||n)::uuid,repeat(md5(n::text),2) from generate_series(1,20000) n;
            insert into sli_agents(id,host_id,key_fingerprint)
            values (@agent, '00000000-0000-4000-8000-000000000102', repeat('1',64));
            analyze sli_agents;
            """, db))
        {
            seed.Parameters.AddWithValue("agent", Agent);
            await seed.ExecuteNonQueryAsync(ct);
        }
        await using var query = new NpgsqlCommand("explain (analyze, buffers, format json) " + FileAuditReportReader.CatalogAgentsSql, db);
        query.Parameters.Add(new NpgsqlParameter { Value = JsonSerializer.Serialize(new[] { new { agent_id = Agent } }) });
        var plan = JsonNode.Parse((string)(await query.ExecuteScalarAsync(ct))!)![0]!["Plan"]!;
        Assert.Equal(1, plan["Actual Rows"]!.GetValue<double>());
        var buffers = plan["Shared Hit Blocks"]!.GetValue<int>() + plan["Shared Read Blocks"]!.GetValue<int>();
        output.WriteLine("Share inventory lookup: {0} shared buffers", buffers);
        Assert.InRange(buffers, 1, 64);
    }

    [Fact]
    public async Task CollectionEditorCommitsOneRequestAndRollsBackLimitsWhenAnAssignmentFails()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using (var db = await fixture.Pg.OpenAsync(ct))
        await using (var seed = new NpgsqlCommand("""
            insert into sli_agents(id,host_id,key_fingerprint,registration_host_name,last_seen)
            values (@agent, '00000000-0000-4000-8000-000000000102', repeat('1',64), 'fixture.example.test', clock_timestamp())
            """, db))
        {
            seed.Parameters.AddWithValue("agent", Agent);
            await seed.ExecuteNonQueryAsync(ct);
        }
        var token = await fixture.SeedOwnerAsync(ct);
        using var host = new WebApplicationFactory<Program>().WithWebHostBuilder(SafeTestEnvironment.ConfigureApiHost)
            .WithWebHostBuilder(builder => builder.ConfigureLogging(logs => logs.ClearProviders())
                .ConfigureAppConfiguration((_, settings) => settings.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user"),
                    ["Sli:AuthRequired"] = "1", ["Sli:AuthAllowInsecureHttp"] = "1", ["Sli:OwnerSetup"] = "0",
                    ["Sli:ProjectRoot"] = SqlPostgresFixture.Repository(),
                    ["Sli:DataDirectory"] = Path.Combine(fixture.Pg.Root, "app-data"),
                })));
        host.UseKestrel(options => options.Listen(IPAddress.Loopback, 0));
        host.StartServer();
        var address = Assert.Single(host.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses);
        using var client = new HttpClient(new HttpClientHandler { UseCookies = false, AllowAutoRedirect = false }) { BaseAddress = new Uri(address) };
        client.DefaultRequestHeaders.Add("Cookie", "adlog_session=" + token);

        async Task<JsonNode> ReadAgent()
        {
            using var response = await client.GetAsync(Agents + "?agent_id=" + Agent, ct);
            response.EnsureSuccessStatusCode();
            return JsonNode.Parse(await response.Content.ReadAsStringAsync(ct))!["items"]![0]!;
        }
        async Task Save(long revision, object settings, HttpStatusCode status, string? error = null)
        {
            string payload = JsonSerializer.Serialize(new { agent_id = Agent, expected_revision = revision, collection_editor = settings });
            using var content = new StringContent(payload, Encoding.UTF8, "application/json");
            using var response = await client.PostAsync(Agents + "/policy", content, ct);
            string body = await response.Content.ReadAsStringAsync(ct);
            Assert.True(response.StatusCode == status, $"Expected {status}; received {response.StatusCode}: {body}");
            if (error is not null) Assert.Equal(error, JsonNode.Parse(body)!["error"]!.GetValue<string>());
        }
        var initial = await ReadAgent();
        var revision = initial["policy_revision"]!.GetValue<long>();
        await Save(revision, new
        {
            limits = new { interval_seconds = 25 },
            modules = new[] { new { module_id = "sli.windows.ad-dc", enabled = false, config = "invalid" } },
        }, HttpStatusCode.BadRequest, "invalid_agent_module_assignment");
        var rolledBack = await ReadAgent();
        Assert.True(JsonNode.DeepEquals(initial["collection_policy"], rolledBack["collection_policy"]));
        Assert.True(JsonNode.DeepEquals(initial["policy_audit"], rolledBack["policy_audit"]));
        Assert.Equal(revision, rolledBack["policy_revision"]!.GetValue<long>());

        await Save(revision, new
        {
            limits = new { interval_seconds = 30 },
            modules = new[] { new { module_id = "sli.windows.ad-dc", enabled = false,
                config = new
                {
                    source_name = "fixture.example.test", connect_address = "localhost", initial_read_hours = 0,
                    channels = new Dictionary<string, bool> { ["Directory Service"] = true, ["Security"] = true, ["System"] = true },
                } } },
        }, HttpStatusCode.OK);
        await Save(revision, new { limits = new { interval_seconds = 50 } }, HttpStatusCode.Conflict, "agent_policy_revision_conflict");
        var saved = await ReadAgent();
        Assert.Equal(30, saved["collection_policy"]!["interval_seconds"]!.GetValue<int>());
        Assert.Equal(revision + 2, saved["policy_revision"]!.GetValue<long>());
        Assert.Equal(0, saved["assigned_modules"]![0]!["config"]!["initial_read_hours"]!.GetValue<int>());
    }
}
