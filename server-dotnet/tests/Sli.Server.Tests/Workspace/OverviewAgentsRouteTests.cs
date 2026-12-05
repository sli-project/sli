using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Npgsql;
using Sli.Server.Access;
using Sli.Server.Access.Administration;
using Sli.Server.Auth;
using Sli.Server.Auth.Lifecycle;
using Sli.Server.Infrastructure;
using Sli.Server.Workspace;
using Xunit;

namespace Sli.Server.Tests.Workspace;

public sealed class OverviewAgentsRouteTests
{
    sealed class Connections(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public Task<NpgsqlConnection> OpenAsync(CancellationToken ct) => fixture.Pg.OpenAsync(ct, "adlog_user");
    }
    sealed class Authentication : IPrincipalAuthenticator
    {
        public ValueTask<AuthenticationResult> AuthenticateAsync(HttpContext context, CancellationToken ct)
            => ValueTask.FromResult(AuthenticationResult.Success(new("session", 7, "viewer", Username: "fixture")));
    }
    sealed class Rows : IWorkspaceRows
    {
        public readonly List<string> Reads = [];
        public Task<IReadOnlyList<JsonElement>> ReadAsync(string sql, CancellationToken ct, params NpgsqlParameter[] parameters)
        { lock (Reads) Reads.Add(sql); return Task.FromResult<IReadOnlyList<JsonElement>>([]); }
    }

    [Fact]
    public async Task OverviewServesOnlyTheAgentCollectionView()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture(); await fixture.StartAsync(ct);
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["Sli:AuthRequired"] = "1", ["Sli:AllowUnauthenticated"] = "1" }).Build();
        var rows = new Rows();
        using var host = await new HostBuilder().ConfigureWebHost(web => web.UseTestServer().ConfigureServices(s =>
        {
            s.AddRouting(); s.AddLogging(); s.AddSingleton<IConfiguration>(config);
            s.AddSingleton(new AuthRequestPolicy(config)); s.AddSingleton(new TransportGate(config));
            s.AddSingleton<IPrincipalAuthenticator>(new Authentication()); s.AddSingleton(new AccessReadService(new Connections(fixture)));
            s.AddSingleton<IWorkspaceRows>(rows); s.AddSingleton<IReportCatalogProvider>(new ReportRuleCatalog(new PluginGenerationReader(null)));
        }).Configure(app => { app.UseRouting(); app.UseEndpoints(e => e.MapWorkspaceEndpoints()); })).StartAsync(ct);
        using var client = host.GetTestClient();

        using var agents = await client.GetAsync("/api/v1/overview?view=agents", ct);
        Assert.Equal(System.Net.HttpStatusCode.OK, agents.StatusCode);
        var body = JsonNode.Parse(await agents.Content.ReadAsStringAsync(ct))!;
        Assert.Equal("v1", body["api_version"]!.ToString());
        Assert.NotNull(body["agent_collection"]);
        int agentReads = rows.Reads.Count;
        Assert.True(agentReads > 0);

        foreach (string path in new[] { "/api/v1/overview", "/api/v1/overview?view=shell", "/api/v1/overview?view=agents&view=shell" })
        {
            using var response = await client.GetAsync(path, ct);
            Assert.Equal(System.Net.HttpStatusCode.NotFound, response.StatusCode);
        }
        Assert.Equal(agentReads, rows.Reads.Count);
    }
}
