using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;
using Sli.Server.Infrastructure;
using Xunit;

namespace Sli.Server.Tests;

public sealed class UpgradeTestingGateTests
{
    [Theory]
    [InlineData("/api/v1/agent/packets")]
    [InlineData("/API/v1/agent/Packets/")]
    [InlineData("/api/v1/agent/file-audit-report")]
    [InlineData("/api/v1/agent/update-result")]
    [InlineData("/api/v1/agent/enroll")]
    public async Task Agent_writes_get_retryable_503_and_touch_nothing_while_candidate_is_tested(string route)
    {
        var ct = TestContext.Current.CancellationToken;
        var connections = new CountingConnections();
        using var host = Host(connections, testing: true);
        using var client = host.CreateClient();
        int before = connections.Calls;
        using var content = new StringContent("{}", Encoding.UTF8, "application/json");
        using var response = await client.PostAsync(route, content, ct);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.NotNull(response.Headers.RetryAfter);
        using var body = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
        Assert.Equal("upgrade_in_progress", body.RootElement.GetProperty("error").GetString());
        Assert.Equal(before, connections.Calls);
    }

    [Fact]
    public async Task Agent_reads_and_the_health_probe_stay_open_while_candidate_is_tested()
    {
        var ct = TestContext.Current.CancellationToken;
        using var host = Host(new CountingConnections(), testing: true);
        using var client = host.CreateClient();
        using var identity = await client.GetAsync("/api/v1/agent/identity", ct);
        Assert.NotEqual(HttpStatusCode.ServiceUnavailable, identity.StatusCode);
        using var live = await client.GetAsync("/api/health/live", ct);
        Assert.Equal(HttpStatusCode.OK, live.StatusCode);
    }

    [Fact]
    public async Task Committed_release_without_the_testing_flag_reaches_the_packet_endpoint()
    {
        var ct = TestContext.Current.CancellationToken;
        using var host = Host(new CountingConnections(), testing: false);
        using var client = host.CreateClient();
        using var content = new StringContent("{}", Encoding.UTF8, "application/json");
        using var response = await client.PostAsync("/api/v1/agent/packets", content, ct);
        Assert.NotEqual(HttpStatusCode.ServiceUnavailable, response.StatusCode);
    }

    private static WebApplicationFactory<Program> Host(CountingConnections connections, bool testing) =>
        new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Sli:AgentMtlsCaFile"] = "", ["Sli:TrustedProxies"] = "", ["Sli:AuthRequired"] = "1",
                ["Sli:AuthAllowInsecureHttp"] = "1", ["Sli:OwnerSetup"] = "0",
                ["ConnectionStrings:Sli"] = "Host=127.0.0.1;Port=1;Database=synthetic;Username=synthetic",
                ["SLI_NATIVE_UPGRADE_TESTING"] = testing ? "1" : null
            }));
            builder.ConfigureServices(services =>
            {
                foreach (var worker in services.Where(d => d.ServiceType == typeof(Microsoft.Extensions.Hosting.IHostedService)).ToArray())
                    services.Remove(worker);
                services.RemoveAll<IPostgresConnectionFactory>();
                services.AddSingleton<IPostgresConnectionFactory>(connections);
            });
        });

    private sealed class CountingConnections : IPostgresConnectionFactory
    {
        private int calls;
        public int Calls => Volatile.Read(ref calls);
        public Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
        {
            Interlocked.Increment(ref calls);
            throw new InvalidOperationException("An upgrade-test request must not open the database.");
        }
    }
}
