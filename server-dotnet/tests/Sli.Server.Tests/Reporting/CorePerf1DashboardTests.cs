using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Sli.Server.Compatibility;
using Sli.Server.Legacy;
using Sli.Server.Operations;
using Sli.Server.Workspace;
using Sli.Server.Infrastructure;
using Sli.Server.Tests.Agents;
using Npgsql;
using Xunit;

namespace Sli.Server.Tests.Reporting;

public sealed class CorePerf1DashboardTests
{
    static CancellationToken Ct => TestContext.Current.CancellationToken;
    static JsonArray Array(string json) => JsonNode.Parse(json)!.AsArray();
    static TaskCompletionSource Signal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    sealed class Source : ILegacyRows, IOperationsQueries, ILegacyHttpReader
    {
        public readonly ConcurrentQueue<(string Sql, object[] Parameters, int Timeout)> Reads = new();
        public readonly ConcurrentQueue<string> Operations = new();
        public JsonArray States = [], History = [];
        public Task<JsonArray> QueryAsync(string sql, IReadOnlyList<object> parameters, int timeoutMs, CancellationToken ct)
        {
            Reads.Enqueue((sql, parameters.ToArray(), timeoutMs));
            return Task.FromResult(new JsonArray());
        }
        public Task<JsonArray> ReadAsync(string sql, CancellationToken ct, params (string Name, object? Value)[] parameters)
        {
            Operations.Enqueue(sql);
            return Task.FromResult(sql == OperationsSql.CollectorState ? States.DeepClone().AsArray()
                : sql == OperationsSql.CollectorHistory ? History.DeepClone().AsArray() : new JsonArray());
        }
        public Task<JsonObject> ReadAsync(string path, LegacyQuery query, CancellationToken ct)
        {
            return Task.FromResult(new JsonObject { ["items"] = new JsonArray() });
        }
        public Task<JsonArray> HistoryAsync(string sql, IReadOnlyDictionary<string, string> parameters, CancellationToken ct) => throw new InvalidOperationException("unexpected history read");
        public Task<Dictionary<long, JsonObject>> HistoryEventsAsync(long[] ids, CancellationToken ct) => throw new InvalidOperationException("unexpected history read");
    }
    sealed class Files(IConfiguration config) : OperationsFiles(config)
    {
        public readonly TaskCompletionSource StorageStarted = Signal();
        public bool FailStorage;
        public override JsonObject RuntimeStorage(bool force, DateTimeOffset now)
        {
            Assert.False(force); StorageStarted.TrySetResult();
            if (FailStorage) throw new InvalidOperationException("fixture storage failure");
            return new() { ["status"] = "warming" };
        }
        public override JsonObject? Json(string relative, int maxBytes = 2097152) => null;
        public override JsonObject? PluginHeartbeat(string component) => null;
        public override JsonObject? NativeHeartbeat(string name) => null;
        public override JsonArray LogTail(string name, int lines) => [];
    }
    sealed class Fixture : IAsyncDisposable
    {
        public Source Source { get; } = new();
        readonly ServiceProvider provider;
        public OperationsService Operations { get; }
        public Files Files { get; }
        public DashboardWarmupService Warmup => provider.GetServices<IHostedService>().OfType<DashboardWarmupService>().Single();
        public Fixture()
        {
            var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> {
                ["Sli:DataDirectory"] = Path.Combine(Path.GetTempPath(), "sli-perf1-" + Guid.NewGuid().ToString("N")),
                ["Sli:Operations:ADLOG_DC_CONNECT_MAP"] = "", ["Sli:Operations:ADLOG_DOMAIN_CONTROLLER_CONNECT_MAP"] = ""
            }).Build();
            var services = new ServiceCollection();
            services.AddLogging(); services.AddSingleton<IConfiguration>(config);
            services.AddSingleton<ILegacyRows>(Source); services.AddSingleton<IOperationsQueries>(Source); services.AddSingleton<ILegacyHttpReader>(Source);
            Files = new Files(config);
            services.AddSingleton<OperationsFiles>(Files); services.AddSingleton<OperationsCatalog>(); services.AddSingleton<OperationsJobs>();
            services.AddSingleton(TimeProvider.System); services.AddScoped<OperationsService>(); services.AddSingleton<LegacySettings>(); services.AddSingleton<LegacyJobStore>();
            services.AddWorkspaceCompatibility(); provider = services.BuildServiceProvider();
            Operations = provider.GetRequiredService<OperationsService>();
        }
        public async ValueTask DisposeAsync()
        {
            await provider.DisposeAsync();
        }
    }

    [Theory]
    [InlineData("updated_at")]
    [InlineData("last_successful_collection_utc")]
    [InlineData("last_collection_start_utc")]
    public async Task CollectorUsesOneStateAndOneHistoryQueryAndKeepsLatestCaseIdentity(string newestField)
    {
        await using var fixture = new Fixture();
        var stale = JsonNode.Parse("""{"server_hostname":"dc1","channel":"Security","last_successful_collection_utc":"2026-08-14T23:43:32+00:00","updated_at":"2026-08-14T23:43:33+00:00"}""")!.AsObject();
        var current = stale.DeepClone().AsObject(); current["server_hostname"] = "DC1"; current[newestField] = "2026-08-25T23:38:47+00:00";
        fixture.Source.States = new(stale, current);
        fixture.Source.History = Array("""[{"server":"DC1","channel":"Security","inserted":10,"skipped":1,"last_status":"completed"}]""");
        var result = await fixture.Operations.CollectorAsync(Ct);
        var item = Assert.Single(result["items"]!.AsArray())!;
        Assert.Equal("DC1", item["server"]!.ToString()); Assert.Equal("completed", item["last_status"]!.ToString());
        Assert.Equal(10, item["inserted_24h"]!.GetValue<long>()); Assert.Equal(1, item["skipped_24h"]!.GetValue<long>());
        Assert.Single(fixture.Source.Operations, sql => sql == OperationsSql.CollectorState);
        Assert.Single(fixture.Source.Operations, sql => sql == OperationsSql.CollectorHistory);
        Assert.Contains("collector_channel_runs", OperationsSql.CollectorState);
        Assert.DoesNotContain("from events", OperationsSql.CollectorState.ToLowerInvariant());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task StartupWarmsStorageAndReadsNoEventStoreStatement(bool failStorage)
    {
        await using var fixture = new Fixture(); fixture.Files.FailStorage = failStorage;
        var warmup = fixture.Warmup;
        await warmup.StartAsync(Ct);
        await fixture.Files.StorageStarted.Task.WaitAsync(Ct);
        await warmup.ExecuteTask!.WaitAsync(Ct);
        Assert.Empty(fixture.Source.Reads);
        Assert.Empty(fixture.Source.Operations);
        await warmup.StopAsync(Ct);
    }

    sealed class Database(string connectionString) : IPostgresConnectionFactory
    {
        public async Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
        {
            var connection = new NpgsqlConnection(connectionString); await connection.OpenAsync(ct); return connection;
        }
    }
    [Fact]
    public async Task DashboardQueryPolicyDoesNotInstallTimeoutsAndOtherCallersKeepTheirPolicy()
    {
        await using var pg = new PostCollectionPostgres(); await pg.StartAsync(Ct);
        using var rows = new PostgresLegacyRows(new Database(pg.ConnectionString));
        const string sql = "select current_setting('statement_timeout') as statement_timeout,current_setting('lock_timeout') as lock_timeout,@p0::integer as value";
        var dashboard = Assert.Single(await rows.QueryAsync(sql, [42], 0, Ct))!;
        Assert.Equal("0", dashboard["statement_timeout"]!.ToString()); Assert.Equal("0", dashboard["lock_timeout"]!.ToString());
        Assert.Equal(42, dashboard["value"]!.GetValue<int>());
        var legacy = Assert.Single(await rows.QueryAsync(sql, [43], 8000, Ct))!;
        Assert.Equal("8s", legacy["statement_timeout"]!.ToString()); Assert.Equal("1s", legacy["lock_timeout"]!.ToString());
        Assert.Equal(43, legacy["value"]!.GetValue<int>());
    }
}
