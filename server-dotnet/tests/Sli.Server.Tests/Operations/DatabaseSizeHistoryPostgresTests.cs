using Microsoft.Extensions.Configuration;
using Npgsql;
using Sli.Server.Infrastructure;
using Sli.Server.Operations;
using Sli.Server.Storage.Lifecycle;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Operations;

public sealed class DatabaseSizeHistoryPostgresTests
{
    [Fact]
    public async Task Default_storage_api_limit_keeps_more_than_seven_days_of_native_points()
    {
        using var state = new Sli.Server.Tests.Storage.StorageLifecycleTests.State();
        var start = new DateTime(2026, 11, 5, 0, 0, 0, DateTimeKind.Utc);
        for (int slot = 0; slot < 50; slot++)
            DatabaseSizeHistory.Record(state.Files, start.AddHours(6 * slot), 1024L + slot);

        using var app = await OperationsEndpointTests.Start(settings: new() { ["Sli:DataDirectory"] = state.Path });
        using var response = await app.Client.GetAsync("/api/storage/lifecycle", TestContext.Current.CancellationToken);
        response.EnsureSuccessStatusCode();
        var body = await OperationsEndpointTests.Body(response);
        Assert.Equal(2000L, body["latest_snapshot"]!["database_bytes"]!.GetValue<long>());

        var history = body["postgres_size_history"]!.AsObject();
        var samples = history["samples"]!.AsArray();
        Assert.Equal(48, samples.Count);
        var first = DateTimeOffset.Parse(samples[^1]!["captured_at"]!.GetValue<string>());
        var last = DateTimeOffset.Parse(samples[0]!["captured_at"]!.GetValue<string>());
        Assert.Equal(start.AddHours(12), first.UtcDateTime);
        Assert.Equal(TimeSpan.FromHours(282), last - first);
    }

    [Fact]
    public async Task Native_worker_publishes_two_real_database_sizes_to_the_storage_api()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var files = new LifecycleFiles(Path.Combine(fixture.Pg.Root, "storage-metrics"));
        var start = new DateTime(2026, 11, 5, 0, 0, 0, DateTimeKind.Utc);
        var workerSettings = new Dictionary<string, string>
        {
            ["ADLOG_PG_DSN"] = fixture.Dsn("sli_storage_lifecycle_login"),
            ["ADLOG_STORAGE_LIFECYCLE_DELETE_DSN"] = fixture.Dsn("sli_storage_lifecycle_delete_login"),
        };

        async Task<long> Capture(DateTime at, DateTime? expectedObservation = null)
        {
            await using var runtime = new LifecycleRuntime(key => workerSettings.GetValueOrDefault(key), files);
            var worker = new StorageLifecycleWorker(runtime, files, () => at);
            Assert.Equal(0, await worker.RunAsync(new(Once: true), _ => { }, ct));
            var sample = files.Read(StorageLifecycleWorker.DatabaseUsageFile);
            if (sample is null) await fixture.AssertNoSqlErrorsAsync(ct);
            Assert.NotNull(sample);
            Assert.Equal(LifecycleJson.Iso(expectedObservation ?? at), (string?)sample["observed_at_utc"]);
            var bytes = sample["database_bytes"];
            Assert.NotNull(bytes);
            return bytes.GetValue<long>();
        }

        // Measure the freshly copied cluster independently before the worker's
        // bounded read. The first scan touches every relation file on Windows.
        long initialBytes;
        await using (var db = new NpgsqlConnection(workerSettings["ADLOG_PG_DSN"]))
        {
            await db.OpenAsync(ct);
            await using var size = new NpgsqlCommand("select pg_catalog.pg_database_size(pg_catalog.current_database())", db);
            initialBytes = Assert.IsType<long>(await size.ExecuteScalarAsync(ct));
            Assert.True(initialBytes > 0);
        }

        long firstSize = await Capture(start);
        Assert.Null(files.Read(StorageLifecycleWorker.DatabaseUsageFile)!["oldest_hot_utc"]);
        await using (var db = new NpgsqlConnection(fixture.Pg.ConnectionString))
        {
            await db.OpenAsync(ct);
            await PostCollectionPostgres.Sql(db, """
                create table synthetic_size_growth as
                select n, md5(n::text) as payload from generate_series(1, 100000) as source(n);
                select public.create_event_storage_partitions(date '2026-11-04', date '2026-11-05');
                insert into public.event_hot
                    (event_id, time_created_utc, event_kind, domain_id, computer, method, outcome, fields)
                values (1, '2026-11-05 03:00:00+00', 4624, 1, 'dc.example.test', '{}', '{}', '{}');
                """, ct);
        }
        DateTime secondAt = start.AddHours(6);
        long secondSize = await Capture(secondAt);
        Assert.True(firstSize > 0 && secondSize > firstSize);
        Assert.True(secondSize > initialBytes);
        var hotSample = files.Read(StorageLifecycleWorker.DatabaseUsageFile)!;
        Assert.True(hotSample["hot_bytes"]!.GetValue<long>() > 0);
        Assert.Equal(start, DateTimeOffset.Parse(hotSample["oldest_hot_utc"]!.GetValue<string>()).UtcDateTime);
        Assert.Equal(secondSize, await Capture(secondAt.AddMinutes(1), expectedObservation: secondAt));

        var settings = new Dictionary<string, string?>
        {
            ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user"),
            ["Sli:DataDirectory"] = files.Root,
        };
        var config = new ConfigurationBuilder().AddInMemoryCollection(settings).Build();
        var queries = new OperationsQueries(new PostgresConnectionFactory(config));
        using var app = await OperationsEndpointTests.Start(settings: settings, postgresQueries: queries);
        using var response = await app.Client.GetAsync("/api/storage/lifecycle", ct);
        response.EnsureSuccessStatusCode();
        var body = await OperationsEndpointTests.Body(response);

        // A clean installation has no legacy composite snapshot. The history
        // of measured database sizes must be available independently.
        Assert.Null(body["latest_snapshot"]);
        var history = body["postgres_size_history"]!.AsObject();
        var samples = history["samples"]!.AsArray();
        Assert.Collection(samples,
            recent =>
            {
                Assert.Equal(secondAt, DateTimeOffset.Parse(recent!["captured_at"]!.GetValue<string>()).UtcDateTime);
                Assert.Equal(secondSize, recent["database_bytes"]!.GetValue<long>());
                Assert.Equal(2, recent.AsObject().Count);
            },
            earlier =>
            {
                Assert.Equal(start, DateTimeOffset.Parse(earlier!["captured_at"]!.GetValue<string>()).UtcDateTime);
                Assert.Equal(firstSize, earlier["database_bytes"]!.GetValue<long>());
            });
        Assert.True(System.Text.Json.Nodes.JsonNode.DeepEquals(samples[0], history["latest_snapshot"]));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }
}
