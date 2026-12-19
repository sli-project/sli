using System.Diagnostics;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Sli.Server.Operations;
using Sli.Server.Storage.Lifecycle;
using Xunit;

namespace Sli.Server.Tests.Operations;

public sealed class OperationsStorageViewTests
{
    [Fact]
    public async Task StorageReturnsConfiguredPlacesWithCurrentVolumeFacts()
    {
        using var state = new Sli.Server.Tests.Storage.StorageLifecycleTests.State();
        using var app = await OperationsEndpointTests.Start(settings: new()
        {
            ["Sli:DataDirectory"] = state.Path,
            ["Sli:Operations:SLI_POSTGRES_DATA_DIRECTORY"] = state.Path,
            ["Sli:Operations:SLI_BACKUP_ROOT"] = state.Path,
        });
        using var response = await app.Client.GetAsync("/api/v1/operations/overview?view=storage", TestContext.Current.CancellationToken);
        var storage = (await OperationsEndpointTests.Body(response))["storage"]!;
        var places = storage["places"]!.AsArray();
        Assert.Equal(new[] { "database", "inbox", "backups" }, places.Select(row => (string?)row?["place"]));
        var database = places.Single(row => (string?)row?["place"] == "database")!;
        Assert.Equal((string?)storage["postgres_volume"]!["mount_point"], (string?)database["path"]);
        Assert.All(places.Where(row => (string?)row?["place"] != "database"),
            row => Assert.Equal(state.Path, (string?)row?["path"]));
        Assert.All(places, row =>
        {
            Assert.True((long?)row?["free_bytes"] >= 0);
            Assert.True((long?)row?["total_bytes"] > 0);
            Assert.Null(row?["forecast_days"]);
        });
        Assert.Empty(storage["status_problems"]!.AsArray());
    }

    [Theory]
    [InlineData("backup_missed", "пропущен запуск по расписанию")]
    [InlineData("native_backup_root_insufficient_space", "мало места")]
    public async Task BackupFailureReachesStorageAndTechnicalMessage(string code, string reason)
    {
        using var state = new Sli.Server.Tests.Storage.StorageLifecycleTests.State();
        var path = Directory.CreateDirectory(Path.Combine(state.Path, "backup-status"));
        File.WriteAllText(Path.Combine(path.FullName, "health.json"), new JsonObject
        {
            ["status"] = "failed", ["at_utc"] = "2026-12-19T03:00:00Z", ["reason_code"] = code
        }.ToJsonString());
        using var app = await OperationsEndpointTests.Start(settings: new() { ["Sli:DataDirectory"] = state.Path });
        using var response = await app.Client.GetAsync("/api/v1/operations/overview?view=storage", TestContext.Current.CancellationToken);
        var storage = (await OperationsEndpointTests.Body(response))["storage"]!;
        var issue = storage["status_problems"]!.AsArray().OfType<JsonObject>().Single(row => (string?)row["row_key"] == "backup_run");
        issue["transition"] = "failed";
        var job = new Sli.Server.Notifications.NotificationJob(Guid.Empty, Guid.Empty, 1, "system_status", Guid.Empty, 1,
            1, Guid.Empty, DateTime.UtcNow, null, "live", 0);
        var message = Sli.Server.Notifications.NotificationMessage.Format(job, "https://sli.example.test", issue, null, "ru", TimeZoneInfo.Utc);
        Assert.Contains("Резервная копия не создана · 19.12 03:00 · ", message);
        Assert.Contains(reason, message);
    }

    [Fact]
    public void NativeIntakeCountsOperationalFilesBesidePrivateHostState()
    {
        using var state = new Sli.Server.Tests.Storage.StorageLifecycleTests.State();
        foreach (var (directory, bytes) in new[] { ("ingress", 12), ("spool", 20), ("state", 500) })
        {
            string path = Path.Combine(state.Path, directory);
            Directory.CreateDirectory(path);
            File.WriteAllBytes(Path.Combine(path, "synthetic.bin"), new byte[bytes]);
        }
        var files = new OperationsFiles(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Sli:ProjectRoot"] = state.Path, ["Sli:DataDirectory"] = state.Path, ["Sli:Operations:SLI_DEPLOYMENT_MODE"] = "native",
        }).Build());
        Assert.Equal(32L, (long?)files.MeasureStorageVolumes()["inbox"]?["sli_bytes"]);
    }

    [Theory]
    [InlineData(3.0, 300L, 100L, "disk_forecast")]
    [InlineData(7.0, 99L, 100L, "disk_full")]
    [InlineData(null, 99L, 100L, "disk_full")]
    [InlineData(0.0, 0L, 0L, "disk_full")]
    [InlineData(null, 0L, null, "disk_full")]
    [InlineData(7.0, 100L, 100L, null)]
    public void InboxProblemsUseTheMeasuredForecastAndDailyIntake(double? days, long free, long? daily, string? title)
    {
        var row = new JsonObject { ["place"] = "inbox", ["path"] = "/fixture/inbox", ["free_bytes"] = free,
            ["total_bytes"] = 1024L, ["forecast_days"] = days };
        var problems = SystemStatusProblems.Storage(new JsonObject
        {
            ["places"] = new JsonArray(row), ["inbox_bytes_last_day"] = daily,
        });
        if (title is null) Assert.Empty(problems!);
        else
        {
            var problem = Assert.Single(problems!);
            Assert.Equal("inbox", (string?)problem?["row_key"]);
            Assert.Equal(title, (string?)problem?["title"]);
        }
    }
    [Fact]
    public void PostgresVolumeUsesTheMountContainingTheConfiguredDataDirectory()
    {
        string root = Path.GetPathRoot(Path.GetTempPath())!;
        string volume = Path.Combine(root, "srv", "sli-db");
        string data = Path.Combine(volume, "pgdata", "18", "main");
        var files = new OperationsFiles(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Sli:ProjectRoot"] = Path.Combine(root, "opt", "sli"),
            ["Sli:Operations:SLI_POSTGRES_DATA_DIRECTORY"] = data,
        }).Build());
        Assert.Equal(volume, files.PostgresMount([root, volume, Path.Combine(root, "srv", "sli")]));
        Assert.Equal(root, files.PostgresMount([root, Path.Combine(root, "srv", "sli")]));
    }

    [Fact]
    public void PostgresVolumeReadsCapacityAtTheDataPath()
    {
        string root = Path.GetPathRoot(Path.GetTempPath())!;
        string data = Path.Combine(root, "srv", "sli-db", "pgdata");
        var files = new VolumeFiles(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Sli:Operations:SLI_POSTGRES_DATA_DIRECTORY"] = data,
        }).Build());

        var volume = files.PostgresVolume();

        Assert.Equal(data, files.MeasuredPath);
        Assert.Equal(23L, (long?)volume?["used_bytes"]);
        Assert.Equal(81L, (long?)volume?["free_bytes"]);
    }

    [Theory]
    [InlineData(168, 22, 26, 100, 126d)]
    [InlineData(167, 22, 26, 100, null)]
    [InlineData(24, 22, 26, 100, null)]
    [InlineData(6, 22, 26, 100, null)]
    [InlineData(168, 26, 26, 100, null)]
    [InlineData(168, 30, 26, 100, null)]
    [InlineData(168, 22, 26, 120, null)]
    public void ForecastUsesMeasuredGrowthOnTheSameVolume(
        int elapsedHours, int previousUsed, int latestUsed, int previousTotal, double? expected)
    {
        string root = Directory.CreateTempSubdirectory("sli-storage-test-").FullName;
        try
        {
            var files = new LifecycleFiles(root);
            var now = OperationsEndpointTests.Now.UtcDateTime;
            static JsonObject Volume(long total, long used, long free) => new()
            { ["mount_point"] = "/fixture/history", ["total_bytes"] = total << 30, ["used_bytes"] = used << 30, ["free_bytes"] = free << 30 };
            DatabaseSizeHistory.Record(files, now.AddHours(-elapsedHours), 10, Volume(previousTotal, previousUsed, 70));
            DatabaseSizeHistory.Record(files, now, 10, Volume(100, latestUsed, 74));
            Assert.Equal(expected, DatabaseSizeHistory.VolumeForecastDays(root, now, Volume(100, latestUsed + 2, 72)));
            Assert.Null(DatabaseSizeHistory.VolumeForecastDays(root, now.AddHours(13), Volume(100, latestUsed + 3, 71)));
        }
        finally { Directory.Delete(root, recursive: true); }
    }

    [Theory]
    [InlineData(47, null)]
    [InlineData(26, 5.2)]
    public void Forecast_caps_hot_growth_at_the_retention_plateau(long free, double? expected)
    {
        string root = Directory.CreateTempSubdirectory("sli-storage-test-").FullName;
        try
        {
            var files = new LifecycleFiles(root);
            var now = OperationsEndpointTests.Now.UtcDateTime;
            static JsonObject Volume(long used, long free) => new()
                { ["mount_point"] = "/fixture/history", ["total_bytes"] = (used + free) << 30,
                  ["used_bytes"] = used << 30, ["free_bytes"] = free << 30 };
            DatabaseSizeHistory.Record(files, now.AddDays(-7), 15, Volume(22, free + 35), 15L << 30, now.AddDays(-10));
            DatabaseSizeHistory.Record(files, now, 50, Volume(57, free), 50L << 30, now.AddDays(-10));
            Assert.Equal(expected, DatabaseSizeHistory.VolumeForecastDays(root, now, Volume(57, free), 16));
        }
        finally { Directory.Delete(root, recursive: true); }
    }

    [Fact]
    public void InboxForecastUsesAFullWeekAndRejectsNegligibleGrowth()
    {
        using var state = new Sli.Server.Tests.Storage.StorageLifecycleTests.State();
        var now = OperationsEndpointTests.Now.UtcDateTime;
        static JsonObject Volume(string path, long used) => new()
        { ["path"] = path, ["mount_point"] = "/fixture", ["total_bytes"] = 1000L << 30, ["used_bytes"] = used << 30, ["free_bytes"] = 100L << 30 };
        foreach (var (age, used) in new[] { (8, 100), (7, 400), (1, 500), (0, 540) })
            DatabaseSizeHistory.Record(state.Files, now.AddDays(-age), 10,
                storageVolumes: new JsonObject { ["inbox"] = Volume("/fixture/inbox", used) });

        Assert.Equal(5d, DatabaseSizeHistory.VolumeForecastDays(state.Path, now, Volume("/fixture/inbox", 540), storagePlace: "inbox"));
        Assert.Null(DatabaseSizeHistory.VolumeForecastDays(state.Path, now, Volume("/fixture/moved", 540), storagePlace: "inbox"));
        var next = now.AddDays(7);
        var quiet = Volume("/fixture/inbox", 540);
        quiet["used_bytes"] = (540L << 30) + 123;
        DatabaseSizeHistory.Record(state.Files, next, 10, storageVolumes: new JsonObject { ["inbox"] = quiet });
        Assert.Null(DatabaseSizeHistory.VolumeForecastDays(state.Path, next, quiet, storagePlace: "inbox"));
    }

    sealed class VolumeFiles(IConfiguration config) : OperationsFiles(config)
    {
        public string? MeasuredPath { get; private set; }

        protected override (long Available, long TotalFree, long Total) ReadPostgresDiskSpace(string path, string mount)
        {
            MeasuredPath = path;
            return (81, 82, 105);
        }
    }

    static JsonObject ArchiveRow(string root)
    {
        var row = Semantic.SemanticArchiveFixture.Authorization(root);
        row["valid"] = true;
        row["observed_at"] = DateTime.UtcNow.ToString("O");
        return row;
    }

    [Theory] [InlineData(false)] [InlineData(true)]
    public async Task ReadinessReportsForeignArchiveRootWithoutExposingPaths(bool foreign)
    {
        using var app = await OperationsEndpointTests.Start();
        string root = foreign ? (OperatingSystem.IsWindows() ? "/var/lib/sli/synthetic" : @"D:\synthetic\archive") : Path.GetTempPath();
        app.Queries.Results[OperationsService.ArchiveRootAvailabilitySql] = new JsonArray(new JsonObject { ["available"] = true });
        app.Queries.Results[OperationsService.ArchiveRootSql] = new JsonArray(ArchiveRow(root));
        using var response = await app.Client.GetAsync("/api/v1/operations/overview?view=readiness", TestContext.Current.CancellationToken);
        var body = await OperationsEndpointTests.Body(response);
        Assert.True(response.IsSuccessStatusCode);
        Assert.Equal(foreign ? "invalid_root" : "not_initialized", (string?)body["archive"]?["status"]);
        Assert.DoesNotContain(root, body["archive"]!.ToJsonString());
    }

    [Fact]
    public async Task Malformed_binding_is_unavailable_even_before_first_publication_and_does_not_disclose_metadata()
    {
        using var app = await OperationsEndpointTests.Start();
        var evidence = Storage.ArchiveVolumeTests.Evidence();
        evidence["archive_volume"]!["version"] = 2;
        var row = Storage.ArchiveVolumeTests.Admission(evidence);
        row["valid"] = true;
        row["observed_at"] = DateTime.UtcNow.ToString("O");
        app.Queries.Results[OperationsService.ArchiveRootAvailabilitySql] = new JsonArray(new JsonObject { ["available"] = true });
        app.Queries.Results[OperationsService.ArchiveRootSql] = new JsonArray(row);
        using var response = await app.Client.GetAsync("/api/v1/operations/overview?view=readiness", TestContext.Current.CancellationToken);
        var archive = (await OperationsEndpointTests.Body(response))["archive"]!.AsObject();
        Assert.Single(archive);
        Assert.Equal("volume_unavailable", archive["status"]!.GetValue<string>());
    }

    [Fact]
    public async Task Readiness_probes_only_a_bounded_manifest_sample_without_creating_or_disclosing_data()
    {
        string root = Path.Combine(Path.GetTempPath(), "sli-medium-" + Guid.NewGuid().ToString("N"));
        string path = Path.Combine(root, "published", "fixture.gz");
        using var app = await OperationsEndpointTests.Start();
        var ct = TestContext.Current.CancellationToken;
        try
        {
            app.Queries.Results[OperationsService.ArchiveRootAvailabilitySql] = new JsonArray(new JsonObject { ["available"] = true });
            async Task Status(string status, byte[] bytes)
            {
                string digest = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes));
                var row = ArchiveRow(root);
                row["object_location"] = path;
                row["compressed_bytes"] = bytes.Length;
                row["archive_sha256"] = digest;
                app.Queries.Results[OperationsService.ArchiveRootSql] = new JsonArray(row);
                using var response = await app.Client.GetAsync("/api/v1/operations/overview?view=readiness", ct);
                var archive = (await OperationsEndpointTests.Body(response))["archive"]!;
                Assert.Equal(status, archive["status"]!.ToString());
                if (status != "unavailable") Assert.False(archive["volume_bound"]!.GetValue<bool>());
                Assert.DoesNotContain("sli-medium-", archive.ToJsonString());
                Assert.DoesNotContain("fixture.gz", archive.ToJsonString());
                Assert.DoesNotContain(digest, archive.ToJsonString());
            }
            byte[] data = [1, 2, 3];
            await Status("unavailable", data);
            Assert.False(Directory.Exists(root));
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            await Status("unavailable", data);
            await File.WriteAllBytesAsync(path, data, ct);
            await Status("sample_verified", data);
            await File.WriteAllBytesAsync(path, [3, 2, 1], ct);
            await Status("unavailable", data);
            byte[] large = new byte[256 * 1024 + 1];
            await File.WriteAllBytesAsync(path, large, ct);
            large[0] = 1; // No claim about a digest outside the readiness budget.
            await Status("unverified", large);
            await File.WriteAllBytesAsync(path, data, ct);
            await Status("sample_verified", data);
        }
        finally { if (Directory.Exists(root)) Directory.Delete(root, true); }
    }

    [Fact]
    public async Task ReadinessReportsArchiveCheckFailureWithoutExposingException()
    {
        using var app = await OperationsEndpointTests.Start();
        app.Queries.FailContaining = "storage_v2_runtime_authorizations";
        using var response = await app.Client.GetAsync("/api/v1/operations/overview?view=readiness", TestContext.Current.CancellationToken);
        var body = await OperationsEndpointTests.Body(response);
        Assert.True(response.IsSuccessStatusCode);
        Assert.Equal("unavailable", (string?)body["archive"]?["status"]);
        Assert.DoesNotContain("private-db-password", body.ToJsonString());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task WorkersViewKeepsHeartbeatsAndEachHealthMeasurementIndependent(bool projectionUnavailable)
    {
        using var app = await OperationsEndpointTests.Start();
        app.Queries.FailContaining = projectionUnavailable ? "read_password_threshold_status418" : "semantic_processing_outbox";
        app.Queries.Results[OperationsService.ArchiveRootAvailabilitySql] = new JsonArray(new JsonObject { ["available"] = false });
        var observed = OperationsEndpointTests.Now.ToString("O");
        app.Queries.Workers = new JsonArray(new JsonObject
        {
            ["worker_name"] = "semantic", ["worker_id"] = "fixture-semantic", ["status"] = "running", ["heartbeat_at"] = observed,
        });
        app.Queries.Results[OperationsService.PasswordThresholdStatusSql] = new JsonArray(
            new JsonObject { ["rule_id"] = "qw.password-brute-force", ["state"] = "current", ["observed_at"] = observed },
            new JsonObject { ["rule_id"] = "qw.password-spray", ["state"] = "unknown" });
        app.Queries.Results[OperationsService.SemanticOutboxLagSql] = new JsonArray(
            new JsonObject { ["live_age_seconds"] = 301, ["backfill_age_seconds"] = 7200 });

        using var response = await app.Client.GetAsync("/api/v1/operations/overview?view=workers", TestContext.Current.CancellationToken);
        var body = await OperationsEndpointTests.Body(response);
        Assert.True(response.IsSuccessStatusCode);
        var workers = body["workers"]!.AsObject();
        Assert.Equal("ok", (string?)workers["status"]);
        var semantic = Assert.Single(workers["items"]!.AsArray(), worker => (string?)worker?["worker_name"] == "semantic");
        Assert.Equal("fixture-semantic", (string?)semantic?["worker_id"]);
        Assert.Equal("active", (string?)semantic?["state"]);

        var detection = workers["password_detection"]!.AsObject();
        var rules = detection["items"]!.AsArray();
        Assert.Equal(projectionUnavailable ? "unavailable" : "ok", (string?)detection["status"]);
        if (projectionUnavailable)
        {
            Assert.Empty(rules);
            Assert.DoesNotContain("private-db-password", body.ToJsonString());
        }
        else
        {
            Assert.Equal(new[] { "qw.password-brute-force", "qw.password-spray" }, rules.Select(row => (string?)row?["rule_id"]));
            Assert.Equal(new[] { "current", "unknown" }, rules.Select(row => (string?)row?["state"]));
        }
        var lag = workers["semantic_outbox_lag"]!.AsObject();
        Assert.Equal(projectionUnavailable ? "ok" : "unavailable", (string?)lag["status"]);
        Assert.Equal(projectionUnavailable ? 301L : (long?)null, (long?)lag["live_age_seconds"]);
        Assert.Equal(projectionUnavailable ? 7200L : (long?)null, (long?)lag["backfill_age_seconds"]);
        Assert.False(workers.ContainsKey("event_import_authorization_expiry"));

        Assert.Collection(app.Queries.Calls,
            heartbeat =>
            {
                Assert.Equal("select worker_name,worker_id,process_pid,status,phase,expected_interval_seconds,details_json,started_at,heartbeat_at from runtime_worker_heartbeats order by worker_name", heartbeat.Sql);
                Assert.Empty(heartbeat.Parameters);
            },
            availability =>
            {
                Assert.Equal(OperationsService.ArchiveRootAvailabilitySql, availability.Sql);
                Assert.Empty(availability.Parameters);
            },
            age => Assert.Equal(OperationsService.SemanticOutboxLagSql, age.Sql),
            health =>
            {
                Assert.Equal(OperationsService.PasswordThresholdStatusSql, health.Sql);
                Assert.Empty(health.Parameters);
            });
        Assert.Null(workers["semantic_queues"]);
        Assert.Null(body["storage"]);
        Assert.Null(body["postgres"]);
        Assert.Null(body["collector_health"]);
        Assert.Equal(0, app.Files.FootprintReads);
        Assert.Equal(0, app.Files.RuntimeStorageReads);
    }

    [Fact]
    public async Task StorageViewReadsOnlyReadyMeasurementsEvenWhenDatabaseIsDown()
    {
        string root = Path.GetPathRoot(Path.GetTempPath())!;
        using var app = await OperationsEndpointTests.Start(settings: new()
        {
            ["Sli:Operations:SLI_POSTGRES_DATA_DIRECTORY"] = root,
        });
        var before = Stopwatch.StartNew();
        var full = await app.Client.GetAsync("/api/v1/operations/overview", TestContext.Current.CancellationToken);
        await OperationsEndpointTests.Body(full);
        before.Stop();
        Assert.True(full.IsSuccessStatusCode);
        int fullReads = app.Queries.Reads;
        app.Queries.Reads = 0;
        app.Queries.Fail = true;
        app.Files.FootprintValue = JsonNode.Parse("""
            {"generated_at_utc":"2026-11-05T11:00:00Z","components":[{"key":"postgres_database","human":"9.0 GB","bytes":9663676416},
             {"key":"clickhouse_volume_history","human":"11 GB","bytes":11000},
             {"key":"project_root","human":"3 GB"}],
             "backups":{"last_backup_at_utc":"2026-11-13T10:00:00Z","capacity_days":7,"same_disk_as_postgres":true}}
            """)!.AsObject();
        var timer = Stopwatch.StartNew();
        var response = await app.Client.GetAsync("/api/v1/operations/overview?view=storage", TestContext.Current.CancellationToken);
        var body = await OperationsEndpointTests.Body(response);
        timer.Stop();
        Assert.True(response.IsSuccessStatusCode);
        Assert.Equal("9.0 GB", (string?)body["storage"]?["footprint"]?["components"]?[0]?["human"]);
        Assert.Equal(1000000000000L, (long?)body["storage"]?["disk_pressure"]?["disk"]?["free_bytes"]);
        Assert.Equal(root, (string?)body["storage"]?["postgres_volume"]?["mount_point"]);
        Assert.Equal("2026-11-13T10:00:00Z", (string?)body["storage"]?["footprint"]?["backups"]?["last_backup_at_utc"]);
        Assert.True((bool?)body["storage"]?["footprint"]?["backups"]?["same_disk_as_postgres"]);
        Assert.Null(body["collector_health"]); Assert.Null(body["workers"]); Assert.Null(body["plugin_pilots"]);
        Assert.Equal(0, app.Queries.Reads); Assert.Equal(0, app.Files.Scans); Assert.Equal(0, app.Files.Inventories);
        Assert.Equal(0, app.Files.RuntimeStorageReads);
        Assert.DoesNotContain("project_root", body.ToJsonString());
        Console.WriteLine($"HTTP in-memory host: full overview {before.Elapsed.TotalMilliseconds:F2} ms ({fullReads} SQL reads); storage view {timer.Elapsed.TotalMilliseconds:F2} ms (0 SQL reads)");
    }

    [Theory]
    [InlineData(1048576L, -2, true)]
    [InlineData(0L, -1, true)]
    [InlineData(null, -1, false)]
    [InlineData(-1L, -1, false)]
    [InlineData(1048576L, -25, false)]
    [InlineData(1048576L, 1, false)]
    public async Task StorageViewReadsFreshLogicalSizeWithoutPhysicalFootprint(long? bytes, int hours, bool measured)
    {
        using var state = new Sli.Server.Tests.Storage.StorageLifecycleTests.State();
        using var app = await OperationsEndpointTests.Start(settings: new() { ["Sli:DataDirectory"] = state.Path });
        app.Queries.Fail = true;
        DateTimeOffset observed = OperationsEndpointTests.Now.AddHours(hours);
        if (bytes is not null)
            state.Files.Write("storage-database-usage.json", new JsonObject {
                ["database_bytes"] = bytes, ["observed_at_utc"] = observed.ToString("O"),
            });

        using var response = await app.Client.GetAsync("/api/v1/operations/overview?view=storage", TestContext.Current.CancellationToken);
        var body = await OperationsEndpointTests.Body(response);
        Assert.True(response.IsSuccessStatusCode);
        var rows = body["storage"]!["footprint"]!["components"]!.AsArray();
        if (measured)
        {
            var row = Assert.Single(rows);
            Assert.Equal("postgres_database", (string?)row?["key"]);
            Assert.Equal(bytes, (long?)row?["bytes"]);
            Assert.Equal(bytes == 0 ? "0 B" : "1.0 MB", (string?)row?["human"]);
            Assert.Equal(observed, DateTimeOffset.Parse((string)row!["observed_at_utc"]!));
        }
        else Assert.Empty(rows);
        Assert.Equal(1000000000000L, (long?)body["storage"]?["disk_pressure"]?["disk"]?["free_bytes"]);
        Assert.Equal(0, app.Queries.Reads);
        Assert.Equal(0, app.Files.Scans);
    }

    [Theory]
    [InlineData(-3, 1048576L)]
    [InlineData(-1, 2097152L)]
    public async Task StorageViewUsesTheNewestValidLogicalMeasurement(int manualAgeHours, long expectedBytes)
    {
        using var state = new Sli.Server.Tests.Storage.StorageLifecycleTests.State();
        using var app = await OperationsEndpointTests.Start(settings: new() { ["Sli:DataDirectory"] = state.Path });
        var now = OperationsEndpointTests.Now;
        state.Files.Write("storage-database-usage.json", new JsonObject {
            ["database_bytes"] = 1048576L, ["observed_at_utc"] = now.AddHours(-2).ToString("O"),
        });
        app.Files.FootprintValue = new JsonObject {
            ["generated_at_utc"] = now.ToString("O"),
            ["components"] = new JsonArray(new JsonObject { ["key"] = "postgres_database", ["bytes"] = 2097152L }),
            ["postgres"] = new JsonObject { ["database"] = new JsonObject { ["checked_at"] = now.AddHours(manualAgeHours).ToString("O") } },
        };

        using var response = await app.Client.GetAsync("/api/v1/operations/overview?view=storage", TestContext.Current.CancellationToken);
        var body = await OperationsEndpointTests.Body(response);
        var row = Assert.Single(body["storage"]!["footprint"]!["components"]!.AsArray());
        Assert.Equal(expectedBytes, (long?)row?["bytes"]);
        Assert.Equal(0, app.Queries.Reads);
    }

    [Fact]
    public async Task GrowthViewUsesMeasurementsWithoutStartingFallbackFilesystemScans()
    {
        using var app = await OperationsEndpointTests.Start();
        var response = await app.Client.GetAsync("/api/v1/operations/overview?view=storage-growth", TestContext.Current.CancellationToken);
        var body = await OperationsEndpointTests.Body(response);
        Assert.True(response.IsSuccessStatusCode);
        Assert.Equal(1000, (long?)body["measured_growth"]?["components"]?["database_bytes"]?["bytes_per_day"]);
        Assert.Null(body["measured_growth"]?["components"]?["disk_used_bytes"]);
        Assert.Equal(0, app.Files.Scans); Assert.Equal(0, app.Files.Inventories);
        Assert.Null(body["fallback_estimate"]); Assert.Null(body["workers"]);
    }

    [Fact]
    public async Task GrowthViewDoesNotInventMeasurementsWhenDatabaseIsDown()
    {
        using var app = await OperationsEndpointTests.Start(); app.Queries.Fail = true;
        var response = await app.Client.GetAsync("/api/v1/operations/overview?view=storage-growth", TestContext.Current.CancellationToken);
        var body = await OperationsEndpointTests.Body(response);
        Assert.True(response.IsSuccessStatusCode);
        Assert.Null(body["measured_growth"]); Assert.Null(body["forecast"]);
        Assert.Equal(0, app.Files.Scans);
    }

    [Fact]
    public async Task GrowthViewPreservesMeasuredDiskGrowthAndExistingStopThresholdForecast()
    {
        using var app = await OperationsEndpointTests.Start();
        JsonObject Snapshot(int age, long database, long used) => new() {
            ["captured_at"] = OperationsEndpointTests.Now.AddDays(-age).ToString("O"),
            ["database_bytes"] = database, ["disk_used_bytes"] = used, ["disk_total_bytes"] = 100000, ["disk_free_bytes"] = 100000 - used,
            ["raw_bytes"] = 0, ["raw_archive_bytes"] = 0, ["logs_bytes"] = 0, ["reports_bytes"] = 0, ["backups_bytes"] = 0, ["artifacts_bytes"] = 0 };
        app.Queries.Results[OperationsService.StorageGrowthSql] = new JsonArray(Snapshot(0, 2000, 30000), Snapshot(1, 1000, 29000));
        var response = await app.Client.GetAsync("/api/v1/operations/overview?view=storage-growth", TestContext.Current.CancellationToken);
        var body = await OperationsEndpointTests.Body(response);
        Assert.Equal(1000, (long?)body["measured_growth"]?["components"]?["disk_used_bytes"]?["bytes_per_day"]);
        Assert.Equal(60d, (double?)body["forecast"]?["estimated_days"]);
        Assert.Equal(0, app.Files.Scans);
    }

    [Theory]
    [InlineData("storage")]
    [InlineData("storage-growth")]
    [InlineData("workers")]
    public async Task StorageViewPreservesCapabilityGate(string view)
    {
        using var app = await OperationsEndpointTests.Start(allow: false);
        var response = await app.Client.GetAsync("/api/v1/operations/overview?view=" + view, TestContext.Current.CancellationToken);
        Assert.Equal(System.Net.HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(0, app.Files.FootprintReads);
    }
}
