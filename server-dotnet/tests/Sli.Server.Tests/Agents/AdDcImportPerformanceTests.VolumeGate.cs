using System.Diagnostics;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Npgsql;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Domains;
using Sli.Server.Tests.Semantic;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed partial class AdDcImportPerformanceTests
{
    private const int VolumeSampleCeilingSeconds = 10;

    [Fact(Explicit = true)]
    public async Task One_million_unknown_logons_in_one_utc_day()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        int attempts = VolumeSetting("SLI_UNKNOWN_LOGON_ATTEMPTS", 1_000_000, 10_000, 1_000_000);
        const int batchSize = 1_024;
        var day = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-1));
        var before = await RelationSizesAsync(owner, ct);
        var clock = Stopwatch.StartNew();
        // The signed-packet test exercises transport, limits and replay. This
        // gate times the production PostgreSQL writer with admitted fixtures.
        for (int first = 0; first < attempts; first += batchSize)
        {
            int end = Math.Min(first + batchSize, attempts);
            var indices = Enumerable.Range(first, end - first).ToArray();
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                registered: first == 0 ? null : (ShortEventAdmissionPostgresTests.Agent,
                    ShortEventAdmissionPostgresTests.Agent, 900001, 1),
                packetId: Guid.NewGuid(), sequence: first / batchSize + 1, firstRecordId: first + 1,
                eventKinds: indices.Select(index => index % 2 == 0 ? 4625 : 4776).ToArray(),
                nativeTimestamps: indices.Select(index => D.Stamp(day.AddTicks(TimeSpan.TicksPerDay * index / attempts))).ToArray(),
                nativeAccounts: indices.Select(index => $"volume-no-user-{index / 200 % 20}").ToArray(),
                nativeAddresses: indices.Select(index => $"192.0.2.{index / 2 % 100 + 1}").ToArray(),
                nativeTargetSids: Enumerable.Repeat("S-1-0-0", indices.Length).ToArray(),
                nativeFailureSubStatus: "0xc0000064", nativeCredentialStatus: "0xc0000064");
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
            if (first == 0 || end / 10_000 > first / 10_000)
                VolumeProgress(FormattableString.Invariant($"Imported {end:N0} attempts in {clock.Elapsed.TotalSeconds:F1} s."));
        }
        clock.Stop();
        VolumeProgress(FormattableString.Invariant($"Ingested {attempts:N0} attempts in {clock.Elapsed.TotalSeconds:F1} s."));
        var after = await RelationSizesAsync(owner, ct);
        foreach (string table in new[] { "database", "event_hot", "event_cold_facts", "failed_logon_counts",
            "failed_logon_spray_inputs555", "failed_logon_publications535", "event_source_representations_v2",
            "storage_v2_event_identity_allocations", "normalized_events", "canonical_actions" })
            VolumeProgress(FormattableString.Invariant(
                $"{table}: {after.GetValueOrDefault(table)} bytes (+{after.GetValueOrDefault(table) - before.GetValueOrDefault(table)})"));
        await using var check = new NpgsqlCommand("""
            select sum(attempts)::bigint, count(distinct hour), max(jsonb_array_length(samples)),
                (select count(*) from public.event_hot),
                (select count(*) from public.event_source_representations_v2)
            from public.failed_logon_counts
            """, owner);
        await using var result = await check.ExecuteReaderAsync(ct);
        Assert.True(await result.ReadAsync(ct));
        Assert.Equal(attempts, result.GetInt64(0));
        Assert.Equal(24L, result.GetInt64(1));
        Assert.InRange(result.GetInt32(2), 0, 20);
        Assert.Equal(0L, result.GetInt64(3));
        Assert.Equal(0L, result.GetInt64(4));
    }

    [Fact(Explicit = true)]
    public async Task Stand_problems_queue_volume_gate()
    {
        var ct = TestContext.Current.CancellationToken;
        string root = PostCollectionPostgres.Repository();
        using var environment = new SemanticProducerPostgresTests.Admission();
        environment.Set("SLI_PLUGIN_LOCK_DIR", Path.Combine(root, "config/plugin_packages/v3"));
        environment.Set("SLI_PLUGIN_RUNTIME_DIR", null);
        await using var fixture = new SqlPostgresFixture();
        await fixture.InstallAsync(ct, throughVersion: 542); // BackfillVolumeQueue applies 543 and measures it
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var ingest = await VolumeIngest.CreateAsync(fixture, owner, environment, ct);
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        await using (var command = new NpgsqlCommand("select public.reconcile_password_detection_domain371(@agent)", app))
        {
            command.Parameters.AddWithValue("agent", Agent);
            Assert.IsType<long>(await command.ExecuteScalarAsync(ct));
        }
        var now = DateTimeOffset.UtcNow;
        // The queue groups guesses by source address. Keep the first 199 open
        // accounts distinct and reuse addresses for the closed history.
        var attempts = Enumerable.Range(1, VolumeAccounts).Select(n => new VolumeEvent(4625,
            now.AddHours(-1).AddSeconds(n), VolumeAccount(n), $"192.0.2.{(n - 1) % 254 + 1}", AccountId: n));
        foreach (var packet in attempts.Chunk(128))
            await ingest.WriteAsync(packet, "Security", ct);

        await BackfillVolumeQueue(fixture, owner, now, ct, largeQueue: true);
        await SeedVolumeJournal(owner, now, ct);
        var timings = await ReadVolume(fixture, root, now, ct, queueOnly: true);
        foreach (var timing in timings) VolumeProgress(timing.Markdown);
        Assert.All(timings, row => Assert.True(row.Passed, row.Markdown));
    }

    [Fact(Explicit = true)]
    public async Task Stand_volume_gate()
    {
        var ct = TestContext.Current.CancellationToken;
        int days = VolumeSetting("SLI_VOLUME_DAYS", 2, 1, 14);
        int hours = VolumeSetting("SLI_VOLUME_LAST_DAY_HOURS", 24, 3, 24);
        string root = PostCollectionPostgres.Repository();
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var fixture = new SqlPostgresFixture();
        await fixture.InstallAsync(ct, throughVersion: 542); // BackfillVolumeQueue applies 543 and measures it
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var probe = await fixture.Pg.OpenAsync(ct);
        await using var ingest = await VolumeIngest.CreateAsync(fixture, owner, environment, ct);
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        await using (var command = new NpgsqlCommand("""
            select public.reconcile_password_detection_domain371(@agent) =
                   (select id from domains where fqdn='example.test')
            """, app))
        {
            command.Parameters.AddWithValue("agent", Agent);
            Assert.Equal(true, await command.ExecuteScalarAsync(ct));
        }
        var before = await RelationSizesAsync(owner, ct);
        // Keep historical campaigns outside the live probe's quiet window at any ingest speed.
        long safeEnd = DateTimeOffset.UtcNow
            .AddSeconds(-PasswordAttacks.QuietSeconds).AddMinutes(-3).ToUnixTimeSeconds();
        // End just after a complete UTC journal bucket, regardless of the minute the job starts.
        const int bucketSeconds = 10 * 60;
        var end = DateTimeOffset.FromUnixTimeSeconds(safeEnd - safeEnd % bucketSeconds);
        var random = new Random(20261202);
        var clock = Stopwatch.StartNew();
        var expected = VolumeMix.ToDictionary(row => row.Kind, _ => 0);
        var unknownLogonNames = new HashSet<string>(StringComparer.Ordinal);
        int count = 0, wrongPasswords = 0;
        for (int day = days; day >= 1; day--)
        {
            var events = VolumeDay(end.AddDays(-day), random, day == 1 ? hours : 24);
            if (day == 1)
            {
                var bucket = events.Where(item => item.At >= end.AddMinutes(-10)).ToArray();
                Assert.Equal(VolumeDayCount * bucketSeconds / 86400, bucket.Length);
                Assert.True(bucket[0].At < end.AddMinutes(-10).AddSeconds(1));
                Assert.InRange(bucket[^1].At, end.AddSeconds(-1), end.AddTicks(-1));
                int matches = bucket.Count(item => item.Address == VolumeSearchAddress);
                Assert.True(matches > 0);
                VolumeProgress($"Newest ten minutes ending {end:O}: {bucket.Length} inputs, {matches} address hits.");
            }
            if (day > 1 || hours == 24) Assert.Equal(VolumeDayCount, events.Count);
            wrongPasswords += events.Count(item => item.Kind == 4625 && item.AccountId != 0);
            unknownLogonNames.UnionWith(events.Where(item => item.Kind == 4625 && item.AccountId == 0)
                .Select(item => item.Account));
            foreach (var group in events.GroupBy(item => item.Kind))
                expected[group.Key] += group.Count();
            foreach (var channel in events.GroupBy(item => item.Channel).OrderBy(group => group.Key, StringComparer.Ordinal))
            {
                foreach (var packet in channel.Chunk(128))
                {
                    await ingest.WriteAsync(packet, channel.Key, ct);
                    count += packet.Length;
                    if (count / 50_000 != (count - packet.Length) / 50_000)
                        VolumeProgress(FormattableString.Invariant($"Imported {count:N0} events in {clock.Elapsed.TotalSeconds:F1} s"));
                }
            }
        }
        string volume = FormattableString.Invariant($"Imported {count:N0} events in {clock.Elapsed.TotalSeconds:F1} s ({days - 1} full days + {hours} h).");
        VolumeProgress(volume);
        await VerifyVolume(owner, expected, wrongPasswords, unknownLogonNames.Count, ct);

        await using var runtime = PasswordProducerRuntime.Create(
            name => name == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        await using var source = new NpgsqlCommand("""
            select source::text from public.default_detection_sources() where source#>>'{scope,plugin_id}'='sli.windows.ad-dc'
            """, worker);
        var scope = PasswordScope.Read(JsonNode.Parse(Assert.IsType<string>(await source.ExecuteScalarAsync(ct)))!["scope"]);
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(Environment.GetEnvironmentVariable),
            SemanticRuntimeSettings.FindingsMode, new SemanticProductionOptions().Limit);
        var first = days == 1 ? end.AddHours(-hours) : end.AddDays(-days);
        await CatchUpVolume(owner, worker, scope, production, first.AddMinutes(1), ct);
        VolumeProgress(FormattableString.Invariant($"Password producers caught up at {clock.Elapsed.TotalSeconds:F1} s."));
        await BackfillVolumeQueue(fixture, owner, end, ct);
        var after = await RelationSizesAsync(owner, ct);
        string sizes = "| Table | Total bytes | Added bytes per event |\n| --- | ---: | ---: |\n" + string.Join('\n',
            after.Where(row => row.Key == "database" || row.Value != before.GetValueOrDefault(row.Key))
                .OrderByDescending(row => row.Value - before.GetValueOrDefault(row.Key))
                .Select(row => FormattableString.Invariant(
                    $"| {row.Key} | {row.Value} | {(row.Value - before.GetValueOrDefault(row.Key)) / (double)count:F2} |")));
        VolumeProgress(sizes);

        var timings = await ReadVolume(fixture, root, end, ct);
        timings.AddRange(await MeasureVolumeDetection(owner, probe, ingest, worker, scope, production, ct));
        string table = "| Step | Median (s) | Max (s) | Target | Result |\n| --- | ---: | ---: | --- | --- |\n" +
            string.Join('\n', timings.Select(row => row.Markdown));
        VolumeProgress(table);
        if (Environment.GetEnvironmentVariable("GITHUB_STEP_SUMMARY") is { Length: > 0 } summary)
            await File.AppendAllTextAsync(summary, $"## Stand volume gate\n\n{volume}\n\n{table}\n\n{sizes}\n", ct);
        await Reporting.JournalPagePerformanceTests.MeasureVolumeIpAsync(fixture, end, VolumeSearchAddress, ct);
        Assert.All(timings, row => Assert.True(row.Passed, row.Markdown));
    }

    private static int VolumeSetting(string name, int fallback, int min, int max)
    {
        if (Environment.GetEnvironmentVariable(name) is not { } value) return fallback;
        Assert.True(int.TryParse(value, out int result) && result >= min && result <= max,
            $"{name} must be between {min} and {max}.");
        return result;
    }

    private static void VolumeProgress(string message) => Console.WriteLine(message);

    private static async Task SeedVolumeJournal(NpgsqlConnection owner, DateTimeOffset end, CancellationToken ct)
    {
        // Migration 535 stores counted attempts per hour, source and finding.
        await using var command = new NpgsqlCommand("""
            select public.create_failed_logon_partitions535(((@end-interval '1 second') at time zone 'UTC')::date);
            with problem as (
                select id from findings where rule_code='semantic.qw.password-spray' and status in ('new','confirmed','repeated','active','review')
                order by id limit 1
            ), recorder as (
                select id,domain_id,fqdn from servers where role='domain_controller' order by id limit 1
            ), bucket as (
                select date_trunc('hour',@end-interval '1 second','UTC') as at
            )
            insert into failed_logon_counts(hour,domain_id,server_id,computer,event_kind,source,finding_id,attempts,first_at,last_at,samples)
            select bucket.at,recorder.domain_id,recorder.id,recorder.fqdn,4625,'198.51.100.'||n,problem.id,30000,
                greatest(bucket.at,@end-interval '5 minutes'),@end-interval '1 second','[]'
            from problem cross join recorder cross join bucket cross join generate_series(1,40) n;
            """, owner);
        command.Parameters.AddWithValue("end", end);
        Assert.Equal(40, await command.ExecuteNonQueryAsync(ct));
    }

    private static async Task BackfillVolumeQueue(SqlPostgresFixture fixture, NpgsqlConnection owner,
        DateTimeOffset queueEnd, CancellationToken ct, bool largeQueue = false)
    {
        await SeedVolumeFindings(owner, queueEnd, largeQueue, ct);
        var backfill = Stopwatch.StartNew();
        await fixture.Pg.ApplyFileAsync(MigrationDirectory.Read(543).Single(item => item.Version == 543).Path, null, ct);
        backfill.Stop();
        VolumeProgress(FormattableString.Invariant($"Queue migration and backfill: {backfill.Elapsed.TotalSeconds:F3} s."));
        await using var command = new NpgsqlCommand("select (select count(*) from findings)=(select count(*) from problem_queue_rows)", owner) { CommandTimeout = 0 };
        Assert.Equal(true, await command.ExecuteScalarAsync(ct));
        await using var analyze = new NpgsqlCommand("analyze", owner) { CommandTimeout = 0 };
        await analyze.ExecuteNonQueryAsync(ct);
    }

    private static async Task VerifyVolume(NpgsqlConnection owner, Dictionary<int, int> expected, int wrongPasswords,
        int unknownLogonNames, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select event_kind,sum(attempts)::bigint from (
                select event_kind,count(*) as attempts from event_hot
                where source_sha256 is not null group by event_kind
                union all
                select event_kind,sum(attempts)::bigint from public.failed_logon_counts group by event_kind
            ) stored group by event_kind order by event_kind;
            select count(*) filter (where coalesce(outcome->>'SubStatus',outcome->>'Status')='0xc000006a'),
                   count(*) filter (where coalesce(outcome->>'SubStatus',outcome->>'Status')='0xc0000064'),
                   count(distinct method#>>'{$principals,TargetUserName}')
                       filter (where event_kind=4625 and outcome->>'SubStatus'='0xc0000064')
            from event_hot where event_kind in (4625,4776) and source_sha256 is not null;
            select coalesce(sum(attempts),0)::bigint,
                   coalesce(sum(attempts) filter (where event_kind=4776),0)::bigint
            from public.failed_logon_counts where event_kind in (4625,4776);
            select count(distinct source) filter (where event_kind=4625),
                   count(distinct source) filter (where event_kind=4776)
            from (
                select event_kind,source from event_hot
                where event_kind in (4625,4776) and source_sha256 is not null
                union all
                select event_kind,nullif(source,'') from public.failed_logon_counts where event_kind in (4625,4776)
            ) stored;
            """, owner) { CommandTimeout = 0 };
        await using var rows = await command.ExecuteReaderAsync(ct);
        var actual = new List<(int Kind, long Count)>();
        while (await rows.ReadAsync(ct)) actual.Add((rows.GetInt32(0), rows.GetInt64(1)));
        Assert.Equal(expected.Where(row => row.Value != 0).OrderBy(row => row.Key)
            .Select(row => (row.Key, (long)row.Value)), actual);
        Assert.True(await rows.NextResultAsync(ct));
        Assert.True(await rows.ReadAsync(ct));
        Assert.Equal(wrongPasswords, rows.GetInt64(0));
        long storedUnknown = rows.GetInt64(1);
        Assert.Equal(unknownLogonNames, rows.GetInt64(2));
        Assert.True(await rows.NextResultAsync(ct));
        Assert.True(await rows.ReadAsync(ct));
        Assert.Equal(expected[4625] + expected[4776] - wrongPasswords, storedUnknown + rows.GetInt64(0));
        Assert.Equal(expected[4776], rows.GetInt64(1));
        Assert.True(await rows.NextResultAsync(ct));
        Assert.True(await rows.ReadAsync(ct));
        Assert.Equal(78, rows.GetInt64(0));
        Assert.Equal(13, rows.GetInt64(1));
    }

    private static async Task CatchUpVolume(NpgsqlConnection owner, NpgsqlConnection worker, PasswordScope scope,
        SemanticProduction production, DateTimeOffset firstPoll, CancellationToken ct)
    {
        // Initial activation scans a recent window. Start at the first minute of
        // the seeded timeline so the installed history lane sees the whole backlog.
        foreach (string rule in PasswordAttacks.Rules)
            await DetectionProducer.RunPasswordThreshold(worker, scope, rule, firstPoll, ct);
        await using var last = new NpgsqlCommand("""
            select max(event_id) from event_hot
            where event_kind in (4624,4625,4776) and source_sha256 is not null
            """, owner) { CommandTimeout = 0 };
        long target = Assert.IsType<long>(await last.ExecuteScalarAsync(ct));
        foreach (string rule in PasswordAttacks.Rules)
        {
            await using var checkpoint = new NpgsqlCommand("""
                select (password_state418->>'cursor')::bigint
                from semantic_identity_attack_episodes_v301
                where rule_id=@rule and entity_key=repeat('0',64) and episode_key=repeat('0',64)
                """, owner);
            checkpoint.Parameters.AddWithValue("rule", rule);
            long cursor = Assert.IsType<long>(await checkpoint.ExecuteScalarAsync(ct));
            while (cursor < target)
            {
                await DetectionProducer.RunPasswordThreshold(worker, scope, rule, DateTimeOffset.UtcNow, ct);
                await DrainVolumeRisk(production, worker, fresh: false, ct);
                long next = Assert.IsType<long>(await checkpoint.ExecuteScalarAsync(ct));
                Assert.True(next > cursor, $"{rule} history stalled at {cursor} of {target}.");
                cursor = next;
                VolumeProgress($"{rule} history cursor {cursor}/{target}");
            }
        }
        await DrainVolumeRisk(production, worker, fresh: true, ct);
        await DrainVolumeRisk(production, worker, fresh: false, ct);
    }

    private static async Task DrainVolumeRisk(SemanticProduction production, NpgsqlConnection worker, bool fresh,
        CancellationToken ct)
    {
        while (true)
        {
            var batch = await production.ProcessRisk(worker, ct, freshDetectionsOnly: fresh, passwordHistoryOnly: !fresh);
            Assert.Equal(0, batch.Number("failed"));
            if (batch.Number("claimed") == 0) return;
        }
    }

    private static async Task<List<VolumeTiming>> ReadVolume(SqlPostgresFixture fixture, string root, DateTimeOffset end,
        CancellationToken ct, bool queueOnly = false)
    {
        // The gate installs 543 independently to measure its backfill. Apply
        // the following migrations before measuring the current journal.
        await fixture.Pg.ApplyMigrationsAsync(MigrationDirectory.Read(544).Select(item => item.Path), ct);
        await using (var db = await fixture.Pg.OpenAsync(ct))
            await PostCollectionPostgres.Sql(db, """
                select public.refresh_journal_hour550(hour)
                from (select distinct hour from public.journal_hourly_dirty550) pending
                """, ct);
        string token = await fixture.SeedOwnerAsync(ct);
        string connection = new NpgsqlConnectionStringBuilder(fixture.Dsn("adlog_user")) { Pooling = true }.ConnectionString;
        using var host = new WebApplicationFactory<Program>()
            .WithWebHostBuilder(SafeTestEnvironment.ConfigureApiHost)
            .WithWebHostBuilder(b => b.ConfigureLogging(logging => logging.ClearProviders())
                .ConfigureAppConfiguration((_, config) =>
                {
                    config.Sources.Clear();
                    config.AddInMemoryCollection(new Dictionary<string, string?>
                    {
                        ["ConnectionStrings:Sli"] = connection,
                        ["Sli:AuthRequired"] = "1", ["Sli:AllowUnauthenticated"] = "0",
                        ["Sli:AuthAllowInsecureHttp"] = "1", ["Sli:OwnerSetup"] = "0",
                        ["Sli:ProjectRoot"] = root,
                        ["Sli:DataDirectory"] = Path.Combine(fixture.Pg.Root, "app-data"),
                        ["Sli:LogDirectory"] = Path.Combine(fixture.Pg.Root, "app-logs"),
                        ["Sli:Storage:HistoryReadMode"] = "disabled"
                    });
                }));
        using var client = host.CreateClient();
        client.Timeout = Timeout.InfiniteTimeSpan;
        client.DefaultRequestHeaders.Add("Cookie", "adlog_session=" + token);
        string window = $"period=custom&from={Uri.EscapeDataString(end.AddDays(-1).ToString("O"))}&to={Uri.EscapeDataString(end.ToString("O"))}&tz=UTC";
        // The 24-hour journal and searches load the visible rows before requesting period totals.
        string journal = "/api/v2/reports/events.journal/data?journal_part=rows&collapse=on&hide_open_problem_evidence=on&limit=50&" + window;
        string journalOverview = "/api/v2/reports/events.journal/data?journal_part=overview&collapse=on&limit=50&" + window;
        var results = new List<VolumeTiming>();
        const string problems = "/api/v2/reports/security.problems/data?queue_view=open&limit=50";
        string trendWindow = $"period=custom&from={Uri.EscapeDataString(end.AddDays(-7).ToString("O"))}&to={Uri.EscapeDataString(end.ToString("O"))}&tz=UTC";
        await Measure("Problems trend 7 days", "/api/v1/home/summary?contract=v5&section=trend&" + trendWindow, 7,
            median: 0.3, verify: body => {
                Assert.IsType<JsonObject>(body["open_by_severity"]);
                Assert.Contains(body["items"]!.AsArray(), bucket => bucket!["kinds"]!.AsObject().Count > 0);
            });
        VolumeProgress(results[^1].Markdown);
        if (queueOnly)
        {
            await Measure("Home 24 h with 200 open", "/api/v1/home/summary?contract=v5&" + window, null, maximum: 1,
                verify: body => Assert.Equal(200, body["problems"]!["open_count"]!.GetValue<long>()));
            string queueWindow = $"time_from={Uri.EscapeDataString(end.AddDays(-7).ToString("O"))}&time_to={Uri.EscapeDataString(end.ToString("O"))}";
            await Measure("Problems open page with 200 open", problems + "&" + queueWindow, 50, maximum: 1,
                verify: body => {
                    Assert.Equal(200, body["filtered_count"]!.GetValue<long>());
                    Assert.Equal(2, body["items"]!.AsArray().Count(row =>
                        row?["queue_attack"]?["event_count"]?.GetValue<long>() >= 1_000_000 &&
                        row?["queue_attack"]?["address_count"]?.GetValue<long>() >= 100));
                });
            await Measure("Plugin status", "/api/v1/plugins", -1, median: 0.2, maximum: 0.2);
            await Measure("Journal overview with 1.2 million attempts in one open problem", journalOverview, -1, maximum: 1,
                verify: body => {
                    Assert.Equal(1_200_000 + VolumeAccounts, body["histogram"]!["buckets"]!.AsArray().Sum(bucket => bucket!["failure"]!.GetValue<long>()));
                    Assert.Single(body["items"]!.AsArray(), row => row?["journal_problem"] is not null
                        && row["event_count"]!.GetValue<long>() >= 1_200_000);
                });
            return results;
        }
        await Measure("Home 24 h", "/api/v1/home/summary?contract=v5&" + window, null, maximum: 1);
        await Measure("Problems open page", problems, 50, maximum: 1);
        await Measure("Journal 24 h first page", journal, 50, maximum: 1);
        await Measure("Journal 24 h overview", journalOverview, 50, maximum: 1);
        await Measure("Journal account hit", journal + "&q=" + VolumeSearchAccount, -1);
        await Measure("Journal account miss", journal + "&q=volume-no-such-name", 0);
        JsonNode? firstIpPage = null;
        await Measure("Journal IP", journal + "&q=" + VolumeSearchAddress, -1, verify: body =>
        {
            var rows = body["items"]!.AsArray();
            firstIpPage ??= rows;
            Assert.True(JsonNode.DeepEquals(firstIpPage, rows), "The ordered IP page changed between samples.");
        });
        return results;

        async Task Measure(string name, string uri, int? items, double median = 1, double maximum = 2, Action<JsonNode>? verify = null)
        {
            var samples = new List<double>();
            int timeouts = 0;
            for (int attempt = 0; attempt < 3; attempt++)
            {
                var watch = Stopwatch.StartNew();
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
                // Preserve timings beyond the target and bound a stalled request
                // so the remaining measurements can still report their results.
                deadline.CancelAfter(TimeSpan.FromSeconds(VolumeSampleCeilingSeconds));
                string text;
                int status;
                try
                {
                    using var response = await client.GetAsync(uri, deadline.Token);
                    status = (int)response.StatusCode;
                    text = await response.Content.ReadAsStringAsync(deadline.Token);
                    deadline.Token.ThrowIfCancellationRequested();
                    watch.Stop();
                }
                catch (OperationCanceledException) when (deadline.IsCancellationRequested && !ct.IsCancellationRequested)
                {
                    samples.Add(double.PositiveInfinity);
                    timeouts++;
                    continue;
                }
                samples.Add(watch.Elapsed.TotalSeconds);
                var body = JsonNode.Parse(text);
                if (status == 503 && body?["error"]?.ToString() == "report_read_timeout")
                {
                    timeouts++;
                    continue;
                }
                Assert.True(status is >= 200 and < 300, $"{name}: HTTP {status} {text}");
                verify?.Invoke(body!);
                if (items is null)
                {
                    Assert.NotEmpty(body!["problems"]!["items"]!.AsArray());
                    Assert.NotNull(body["changes"]?["items"]);
                    if (body?["readers"] is JsonArray readers)
                    {
                        if (readers.Any(reader => reader?["reason"]?.ToString() == "read_timeout"))
                        {
                            timeouts++;
                            continue;
                        }
                        Assert.DoesNotContain(readers, reader => reader?["state"]?.ToString() == "error");
                    }
                }
                else
                {
                    var page = Assert.IsType<JsonArray>(body?["items"]);
                    if (items == -1) Assert.NotEmpty(page);
                    else Assert.Equal(items.Value, page.Count);
                }
            }
            samples.Sort();
            results.Add(new(name, samples[1], samples[2], FormattableString.Invariant($"median < {median:F1} s, max < {maximum:F1} s"),
                timeouts == 0 && samples[1] < median && samples[2] < maximum, timeouts == 0 ? null : $"{timeouts}/3 read timeouts"));
        }
    }

    private sealed record VolumeTiming(string Step, double? Median, double? Max, string Target, bool Passed, string? Detail = null)
    {
        internal string Markdown => FormattableString.Invariant(
            $"| {Step} | {Format(Median)} | {Format(Max)} | {Target} | {(Passed ? "PASS" : "FAIL")}{(Detail is null ? "" : $" ({Detail})")} |");
        private static string Format(double? seconds) => seconds == double.PositiveInfinity
            ? $"≥{VolumeSampleCeilingSeconds}"
            : seconds?.ToString("F3", System.Globalization.CultureInfo.InvariantCulture) ?? "—";
    }
}
