using System.Diagnostics;
using System.Globalization;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Npgsql;
using Sli.Server.Access;
using Sli.Server.Auth;
using Sli.Server.Infrastructure;
using Sli.Server.Reporting;
using Sli.Server.Reporting.V2;
using Sli.Server.Semantic;
using Sli.Server.Storage.EventReports;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Reporting;

public sealed class JournalPagePerformanceTests(ITestOutputHelper output, JournalPagePerformanceTests.SeededDatabases databases)
    : IClassFixture<JournalPagePerformanceTests.SeededDatabases>
{
    public sealed class SeededDatabases : IAsyncDisposable
    {
        private readonly Lazy<Task<(SqlPostgresFixture Fixture, DateTimeOffset End)>> full = new(() => CreateAsync(500000));
        private readonly Lazy<Task<(SqlPostgresFixture Fixture, DateTimeOffset End)>> recent = new(() => CreateAsync(120000));

        internal Task<DateTimeOffset> StartFullCopyAsync(SqlPostgresFixture fixture, CancellationToken ct) =>
            StartCopyAsync(fixture, full.Value, ct);

        internal Task<DateTimeOffset> StartRecentCopyAsync(SqlPostgresFixture fixture, CancellationToken ct) =>
            StartCopyAsync(fixture, recent.Value, ct);

        private static async Task<DateTimeOffset> StartCopyAsync(SqlPostgresFixture fixture,
            Task<(SqlPostgresFixture Fixture, DateTimeOffset End)> template, CancellationToken ct)
        {
            var (source, end) = await template.WaitAsync(ct);
            await fixture.Pg.StartAsync(ct, source.Pg.DataDirectory);
            return end;
        }

        private static async Task<(SqlPostgresFixture Fixture, DateTimeOffset End)> CreateAsync(int bulkEvents)
        {
            var fixture = new SqlPostgresFixture();
            try
            {
                await fixture.StartAsync(CancellationToken.None);
                var end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
                await SeedAsync(fixture, end, CancellationToken.None, bulkEvents);
                await fixture.Pg.FreezeTemplateAsync(CancellationToken.None);
                return (fixture, end);
            }
            catch
            {
                await fixture.DisposeAsync();
                throw;
            }
        }

        public async ValueTask DisposeAsync() => await Task.WhenAll(DisposeAsync(full), DisposeAsync(recent));

        private static async Task DisposeAsync(Lazy<Task<(SqlPostgresFixture Fixture, DateTimeOffset End)>> template)
        {
            if (!template.IsValueCreated) return;
            SqlPostgresFixture fixture;
            try { (fixture, _) = await template.Value; }
            catch { return; } // Setup already attempted cleanup and reported the failure.
            await fixture.DisposeAsync();
        }
    }

    private sealed class Connections(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public Task<NpgsqlConnection> OpenAsync(CancellationToken ct) => fixture.Pg.OpenAsync(ct, "adlog_user");
    }

    private sealed class ExistingConnection(NpgsqlConnection connection) : IPostgresConnectionFactory
    {
        public Task<NpgsqlConnection> OpenAsync(CancellationToken ct) => Task.FromResult(connection);
    }

    private sealed record Measurement(string Statement, long Blocks, double Milliseconds, string[] Indexes);

    private sealed class PlannedConnections(SqlPostgresFixture fixture, bool nested = false, bool trace = false) : IPostgresConnectionFactory
    {
        internal List<JsonObject> Statements { get; } = [];
        internal List<(string Sql, double Milliseconds)> Commands { get; } = [];

        public async Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
        {
            var db = await fixture.Pg.OpenAsync(ct);
            try
            {
                await PostCollectionPostgres.Sql(db, $"""
                    load 'auto_explain';
                    set auto_explain.log_analyze=on;
                    set auto_explain.log_buffers=on;
                    set auto_explain.log_timing=off;
                    set auto_explain.log_format='json';
                    set auto_explain.log_level='notice';
                    set auto_explain.log_nested_statements={(nested ? "on" : "off")};
                    set auto_explain.log_min_duration=0;
                    {(trace ? "set client_min_messages=log; set log_parameter_max_length=0; set log_min_duration_statement=0;" : "")}
                    set session authorization adlog_user;
                    """, ct);
                db.Notice += (_, args) =>
                {
                    string message = args.Notice.MessageText;
                    const string marker = "plan:\n";
                    int json = message.IndexOf(marker, StringComparison.Ordinal);
                    if (message.StartsWith("duration:", StringComparison.Ordinal) && json >= 0)
                    {
                        var parsed = JsonNode.Parse(message[(json + marker.Length)..])!;
                        var statement = parsed is JsonArray array ? array.Single()!.AsObject() : parsed.AsObject();
                        statement["Execution Time"] = double.Parse(message[10..message.IndexOf(" ms", StringComparison.Ordinal)],
                            CultureInfo.InvariantCulture);
                        Statements.Add(statement);
                    }
                    else if (trace && message.StartsWith("duration:", StringComparison.Ordinal))
                    {
                        int milliseconds = message.IndexOf(" ms", StringComparison.Ordinal);
                        string command = message[(milliseconds + 3)..].TrimStart();
                        if (command.StartsWith("execute ", StringComparison.Ordinal) || command.StartsWith("statement:", StringComparison.Ordinal))
                            Commands.Add((command[(command.IndexOf(':') + 1)..].TrimStart(),
                                double.Parse(message[10..milliseconds], CultureInfo.InvariantCulture)));
                    }
                };
                return db;
            }
            catch
            {
                await db.DisposeAsync();
                throw;
            }
        }
    }

    private sealed class MeasuredSession(IReportSession inner, List<Measurement> measurements, Action<string, JsonNode>? plan = null) : IReportSession
    {
        public async Task<IReadOnlyList<JsonObject>> QueryAsync(string sql, IReadOnlyList<object?> values, CancellationToken ct)
        {
            bool textWindows = sql.StartsWith("select max(time_created_utc) as window_event", StringComparison.Ordinal);
            bool seek = textWindows || sql.StartsWith("select greatest(", StringComparison.Ordinal);
            if (seek || sql.StartsWith("with short_events", StringComparison.Ordinal))
            {
                string name = textWindows ? "Seek text windows" : seek ? "Seek window" : "Read rows";
                var explanation = (await inner.QueryAsync(Explain + sql, values, ct)).Single()["QUERY PLAN"]![0]!;
                measurements.Add(Measure(name, explanation));
                if (plan is not null)
                {
                    plan(name, explanation);
                    var timed = Explain.Replace("timing off", "timing on", StringComparison.Ordinal);
                    plan(name, (await inner.QueryAsync(timed + sql, values, ct)).Single()["QUERY PLAN"]![0]!);
                }
            }
            return await inner.QueryAsync(sql, values, ct);
        }

        public Task CommitAsync(CancellationToken ct) => inner.CommitAsync(ct);
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    internal static async Task MeasureVolumeIpAsync(SqlPostgresFixture fixture, DateTimeOffset end, string address, CancellationToken ct)
    {
        var facts = EventsJournalSemanticsTests.WithQueue(EventsJournalSemanticsTests.Facts());
        var access = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
        var measurements = new List<Measurement>();
        await using var db = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
        var session = new MeasuredSession(db, measurements, (name, explanation) =>
        {
            var root = explanation["Plan"]!;
            bool timed = root["Actual Total Time"] is not null;
            Console.WriteLine(FormattableString.Invariant($"{name} timing={timed} execution={Number(explanation, "Execution Time"):F2} ms"));
            foreach (var node in PlanNodes(root))
            {
                double loops = Number(node, "Actual Loops");
                double ms = Number(node, "Actual Total Time") * loops;
                if (loops == 0 || timed && ms < 1) continue;
                string label = $"{node["Node Type"]} {node["Subplan Name"] ?? node["Alias"]}";
                string buffers = $"hits={Number(node, "Shared Hit Blocks")} reads={Number(node, "Shared Read Blocks")}";
                string temp = $"temp={Number(node, "Temp Read Blocks")}/{Number(node, "Temp Written Blocks")}";
                string elapsed = timed ? FormattableString.Invariant($" ms={ms:F2}") : "";
                Console.WriteLine($"  {label} rows={Number(node, "Actual Rows")} loops={loops} {buffers} {temp}{elapsed}");
            }
        });
        var page = await ReadAsync(session, Options with { Domain = null, PageOnly = true, Part = JournalPart.Rows,
            IncludePeriodMetadata = true, HideOpenEvidenceFor = access }, end.AddDays(-1), end, end.AddDays(-14), ct, term: address);
        Assert.NotEmpty(page["items"]!.AsArray());
        Assert.Contains(measurements, m => m.Statement == "Seek text windows");
        Assert.Contains(measurements, m => m.Statement == "Read rows");
    }

    private sealed class SearchTimings(IReportDatabase database, ITestOutputHelper output) : IReportDatabase
    {
        public async Task<IReportSession> OpenAsync(bool write, CancellationToken ct) =>
            new SearchSession(await database.OpenAsync(write, ct), output);

        private sealed class SearchSession(IReportSession session, ITestOutputHelper output) : IReportSession
        {
            public async Task<IReadOnlyList<JsonObject>> QueryAsync(string sql, IReadOnlyList<object?> values, CancellationToken ct)
            {
                var clock = Stopwatch.StartNew();
                try { return await session.QueryAsync(sql, values, ct); }
                finally
                {
                    string stage = IsOverviewPage(sql) ? "overview page"
                        : sql.StartsWith("with retained_validation", StringComparison.Ordinal) ? "validation totals"
                        : sql.StartsWith("with short_events as not materialized", StringComparison.Ordinal) ? "overview metadata"
                        : sql.StartsWith("with short_events", StringComparison.Ordinal) ? "window rows"
                        : sql.StartsWith("select greatest", StringComparison.Ordinal) ? "seek"
                        : sql.StartsWith("select max(time_created_utc) as window_event", StringComparison.Ordinal) ? "remaining text windows"
                        : sql.StartsWith("set local", StringComparison.Ordinal) ? "setup" : "recorder lookup";
                    output.WriteLine(FormattableString.Invariant($"  journal {stage}: {clock.Elapsed.TotalMilliseconds:F1} ms"));
                }
            }
            public Task CommitAsync(CancellationToken ct) => session.CommitAsync(ct);
            public ValueTask DisposeAsync() => session.DisposeAsync();
        }
    }

    private sealed class TrackedSearchSession(IReportSession session) : IReportSession
    {
        internal List<TimeSpan> SeekRanges { get; } = [];
        internal int WindowReads { get; private set; }
        internal int RemainingPeriodReads { get; private set; }

        public Task<IReadOnlyList<JsonObject>> QueryAsync(string sql, IReadOnlyList<object?> values, CancellationToken ct)
        {
            if (sql.StartsWith("select greatest(", StringComparison.Ordinal))
                SeekRanges.Add((DateTimeOffset)values[1]! - (DateTimeOffset)values[0]!);
            if (sql.StartsWith("with short_events", StringComparison.Ordinal))
                WindowReads++;
            if (sql.StartsWith("select max(time_created_utc) as window_event", StringComparison.Ordinal))
                RemainingPeriodReads++;
            return session.QueryAsync(sql, values, ct);
        }

        public Task CommitAsync(CancellationToken ct) => session.CommitAsync(ct);
        public ValueTask DisposeAsync() => session.DisposeAsync();
    }

    private const string Explain = "explain (analyze, buffers, timing off, serialize text, format json) ";
    private static readonly (string Label, int Hours)[] Periods = [("2 h", 2), ("24 h", 24), ("7 d", 168)];
    private static readonly JournalOptions Options = new(true, null, null, "all", "", "", 1);

    [Fact]
    public async Task Mixed_retention_pages_stop_on_the_newest_day_and_match_the_full_journal()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero).AddHours(12);
        var boundary = end.AddHours(-12).AddDays(-14);
        await using (var db = await fixture.Pg.OpenAsync(ct))
        await using (var seed = new NpgsqlCommand("""
            insert into servers(id,domain_id,hostname,fqdn,role) values(900001,1,'dc01','dc01.example.test','domain_controller');
            select create_event_storage_partitions((@end at time zone 'UTC')::date-30,(@end at time zone 'UTC')::date);
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            select n, @end - n*interval '1 second',4624,1,'user-'||n,'192.0.2.10','dc01.example.test',
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}','{}','{"LogonType":"3"}'
            from generate_series(1,120) n;
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            select 1000+n*10+s, @end-interval '12 hours'-n*interval '1 day'+s*interval '1 second',4625,1,
                'repeat-user','192.0.2.11','dc01.example.test',
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}',
                '{"Status":"0xc000006a"}','{"LogonType":"3"}'
            from generate_series(1,13) n cross join unnest(array[-2,-1,1,2]) s;
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            select 5000+n,@end-interval '20 days'-n*interval '1 second',4624,1,'cold-user',
                case when n=1 then '198.51.100.42' else '198.51.100.20' end,'dc01.example.test',
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}','{}','{}'
            from generate_series(1,1200) n;
            -- Keep the address hit on the compatibility path. Fill the
            -- surrounding facts as the upgrade does, before testing pruning.
            update event_cold_facts c set journal_search=journal_event_search542(row(c.*)::event_hot)
                where event_id<>5001;
            select gin_clean_pending_list(i.indexrelid) from pg_index i join pg_class t on t.oid=i.indrelid
                join pg_class idx on idx.oid=i.indexrelid join pg_am am on am.oid=idx.relam
                where t.relname like 'event_cold_facts_m%' and am.amname='gin';
            insert into event_cold_daily(day,grouping_key,event_kind,domain_id,actor,source,computer,method,outcome,event_count,first_seen_utc,last_seen_utc)
            select (@end at time zone 'UTC')::date-30,sha256(convert_to('daily-'||n,'UTF8')),4624,1,'daily-user-'||n,'198.51.100.42','dc01.example.test',
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}','{}',8,
                @end-interval '30 days',@end-interval '30 days'+interval '1 hour' from generate_series(1,2) n;
            analyze event_hot;
            analyze event_cold_facts;
            """, db))
        {
            seed.Parameters.AddWithValue("end", end);
            await seed.ExecuteNonQueryAsync(ct);
        }
        var plans = new PlannedConnections(fixture);
        await using var session = await new ReportDatabase(plans).OpenAsync(false, ct);
        IEnumerable<JsonNode> Scans() => plans.Statements.SelectMany(s => PlanNodes(s["Plan"]!))
            .Where(n => n.Number("Actual Loops") > 0);
        // A notice for the previous command can arrive with the next read.
        async Task FlushPlans() => await session.QueryAsync("select 1", [], ct);
        foreach (bool collapse in new[] { true, false })
        {
            var options = Options with { Collapse = collapse, Domain = null, PageOnly = true };
            await FlushPlans();
            plans.Statements.Clear();
            var first = await ReadAsync(session, options, end.AddDays(-30), end, boundary, ct);
            var second = await ReadAsync(session, options, end.AddDays(-30), end, boundary, ct, first.Text("next_cursor"));
            await FlushPlans();
            Assert.Equal(Enumerable.Range(1, 100).Select(i => (long)i),
                first.Array("items").Concat(second.Array("items")).Select(row => row.Number("id")));
            var partitions = Scans().Select(n => n.Text("Relation Name")).OfType<string>()
                .Where(name => name.StartsWith("event_hot_d", StringComparison.Ordinal)).ToArray();
            Assert.NotEmpty(partitions);
            Assert.All(partitions, name => Assert.Equal("event_hot_d" + end.ToString("yyyyMMdd", CultureInfo.InvariantCulture), name));

            var sparseEnd = end.AddHours(-12);
            string? cursor = null;
            for (int page = 0; page < 2; page++)
            {
                var actual = await ReadAsync(session, options, end.AddDays(-30), sparseEnd, boundary, ct, cursor, limit: 7);
                var full = await ReadAsync(session, options with { PageOnly = false }, end.AddDays(-30), sparseEnd, boundary, ct, cursor, limit: 7);
                Assert.True(JsonNode.DeepEquals(full["items"], actual["items"]));
                Assert.All(actual.Array("items"), row => Assert.Equal(collapse ? 2L : 1L, row.Number("event_count")));
                Assert.True(actual.Flag("has_more"));
                Assert.Equal(full.Text("next_cursor"), actual.Text("next_cursor"));
                cursor = actual.Text("next_cursor");
            }
        }

        var daily = Options with { Domain = null, PageOnly = true };
        var firstDay = end.AddDays(-30);
        var dayOne = await ReadAsync(session, daily, firstDay, firstDay.AddHours(2), boundary, ct, limit: 1);
        var dayTwo = await ReadAsync(session, daily, firstDay, firstDay.AddHours(2), boundary, ct, dayOne.Text("next_cursor"), limit: 1);
        var allDaily = await ReadAsync(session, daily with { PageOnly = false }, firstDay, firstDay.AddHours(2), boundary, ct);
        Assert.True(dayOne.Flag("has_more"));
        Assert.False(dayTwo.Flag("has_more"));
        Assert.True(JsonNode.DeepEquals(allDaily.Array("items")[0], dayOne.Array("items").Single()));
        Assert.True(JsonNode.DeepEquals(allDaily.Array("items")[1], dayTwo.Array("items").Single()));

        foreach (string ip in new[] { "192.0.2.11", "198.51.100.42", "203.0.113.99" })
        {
            var query = new Dictionary<string, string> { ["q"] = ip, ["time_from"] = end.AddDays(-30).ToString("O"),
                ["time_to"] = end.ToString("O") };
            Task<JsonObject> Search(bool pageOnly, JournalPart part = JournalPart.Full) => JournalPage.ReadAsync(session, new ReportQuery(), "", new JsonObject(),
                ["id", "event_id", "time_created_utc", "channel", "subject_user_name", "target_user_name"], query,
                Options with { Domain = null, PageOnly = pageOnly, Part = part, IncludePeriodMetadata = true }, 5, boundary, ct);
            var full = await Search(false);
            await FlushPlans();
            plans.Statements.Clear();
            var actual = await Search(true);
            await FlushPlans();
            Assert.True(JsonNode.DeepEquals(full["items"], actual["items"]));
            Assert.Equal(full.Text("next_cursor"), actual.Text("next_cursor"));
            Assert.Equal(ip == "203.0.113.99" ? 0 : ip == "198.51.100.42" ? 3 : 5, actual.Array("items").Count);
            var archiveScans = Scans().Where(n => n.Text("Relation Name")?.StartsWith("event_cold_facts_m",
                StringComparison.Ordinal) == true).ToArray();
            if (ip == "198.51.100.42") Assert.NotEmpty(archiveScans);
            Assert.True(archiveScans.Sum(RowsExamined) < 1200, "Address search scanned the entire cold partition.");
            var summary = await Search(false, JournalPart.Summary);
            foreach (string field in new[] { "journal_counts", "journal_event_count", "filtered_count" })
                Assert.True(JsonNode.DeepEquals(full[field], summary[field]), field);
        }
        var facts = EventsJournalSemanticsTests.WithQueue(EventsJournalSemanticsTests.Facts());
        var access = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
        var overview = Options with { Domain = null, Overview = new(access, false), IncludePeriodMetadata = true, Part = JournalPart.Overview };
        var pageResult = await ReadAsync(session, overview, end.AddDays(-30), end, boundary, ct);
        Assert.True(pageResult.Flag("journal_summary_pending"));
        Assert.Null(pageResult["histogram"]);
        Assert.Equal(50, pageResult.Array("items").Count);
        var totals = await ReadAsync(session, overview with { Part = JournalPart.OverviewSummary }, end.AddDays(-30), end, boundary, ct);
        Assert.Empty(totals.Array("items"));
        Assert.Equal(1336, totals["histogram"].Array("buckets").Sum(bucket => bucket.Number("success")));
        Assert.Equal(52, totals["histogram"].Array("buckets").Sum(bucket => bucket.Number("failure")));
    }

    [Fact]
    public async Task Hot_overview_first_page_fits_the_read_and_statement_budgets()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        var end = await databases.StartFullCopyAsync(fixture, ct);
        await using (var db = await fixture.Pg.OpenAsync(ct))
        await using (var seed = new NpgsqlCommand("""
            insert into event_cold_facts select * from event_hot;
            analyze event_cold_facts;
            select public.refresh_journal_hour550(hour)
            from (select distinct hour from public.journal_hourly_dirty550) pending
            """, db) { CommandTimeout = 0 })
        {
            await seed.ExecuteNonQueryAsync(ct);
        }

        var plans = new PlannedConnections(fixture, trace: true);
        await using var host = await StartOverviewHost(plans);
        await fixture.Pg.RestartExistingAsync(ct);
        var clock = Stopwatch.StartNew();
        using var response = await host.Client.GetAsync(OverviewPath(end), ct);
        var body = await ReportFixture.Body(response);
        clock.Stop();
        output.WriteLine(FormattableString.Invariant($"500,003 hot events, 24 h, profiled overview: {clock.Elapsed.TotalMilliseconds:F1} ms"));
        foreach (var group in plans.Commands.GroupBy(statement => FirstLine(statement.Sql)))
        {
            var explained = plans.Statements.Where(statement => FirstLine(statement.Text("Query Text")) == group.Key).ToArray();
            output.WriteLine(FormattableString.Invariant(
                $"| {group.Key} | {group.Count()} | {group.Sum(statement => statement.Milliseconds):F1} | {explained.Sum(statement => statement["Plan"].Number("Shared Read Blocks"))} | {explained.Sum(statement => statement["Plan"].Number("Shared Hit Blocks"))} |"));
        }

        await using var plainHost = await StartOverviewHost(new Connections(fixture));
        await fixture.Pg.RestartExistingAsync(ct);
        clock.Restart();
        using var plainResponse = await plainHost.Client.GetAsync(OverviewPath(end), ct);
        var plainBody = await ReportFixture.Body(plainResponse);
        clock.Stop();
        output.WriteLine(FormattableString.Invariant($"500,003 hot events, 24 h, first overview: {clock.Elapsed.TotalMilliseconds:F1} ms"));
        Assert.True(response.IsSuccessStatusCode, body.ToJsonString());
        Assert.True(plainResponse.IsSuccessStatusCode, plainBody.ToJsonString());
        foreach (string key in new[] { "items", "histogram", "journal_change_count", "has_more", "next_cursor" })
            Assert.True(JsonNode.DeepEquals(body[key], plainBody[key]), $"Profiling changed {key}.");
        Assert.Equal(50, body.Array("items").Count);
        Assert.Contains(body.Array("items"), row => row?["journal_problem"] is not null);
        var problem = Assert.Single(body.Array("items"), row => row?["journal_problem"] is not null)!;
        Assert.Equal(50001, problem.Number("event_count"));
        Assert.Equal(2, problem["journal_problem"].Number("address_count"));
        var buckets = body["histogram"].Array("buckets");
        Assert.Equal(24, buckets.Count);
        Assert.Equal(447015, buckets.Sum(bucket => bucket.Number("success")));
        Assert.Equal(1993, buckets.Sum(bucket => bucket.Number("failure")));
        Assert.Equal(0, body.Number("journal_change_count")); // This caller lacks Domain changes access.
        Assert.InRange(plans.Commands.Count, 6, 20);
        Assert.Equal(6, plans.Statements.Count);
        var page = Assert.Single(plans.Statements, statement => IsOverviewPage(statement.Text("Query Text")));
        Assert.InRange(page["Plan"].Number("Shared Hit Blocks") + page["Plan"].Number("Shared Read Blocks"), 1, 15000);
        var metadata = Assert.Single(plans.Statements, statement =>
            statement.Text("Query Text").StartsWith("with short_events as not materialized", StringComparison.Ordinal));
        Assert.InRange(metadata["Plan"].Number("Shared Read Blocks"), 1, 25000);
        var scans = plans.Statements.SelectMany(statement => PlanNodes(statement["Plan"]!))
            .Where(node => node.Number("Actual Loops") > 0 && node["Relation Name"] is not null).ToArray();
        Assert.DoesNotContain(scans, node => node["Relation Name"]!.ToString().StartsWith("event_cold_facts", StringComparison.Ordinal));
        string expectedPartition = "event_hot_d" + end.AddDays(-1).ToString("yyyyMMdd", CultureInfo.InvariantCulture);
        var hotScans = scans.Where(node => node["Relation Name"]!.ToString().StartsWith("event_hot_d", StringComparison.Ordinal)).ToArray();
        Assert.NotEmpty(hotScans);
        Assert.All(hotScans, node => Assert.Equal(expectedPartition, node.Text("Relation Name")));
        Assert.Contains(scans, node => node.Text("Relation Name") == "journal_codes629");
        Assert.DoesNotContain(hotScans, node => RowsExamined(node) >= 400000);

        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(2), $"Overview took {clock.Elapsed.TotalMilliseconds:F1} ms");

        static string FirstLine(string sql) => sql.Split('\n', 2)[0].Trim();
    }

    private static bool IsOverviewPage(string sql) => sql.StartsWith("with recursive journal_overview_problems", StringComparison.Ordinal)
        || sql.StartsWith("with journal_overview_problems", StringComparison.Ordinal);

    [Fact]
    public async Task Search_waits_for_sql_and_an_aborted_search_releases_the_wait()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var host = await StartOverviewHost(new Connections(fixture));
        await using var db = await fixture.Pg.OpenAsync(ct);
        await using var blocker = await fixture.Pg.OpenAsync(ct);
        var end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        await SeedAsync(fixture, end, ct, bulkEvents: 0);
        foreach (bool cancel in new[] { false, true })
        {
            await using var transaction = await blocker.BeginTransactionAsync(ct);
            await PostCollectionPostgres.Sql(blocker, "lock table event_hot in access exclusive mode", ct);
            using var abort = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var request = host.Client.GetAsync(OverviewPath(end, "rows") + "&q=missing-example", abort.Token);
            await using var activity = new NpgsqlCommand("""
                select pid from pg_stat_activity where state='active' and wait_event_type='Lock'
                    and query like '%event_hot%' and datname=current_database()
                """, db);
            using var observe = CancellationTokenSource.CreateLinkedTokenSource(ct);
            observe.CancelAfter(TimeSpan.FromSeconds(15));
            int? pid;
            while ((pid = (int?)await activity.ExecuteScalarAsync(observe.Token)) is null)
            {
                Assert.False(request.IsCompleted);
                await Task.Delay(20, observe.Token);
            }
            if (cancel)
            {
                abort.Cancel();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => request.WaitAsync(observe.Token));
                activity.CommandText = "select exists(select from pg_stat_activity where pid=@pid and state='active')";
                activity.Parameters.AddWithValue("pid", pid.Value);
                while ((bool)(await activity.ExecuteScalarAsync(observe.Token))!)
                    await Task.Delay(20, observe.Token);
            }
            else
            {
                await Task.Delay(2100, ct);
                await transaction.RollbackAsync(ct);
                using var response = await request;
                response.EnsureSuccessStatusCode();
                Assert.Empty((await ReportFixture.Body(response))["items"]!.AsArray());
            }
        }
    }

    [Fact]
    public async Task Aborting_an_overview_cancels_its_inflight_postgres_statement()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        await SeedAsync(fixture, end, ct, bulkEvents: 0);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await using var blocker = await fixture.Pg.OpenAsync(ct);
        await using var transaction = await blocker.BeginTransactionAsync(ct);
        await PostCollectionPostgres.Sql(blocker, "lock table finding_event_copies337 in access exclusive mode", ct);
        await using var host = await StartOverviewHost(new Connections(fixture));
        using var abort = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var request = host.Client.GetAsync(OverviewPath(end), abort.Token);
        try
        {
            await using var activity = new NpgsqlCommand("""
                select pid from pg_stat_activity
                where state='active' and wait_event_type='Lock'
                  and query like 'with short_events as not materialized%'
                """, db);
            int? pid = null;
            using (var observe = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                observe.CancelAfter(TimeSpan.FromSeconds(10));
                while (pid is null)
                {
                    Assert.False(request.IsCompleted, "The request completed before PostgreSQL reached the blocked overview statement.");
                    pid = (int?)await activity.ExecuteScalarAsync(observe.Token);
                    if (pid is null) await Task.Delay(20, observe.Token);
                }
            }

            using var canceled = CancellationTokenSource.CreateLinkedTokenSource(ct);
            canceled.CancelAfter(TimeSpan.FromSeconds(2));
            abort.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => request.WaitAsync(canceled.Token));
            activity.CommandText = "select exists(select 1 from pg_stat_activity where pid=@pid and state='active')";
            activity.Parameters.AddWithValue("pid", pid.Value);
            while ((bool)(await activity.ExecuteScalarAsync(canceled.Token))!)
                await Task.Delay(20, canceled.Token);
        }
        finally
        {
            await transaction.RollbackAsync(ct);
        }
    }

    [Fact]
    public async Task Startup_reads_each_active_domain_once()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await SeedAsync(fixture, DateTimeOffset.UtcNow, ct, 100);
        await using (var db = await fixture.Pg.OpenAsync(ct))
            await PostCollectionPostgres.Sql(db, """
                insert into domains(id,forest_id,fqdn,is_archived)
                select v.id,d.forest_id,v.name,v.archived from domains d cross join
                    (values (2,'second.example.test',false),(3,'old.example.test',true)) v(id,name,archived)
                where d.id=1
                """, ct);
        await WarmAsync(new Connections(fixture), [1, 2], ct);
    }

    private sealed class RecordingJournal(EventsJournalReader reader, List<long> reads) : IReportV2Reader
    {
        public string OwnerId => reader.OwnerId;
        public bool Handles(string key) => reader.Handles(key);
        public async Task<JsonObject> QueryAsync(ReportQueryContext context, CancellationToken ct)
        {
            var result = await reader.QueryAsync(context, ct);
            reads.Add(context.Params.Number("domain"));
            return result;
        }
    }

    private async Task WarmAsync(Connections connections, long[] expected, CancellationToken ct)
    {
        var reads = new List<long>();
        using var app = new HostBuilder().ConfigureServices(services =>
        {
            services.AddSingleton(TimeProvider.System);
            services.AddSingleton<IPostgresConnectionFactory>(connections);
            services.AddReportStudio();
            services.AddSingleton<IReportDefinitionRegistry, ReportDefinitionRegistry>();
            services.AddSingleton<IReportCatalogProvider>(new ReportRuleCatalog(new PluginGenerationReader(null)));
            services.AddSingleton<IReportV2Metadata>(new ReportFixture.Metadata());
            services.AddSingleton<IReportDomains>(new ReportFixture.Domains());
            services.AddScoped<ReportV2Dispatcher>();
            services.AddScoped<IReportV2Reader>(s => new RecordingJournal(new EventsJournalReader(s.GetRequiredService<ReportRunner>(),
                s.GetRequiredService<IAccessFactsRepository>(), new SemanticDatabase(connections), null!), reads));
            services.AddSingleton<JournalWarmupService>();
            services.AddHostedService(s => s.GetRequiredService<JournalWarmupService>());
            services.AddScoped<IReportDatabase>(_ => new SearchTimings(new ReportDatabase(connections), output));
        }).Build();
        await app.StartAsync(ct);
        var service = app.Services.GetRequiredService<JournalWarmupService>();
        await service.ExecuteTask!.WaitAsync(ct);
        await app.StopAsync(ct);
        Assert.Equal(expected, reads);
    }

    [Fact(Explicit = true)]
    public Task Journal_startup_volume() => MeasureStartupAsync(true);

    [Fact(Explicit = true)]
    public Task Journal_startup_baseline() => MeasureStartupAsync(false);

    private async Task MeasureStartupAsync(bool warm)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var end = DateTimeOffset.UtcNow;
        await SeedAsync(fixture, end, ct, 500000);
        var connections = new Connections(fixture);
        if (warm) await WarmAsync(connections, [1], ct);
        var facts = EventsJournalSemanticsTests.WithQueue(EventsJournalSemanticsTests.Facts());
        var reader = new EventsJournalReader(new ReportRunner(new SearchTimings(new ReportDatabase(connections), output)),
            new ReportFixture.FactsRepo(facts), new SemanticDatabase(connections), null!);
        await using var host = await ReportFixture.Start(facts, new ReportDefinitionRegistry().Get("events.journal")!, nativeReader: reader);
        // Exercise TestServer and routing as a readiness probe would. No report route matches this request.
        var startup = Stopwatch.StartNew();
        using var probe = await host.Client.GetAsync("/health", ct);
        output.WriteLine($"TestServer first transport request: {startup.Elapsed.TotalMilliseconds:F1} ms");
        double[] times = new double[4];
        for (int i = 0; i < times.Length; i++)
        {
            if (i == 2) await fixture.Pg.RestartExistingAsync(ct);
            var clock = Stopwatch.StartNew();
            using var response = await host.Client.GetAsync("/api/v2/reports/events.journal/data?period=24h&view=all&collapse=on", ct);
            clock.Stop();
            times[i] = clock.Elapsed.TotalMilliseconds;
            output.WriteLine($"HTTP {i}: {clock.Elapsed.TotalMilliseconds:F1} ms");
            response.EnsureSuccessStatusCode();
            Assert.NotEmpty((await ReportFixture.Body(response)).Array("items"));
        }
        if (warm) Assert.True(times[0] <= 2 * times[1], $"First {times[0]:F1} ms, warm {times[1]:F1} ms");
    }

    private static Task<ReportFixture.Host> StartOverviewHost(IPostgresConnectionFactory connections, ITestOutputHelper? timings = null, TimeProvider? clock = null)
    {
        var facts = EventsJournalSemanticsTests.WithQueue(EventsJournalSemanticsTests.Facts());
        IReportDatabase reports = new ReportDatabase(connections);
        if (timings is not null) reports = new SearchTimings(reports, timings);
        var reader = new EventsJournalReader(new ReportRunner(reports), new ReportFixture.FactsRepo(facts),
            new SemanticDatabase(connections), null!);
        return ReportFixture.Start(facts, new ReportDefinitionRegistry().Get("events.journal")!, nativeReader: reader, clock: clock);
    }

    private static string OverviewPath(DateTimeOffset end, string part = "overview", string collapse = "on", int limit = 50, int days = 1)
    {
        string from = Uri.EscapeDataString(end.AddDays(-days).ToString("O", CultureInfo.InvariantCulture));
        string to = Uri.EscapeDataString(end.ToString("O", CultureInfo.InvariantCulture));
        return $"/api/v2/reports/events.journal/data?domain=1&period=custom&from={from}&to={to}&view=all&collapse={collapse}&limit={limit}&journal_part={part}";
    }

    [Fact]
    public async Task Overview_counts_late_arrivals_and_reads_cold_facts_only_on_days_without_hot_rows()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        await SeedAsync(fixture, end, ct, bulkEvents: 0);
        await using (var db = await fixture.Pg.OpenAsync(ct))
        await using (var seed = new NpgsqlCommand("""
            select create_event_storage_partitions((@end at time zone 'UTC')::date-2,(@end at time zone 'UTC')::date);
            select public.refresh_journal_hour550(@end-interval '1 hour');
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            values(700003,@end-interval '15 minutes',4624,1,'dc01.example.test',
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}','{}','{}');
            insert into event_cold_facts select * from event_hot;
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select id,@end-(hours*interval '1 hour'),4624,1,'dc01.example.test',
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}','{}','{}'
            from (values (700001,25),(700002,49)) events(id,hours)
            """, db))
        {
            seed.Parameters.AddWithValue("end", end);
            await seed.ExecuteNonQueryAsync(ct);
        }
        var facts = EventsJournalSemanticsTests.WithQueue(EventsJournalSemanticsTests.Facts());
        var access = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
        var options = Options with { Overview = new(access, false), IncludePeriodMetadata = true, Part = JournalPart.Overview };
        var plans = new PlannedConnections(fixture);
        await using var session = await new ReportDatabase(plans).OpenAsync(false, ct);
        var result = await ReadAsync(session, options, end.AddDays(-2), end, end.AddDays(-14), ct);
        var ids = result.Array("items").Select(row => row.Number("id")).ToArray();
        Assert.Equal(1, ids.Count(id => id == 700001));
        Assert.DoesNotContain(700002, ids);
        Assert.Single(result.Array("items"), row => row?["journal_problem"] is not null);
        Assert.Equal(2, result["histogram"].Array("buckets").Sum(bucket => bucket.Number("success")));
        Assert.Contains(plans.Statements.SelectMany(statement => PlanNodes(statement["Plan"]!)), node =>
            node.Number("Actual Loops") > 0 && node["Relation Name"]?.ToString().StartsWith("event_cold_facts", StringComparison.Ordinal) == true);
    }

    [Fact]
    public async Task Overview_retains_evidence_by_timestamp_and_id_once_across_hot_and_cold()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var midnight = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        await SeedAsync(fixture, midnight, ct, bulkEvents: 0);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var seed = new NpgsqlCommand("""
            select create_event_storage_partitions((@midnight at time zone 'UTC')::date-2,(@midnight at time zone 'UTC')::date);
            insert into event_cold_daily(day,grouping_key,event_kind,domain_id,computer,method,outcome,event_count,first_seen_utc,last_seen_utc)
            values((@midnight at time zone 'UTC')::date-2,sha256('synthetic-summary'::bytea),4624,1,'dc01.example.test',
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}',
                '{}',7,@midnight-interval '47 hours',@midnight-interval '46 hours');
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select id,@midnight+hours*interval '1 hour',4625,1,'dc01.example.test',
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}',
                '{"Status":"0xc000006a"}','{"LogonType":"3"}'
            from (values (700010,-18),(700011,-6),(700012,1)) witness(id,hours);
            insert into event_cold_facts select * from event_hot where event_id in (700010,700011);
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256,evidence_role)
            select 900001,event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,
                sha256(event_id::text::bytea),'synthetic_witness'
            from event_hot where event_id between 700010 and 700012;
            insert into finding_event_copies337
            select finding_id,event_id,time_created_utc+interval '1 hour',event_kind,domain_id,actor,target,source,computer,method,outcome,fields,source_sha256,
                evidence_role,note,event_record_id
            from finding_event_copies337 where event_id=700012;
            delete from event_hot where event_id=700010;
            """, owner);
        seed.Parameters.AddWithValue("midnight", midnight);
        await seed.ExecuteNonQueryAsync(ct);

        var database = new ReportDatabase(new Connections(fixture));
        async Task<JsonObject> Read(bool canSeeProblems = true)
        {
            var facts = canSeeProblems ? EventsJournalSemanticsTests.WithQueue(EventsJournalSemanticsTests.Facts()) : EventsJournalSemanticsTests.Facts();
            var access = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
            var options = Options with { Overview = new(access, false), IncludePeriodMetadata = true, Part = JournalPart.Overview };
            await using var db = await database.OpenAsync(false, ct);
            Task<JsonObject> ReadPart(JournalPart part) => ReadAsync(db, options with { Part = part },
                midnight.AddDays(-2), midnight.AddHours(4), midnight.AddHours(-12), ct);
            var page = await ReadPart(JournalPart.Overview);
            Assert.True(page.Flag("journal_summary_pending"));
            page["histogram"] = (await ReadPart(JournalPart.OverviewSummary))["histogram"]?.DeepClone();
            return page;
        }

        var initial = await Read();
        var problem = Assert.Single(initial.Array("items"), row => row?["journal_problem"] is not null)!;
        Assert.Equal(4, problem.Number("event_count"));
        Assert.Equal(midnight.AddHours(1), DateTimeOffset.Parse(problem["time_created_utc"]!.ToString(), CultureInfo.InvariantCulture));
        Assert.Equal(7, initial["histogram"].Array("buckets").Sum(bucket => bucket.Number("success")));
        Assert.DoesNotContain((await Read(canSeeProblems: false)).Array("items"), row => row?["journal_problem"] is not null);

        seed.CommandText = """
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
            select event_id,time_created_utc+interval '1 hour',event_kind,domain_id,actor,target,source,computer,method,outcome,fields
            from event_hot where event_id=700012;
            """;
        await seed.ExecuteNonQueryAsync(ct);
        var afterLateArrival = await Read();
        var updated = Assert.Single(afterLateArrival.Array("items"), row => row?["journal_problem"] is not null)!;
        Assert.Equal(5, updated.Number("event_count"));
        Assert.Equal(midnight.AddHours(2), DateTimeOffset.Parse(updated["time_created_utc"]!.ToString(), CultureInfo.InvariantCulture));
        Assert.Equal(initial["histogram"].Array("buckets").Sum(bucket => bucket.Number("failure")) + 1,
            afterLateArrival["histogram"].Array("buckets").Sum(bucket => bucket.Number("failure")));
    }

    [Fact]
    public async Task Numeric_search_and_summary_preserve_cold_workstation_evidence_and_scoped_counts()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        await SeedAsync(fixture, end, ct, bulkEvents: 0);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var seed = new NpgsqlCommand("""
            insert into domains(id,forest_id,fqdn,is_archived) values(2,1,'second.example.test',false),(3,1,'workstations.invalid',true);
            insert into servers(id,domain_id,hostname,fqdn,role) values
                (900002,2,'dc02','dc02.second.example.test','domain_controller'),
                (900003,3,'ws03','ws03.workstations.invalid','workstation');
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select id,@end-seconds*interval '1 second',kind,domain,computer,
                jsonb_build_object('$server_id',server,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing'),
                '{}','{"LogonType":"3"}'
            from (values
                (770001,45,4624,1,'dc01.example.test',900001),
                (770002,30,4771,1,'dc01.example.test',900001),
                (770003,15,4771,2,'dc02',900002)
            ) sample(id,seconds,kind,domain,computer,server);
            -- Stored cold facts keep the attested origin. Reusing an ID at a
            -- different time does not make the two retained records copies.
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            values(770001,@end-interval '5 seconds',4624,3,'ws03',
                '{"$server_id":900003,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing","$origin":{"plugin_id":"sli.workstations"}}',
                '{}','{"LogonType":"3"}');
            """, owner);
        seed.Parameters.AddWithValue("end", end);
        await seed.ExecuteNonQueryAsync(ct);
        var database = new ReportDatabase(new Connections(fixture));
        var facts = EventsJournalSemanticsTests.WithQueue(EventsJournalSemanticsTests.Facts());
        var access = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
        async Task<JsonObject> Read(string code, JournalPart part, string scope = "", string? cursor = null,
            bool collapse = false, bool hide = false, int limit = 1, bool mixed = false, IReportSession? session = null)
        {
            var query = new Dictionary<string, string>
            {
                ["time_from"] = end.AddDays(mixed ? -2 : -1).ToString("O", CultureInfo.InvariantCulture),
                ["time_to"] = end.ToString("O", CultureInfo.InvariantCulture),
                ["q"] = code,
            };
            if (cursor is not null) query["cursor"] = cursor;
            await using var owned = session is null ? await database.OpenAsync(false, ct) : null;
            return await JournalPage.ReadAsync(session ?? owned!, new ReportQuery(), scope, new JsonObject(),
                ["id", "event_id", "time_created_utc", "channel", "subject_user_name", "target_user_name"],
                query, Options with { Collapse = collapse, PageOnly = part == JournalPart.Rows, IncludePeriodMetadata = true,
                    HideOpenEvidenceFor = hide ? access : null, Part = part }, limit, end.AddDays(mixed ? -1 : -2), ct);
        }

        var first = await Read("4624", JournalPart.Rows);
        var latest = Assert.Single(first.Array("items"));
        Assert.Equal(770001, latest.Number("id"));
        Assert.Equal(end.AddSeconds(-5), DateTimeOffset.Parse(latest!["time_created_utc"]!.GetValue<string>(), CultureInfo.InvariantCulture));
        var cursor = first.Text("next_cursor");
        Assert.NotEmpty(cursor);
        var second = await Read("4624", JournalPart.Rows, cursor: cursor);
        var earlier = Assert.Single(second.Array("items"));
        Assert.Equal(770001, earlier.Number("id"));
        Assert.Equal(end.AddSeconds(-45), DateTimeOffset.Parse(earlier!["time_created_utc"]!.GetValue<string>(), CultureInfo.InvariantCulture));
        var counts = await Read("4624", JournalPart.Summary);
        Assert.Equal(2, counts.Number("journal_event_count"));
        const string allowedOrigin = "where server.id<>900003";
        Assert.Equal(end.AddSeconds(-45), DateTimeOffset.Parse(
            Assert.Single((await Read("4624", JournalPart.Rows, allowedOrigin)).Array("items"))!["time_created_utc"]!.GetValue<string>(), CultureInfo.InvariantCulture));
        Assert.Equal(1, (await Read("4624", JournalPart.Summary, allowedOrigin)).Number("journal_event_count"));

        var kerberos = Assert.Single((await Read("4771", JournalPart.Rows)).Array("items"));
        Assert.Equal(770002, kerberos.Number("id"));
        Assert.Equal(1, (await Read("4771", JournalPart.Summary)).Number("journal_event_count"));
        Assert.Empty((await Read("4771", JournalPart.Rows, "where server.id=900002")).Array("items"));
        Assert.Equal(0, (await Read("4771", JournalPart.Summary, "where server.id=900002")).Number("journal_event_count"));

        // Only the earlier instance of 770001 has a privilege companion. Hiding
        // that companion must not hide the archived station's unrelated row.
        seed.CommandText = """
            update event_hot set fields=fields||'{"TargetLogonId":"0x7","LogonType":"5"}'::jsonb where event_id=770001;
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select 770004,time_created_utc+interval '1 second',4672,domain_id,computer,method,'{}','{"SubjectLogonId":"0x7"}'
            from event_hot where event_id=770001;
            insert into event_cold_facts select * from event_hot where event_id in (770001,770002,770004);
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            values(770009,@end-interval '1 second',4771,3,'ws03',
                '{"$server_id":900003,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing","$origin":{"plugin_id":"sli.windows.ad-dc"}}',
                '{}','{}');
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields,source_sha256,evidence_role)
            select 900001,event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields,
                sha256(event_id::text::bytea),'synthetic_witness'
            from event_hot where event_id=770004;
            select public.create_failed_logon_partitions535((@end at time zone 'UTC')::date-1);
            insert into failed_logon_counts(hour,domain_id,server_id,computer,event_kind,source,attempts,first_at,last_at,samples)
            select @end-interval '2 hours',domain,recorder,computer,4771,'192.0.2.4',attempts,
                @end-interval '110 minutes',@end-interval '70 minutes','[]'
            from (values(1,900001,'dc01',17),(2,900002,'dc02',999)) counted(domain,recorder,computer,attempts);
            """;
        await seed.ExecuteNonQueryAsync(ct);
        foreach (bool collapse in new[] { false, true })
        {
            var logons = (await Read("4624", JournalPart.Rows, collapse: collapse, limit: 10)).Array("items");
            Assert.Equal(2, logons.Count);
            Assert.Null(logons[0]!["journal_action"]);
            Assert.Equal("privileged_logon", logons[1]!["journal_action"]!.GetValue<string>());
            var summary = await Read("4624", JournalPart.Summary, collapse: collapse);
            Assert.Equal(3, summary.Number("journal_event_count"));
            Assert.Equal(2, summary["journal_counts"]!.Number("service"));
            Assert.Equal(1, summary["journal_counts"]!.Number("authentication"));
            Assert.Equal(2, summary.Number("filtered_count"));
            var visible = Assert.Single((await Read("4624", JournalPart.Rows, collapse: collapse, hide: true, limit: 10)).Array("items"));
            Assert.Equal(end.AddSeconds(-5), DateTimeOffset.Parse(visible!["time_created_utc"]!.GetValue<string>(), CultureInfo.InvariantCulture));
            var hidden = await Read("4624", JournalPart.Summary, collapse: collapse, hide: true);
            Assert.Equal(1, hidden.Number("journal_event_count"));
            Assert.Equal(1, hidden.Number("filtered_count"));
            var failures = await Read("4771", JournalPart.Summary, collapse: collapse);
            Assert.Equal(18, failures.Number("journal_event_count"));
            Assert.Equal(18, failures["journal_counts"]!.Number("failures"));
            Assert.Equal(2, failures.Number("filtered_count"));
            var attempts = await Read("4771", JournalPart.Rows, collapse: collapse, limit: 10);
            Assert.Equal(2, attempts.Array("items").Count);
            Assert.Equal(17, attempts.Array("items")[1]!.Number("event_count"));
            foreach (string code in new[] { "4624", "4771", "dc01" })
            {
                var full = await Read(code, JournalPart.Full, collapse: collapse, limit: 10);
                var totals = await Read(code, JournalPart.Summary, collapse: collapse);
                foreach (string key in new[] { "filtered_count", "journal_event_count", "journal_counts" })
                    Assert.True(JsonNode.DeepEquals(full[key], totals[key]), $"{code} collapse={collapse} {key}");
            }
        }

        seed.CommandText = """
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            select 770005,@end-seconds*interval '1 second',4624,1,'repeat-user','192.0.2.5','dc01.example.test',
                   '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}',
                   '{}','{"LogonType":"3"}'
            from (values(1300),(1305)) repeated(seconds)
            """;
        await seed.ExecuteNonQueryAsync(ct);
        foreach (bool collapse in new[] { false, true })
        {
            var rows = (await Read("4624", JournalPart.Rows, collapse: collapse, limit: 10)).Array("items");
            Assert.Equal(collapse ? 3 : 4, rows.Count);
            var summary = await Read("4624", JournalPart.Summary, collapse: collapse);
            Assert.Equal(rows.Count, summary.Number("filtered_count"));
            Assert.Equal(5, summary.Number("journal_event_count"));
        }

        seed.CommandText = """
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select 770004,@end-interval '10 seconds',4672,domain_id,computer,method,'{}','{"SubjectLogonId":"0x8"}'
            from event_hot where event_id=770004;
            select create_event_storage_partitions((@end at time zone 'UTC')::date-2,(@end at time zone 'UTC')::date-2);
            insert into event_cold_daily(day,grouping_key,event_kind,domain_id,computer,method,outcome,event_count,first_seen_utc,last_seen_utc)
            values((@end at time zone 'UTC')::date-2,sha256('numeric-summary'::bytea),4624,1,'dc01.example.test',
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}',
                '{}',7,@end-interval '47 hours',@end-interval '46 hours');
            """;
        await seed.ExecuteNonQueryAsync(ct);
        foreach (bool collapse in new[] { false, true })
        {
            var privileges = await Read("4672", JournalPart.Rows, collapse: collapse);
            var standalone = Assert.Single(privileges.Array("items"));
            Assert.Equal(770004, standalone.Number("id"));
            Assert.Null(standalone!["journal_action"]);
            Assert.NotEmpty(privileges.Text("next_cursor"));
            var next = await Read("4672", JournalPart.Rows, cursor: privileges.Text("next_cursor"), collapse: collapse);
            var paired = Assert.Single(next.Array("items"));
            Assert.Equal(770001, paired.Number("id"));
            Assert.Equal("privileged_logon", paired!["journal_action"]!.GetValue<string>());
            Assert.Null(next["next_cursor"]);
            var totals = await Read("4672", JournalPart.Summary, collapse: collapse);
            Assert.Equal(3, totals.Number("journal_event_count"));
            Assert.Equal(2, totals.Number("filtered_count"));
            Assert.Equal(2, totals["journal_counts"]!.Number("service"));
            var hidden = await Read("4672", JournalPart.Summary, collapse: collapse, hide: true);
            Assert.Equal(1, hidden.Number("journal_event_count"));
            var survivor = Assert.Single((await Read("4672", JournalPart.Rows, collapse: collapse, hide: true)).Array("items"));
            Assert.Equal(standalone!["time_created_utc"]!.ToString(), survivor!["time_created_utc"]!.ToString());
            Assert.Equal(0, (await Read("4672", JournalPart.Summary, "where server.id<>900001", collapse: collapse)).Number("journal_event_count"));
            var mixed = await Read("4624", JournalPart.Summary, collapse: collapse, mixed: true);
            Assert.Equal(12, mixed.Number("journal_event_count"));
            Assert.Equal(collapse ? 4 : 5, mixed.Number("filtered_count"));
            var full = await Read("4624", JournalPart.Full, collapse: collapse, mixed: true, limit: 10);
            Assert.Equal(full.Array("items").Count, mixed.Number("filtered_count"));
            Assert.True(JsonNode.DeepEquals(full["journal_counts"], mixed["journal_counts"]));
        }

        // Use the very same backend after COMMIT, before closing or resetting
        // its connection. SET LOCAL must not affect the next request.
        await using var connection = await fixture.Pg.OpenAsync(ct, "adlog_user");
        await using var setting = new NpgsqlCommand("show enable_nestloop", connection);
        var original = await setting.ExecuteScalarAsync(ct);
        await using var session = await new ReportDatabase(new ExistingConnection(connection)).OpenAsync(false, ct);
        await Read("4771", JournalPart.Summary, session: session);
        Assert.Equal(original, await setting.ExecuteScalarAsync(ct));
        await Read("4672", JournalPart.Summary, session: session);
        Assert.Equal("off", await setting.ExecuteScalarAsync(ct));
        await session.CommitAsync(ct);
        Assert.Equal(original, await setting.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Overview_fills_the_page_after_a_long_run_of_repeats_in_one_page_read()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        await SeedAsync(fixture, end, ct, bulkEvents: 0);
        await using (var db = await fixture.Pg.OpenAsync(ct))
        await using (var seed = new NpgsqlCommand("""
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            select 710000+n,@end-interval '20 seconds'+n*interval '1 millisecond',4624,1,name,'192.0.2.10','dc01.example.test',
                jsonb_build_object('$server_id',900001,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                    '$principals',jsonb_build_object('TargetUserName',name)),
                '{}','{"LogonType":"3"}'
            from generate_series(1,1100) n
            cross join lateral (select case when n>60 then 'repeated' else 'test-'||n end as name) account
            """, db))
        {
            seed.Parameters.AddWithValue("end", end);
            await seed.ExecuteNonQueryAsync(ct);
        }
        var plans = new PlannedConnections(fixture);
        await using var host = await StartOverviewHost(plans);
        using var response = await host.Client.GetAsync(OverviewPath(end), ct);
        var result = await ReportFixture.Body(response);
        Assert.True(response.IsSuccessStatusCode, result.ToJsonString());
        Assert.Equal(50, result.Array("items").Count);
        Assert.Equal(1040, result["items"]![0].Number("event_count"));
        Assert.True(result.Flag("has_more"));
        Assert.Single(plans.Statements, statement => IsOverviewPage(statement.Text("Query Text")));
    }

    [Theory(Explicit = true)]
    [InlineData(120000, 0)]
    [InlineData(29000, 384000)]
    public async Task Overview_probes(int exactEvents, int countedAttempts)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        DateTimeOffset end;
        if (exactEvents == 120000)
        {
            end = await databases.StartRecentCopyAsync(fixture, ct);
        }
        else
        {
            await fixture.StartAsync(ct);
            end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
            await SeedAsync(fixture, end, ct, bulkEvents: exactEvents);
        }
        await using (var db = await fixture.Pg.OpenAsync(ct))
        {
            if (countedAttempts > 0)
            {
                await using var seed = new NpgsqlCommand("""
                    select public.create_failed_logon_partitions535(((@end-interval '1 hour') at time zone 'UTC')::date);
                    insert into public.failed_logon_counts(hour,domain_id,server_id,computer,event_kind,source,finding_id,attempts,first_at,last_at,samples)
                    select @end-interval '1 hour',1,900001,'dc01.example.test',4625,'192.0.2.'||address,900001,
                        @attempts/40,@end-interval '20 minutes',@end-interval '10 minutes','[]'
                    from generate_series(1,40) address
                    """, db);
                seed.Parameters.AddWithValue("end", end);
                seed.Parameters.AddWithValue("attempts", countedAttempts);
                await seed.ExecuteNonQueryAsync(ct);
            }
            await PostCollectionPostgres.Sql(db, """
                select public.refresh_journal_hour550(hour)
                from (select distinct hour from public.journal_hourly_dirty550) pending
                """, ct);
        }

        var facts = EventsJournalSemanticsTests.WithQueue(EventsJournalSemanticsTests.Facts());
        var access = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
        var options = Options with
        {
            Domain = null, Overview = new(access, false), Part = JournalPart.Overview, IncludePeriodMetadata = true
        };
        var database = new ReportDatabase(new Connections(fixture));
        var elapsed = new List<double>();
        for (int run = 0; run < 3; run++)
        {
            await using var session = await database.OpenAsync(false, ct);
            var clock = Stopwatch.StartNew();
            var result = await ReadAsync(session, options, end.AddDays(-1), end, end.AddDays(-14), ct);
            elapsed.Add(clock.Elapsed.TotalSeconds);
            Assert.Equal(50, result["items"]!.AsArray().Count);
            Assert.NotNull(result["histogram"]);
        }
        double median = elapsed.Order().ElementAt(1);
        output.WriteLine(FormattableString.Invariant(
            $"{exactEvents + 3} exact and {countedAttempts} counted attempts: median {median:F3}s, max {elapsed.Max():F3}s."));
        Assert.True(median < 1, FormattableString.Invariant($"Overview median was {median:F3}s."));
    }

    [Fact]
    public async Task Overview_cursor_fills_pages_across_problem_evidence()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        await SeedAsync(fixture, end, ct, bulkEvents: 0);
        await using (var db = await fixture.Pg.OpenAsync(ct))
        await using (var seed = new NpgsqlCommand("""
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select 700000+n,@end-interval '3 hours'+n*interval '100 ms',4624,1,'dc01.example.test',
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}','{}','{}'
            from generate_series(1,10000) n;
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256,evidence_role)
            select 900001,event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,
                sha256(event_id::text::bytea),'synthetic_witness'
            from event_hot where event_id between 700101 and 710000;
            """, db))
        {
            seed.Parameters.AddWithValue("end", end);
            await seed.ExecuteNonQueryAsync(ct);
        }
        var facts = EventsJournalSemanticsTests.WithQueue(EventsJournalSemanticsTests.Facts());
        var access = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
        var options = Options with { Domain = null, Overview = new(access, false), IncludePeriodMetadata = true, Part = JournalPart.Overview };
        var database = new ReportDatabase(new Connections(fixture));
        await using var session = await database.OpenAsync(false, ct);
        var first = await ReadAsync(session, options, end.AddDays(-1), end, end.AddDays(-14), ct);
        var second = await ReadAsync(session, options, end.AddDays(-1), end, end.AddDays(-14), ct,
            first["next_cursor"]!.GetValue<string>());
        Assert.False(first.ContainsKey("filtered_count"));
        Assert.True(first["has_more"]!.GetValue<bool>());
        Assert.Equal(50, first["items"]!.AsArray().Count);
        Assert.Equal(50, second["items"]!.AsArray().Count);
        var rows = first["items"]!.AsArray().Concat(second["items"]!.AsArray()).ToArray();
        Assert.Single(rows, row => row?["journal_problem"] is not null);
        var keys = rows.Where(row => row?["id"] is not null).Select(row => row!["id"]!.GetValue<long>()).ToArray();
        Assert.Equal(keys.Length, keys.Distinct().Count());
        Assert.DoesNotContain(keys, id => id >= 700101);
        Assert.Equal(Enumerable.Range((int)keys[^1], keys.Count(id => id > 700000)).Reverse().Select(id => (long)id),
            keys.Where(id => id > 700000));
        var filtered = await ReadAsync(session, options, end.AddDays(-1), end, end.AddDays(-14), ct,
            definition: JsonNode.Parse("""
                {"filters":[{"field":"event_id","op":"eq","value":4625}]}
                """)!.AsObject());
        Assert.Equal(2, filtered["histogram"]!["buckets"]!.AsArray().Sum(bucket => bucket!["failure"]!.GetValue<int>()));
    }

    [Fact]
    public async Task Overview_counts_each_repeat_on_the_page_that_consumes_it()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        await SeedAsync(fixture, end, ct, bulkEvents: 0);
        await using (var db = await fixture.Pg.OpenAsync(ct))
        await using (var seed = new NpgsqlCommand("""
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            select 700000+n,@end-(6-n)*interval '1 second',4624,1,name,'192.0.2.10','dc01.example.test',
                jsonb_build_object('$server_id',900001,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                    '$principals',jsonb_build_object('TargetUserName',name)),
                '{}','{"LogonType":"3"}'
            from (values (5,'user-a'),(4,'user-b'),(3,'user-a'),(2,'user-c'),(1,'user-a')) rows(n,name)
            """, db))
        {
            seed.Parameters.AddWithValue("end", end);
            await seed.ExecuteNonQueryAsync(ct);
        }
        var facts = EventsJournalSemanticsTests.WithQueue(EventsJournalSemanticsTests.Facts());
        var access = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
        var options = Options with { Domain = null, Overview = new(access, false), Part = JournalPart.Overview };
        await using var session = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
        var first = await ReadAsync(session, options, end.AddMinutes(-1), end, end.AddDays(-14), ct, limit: 2);
        Assert.True(first.Flag("has_more"));
        var second = await ReadAsync(session, options, end.AddMinutes(-1), end, end.AddDays(-14), ct,
            cursor: first.Text("next_cursor"), limit: 2);
        Assert.False(second.Flag("has_more"));
        Assert.Equal(new[] { (700005L, 1L), (700004L, 1L) }, Page(first));
        Assert.Equal(new[] { (700003L, 2L), (700002L, 1L) }, Page(second));

        static IEnumerable<(long, long)> Page(JsonObject result) =>
            result["items"]!.AsArray().Select(row => (row.Number("id"), row.Number("event_count")));
    }

    [Theory]
    [InlineData("all")]
    [InlineData("service")]
    public async Task Text_search_pages_across_recent_windows_without_repeated_period_seeks(string view)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        var end = await databases.StartRecentCopyAsync(fixture, ct);
        await using (var seed = await fixture.Pg.OpenAsync(ct))
        await using (var command = new NpgsqlCommand("""
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
            select 700000+n,@end
                -case when @service then interval '10 minutes'+n*interval '10 minutes'
                    else interval '1 minute'+n*interval '12 minutes' end
                -case when n>10 then interval '9 hours' else interval '0 hours' end,
                case when @service then 4624 else 4688 end,1,'EXAMPLE\Administrator',null,null,
                'dc01.example.test',
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing",
                  "$principals":{"SubjectUserName":"Administrator","SubjectDomainName":"EXAMPLE",
                                 "TargetUserName":"Administrator","TargetDomainName":"EXAMPLE"}}',
                '{}',case when @service then jsonb_build_object('LogonType','5','TargetLogonId','0x'||to_hex(n))
                    else jsonb_build_object('NewProcessName','example-'||n||'.exe') end
            from generate_series(1,16) n;
            analyze event_hot;
            """, seed))
        {
            command.Parameters.AddWithValue("end", end);
            command.Parameters.AddWithValue("service", view == "service");
            await command.ExecuteNonQueryAsync(ct);
        }

        await using var db = new TrackedSearchSession(await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct));
        var query = new Dictionary<string, string>
        {
            ["time_from"] = end.AddDays(-1).ToString("O", CultureInfo.InvariantCulture),
            ["time_to"] = end.ToString("O", CultureInfo.InvariantCulture),
            ["q"] = "Administrator",
        };
        var options = Options with { View = view, PageOnly = true, Part = JournalPart.Rows };
        for (int index = 0; index < 2; index++)
        {
            var sql = new ReportQuery();
            string scope = " where event.domain_id=" + sql.Parameter(1L);
            var page = await JournalPage.ReadAsync(db, sql, scope, new JsonObject(),
                ["id", "event_id", "time_created_utc", "channel", "subject_user_name", "target_user_name"],
                query, options, 8, end.AddDays(-14), ct);
            Assert.Equal(Enumerable.Range(700001 + index * 8, 8).Select(id => (long)id),
                page["items"]!.AsArray().Select(row => row!["id"]!.GetValue<long>()));
            Assert.Equal(index == 0, page["has_more"]!.GetValue<bool>());
            if (page["next_cursor"] is { } cursor)
                query["cursor"] = cursor.GetValue<string>();
        }
        output.WriteLine($"{view}, two pages: {db.SeekRanges.Count} bounded seeks, {db.RemainingPeriodReads} remaining-period scans, {db.WindowReads} row windows.");
        Assert.InRange(db.SeekRanges.Count, 1, 20);
        Assert.InRange(db.WindowReads, 2, 20);
        Assert.Equal(1, db.RemainingPeriodReads);
        Assert.All(db.SeekRanges, range => Assert.InRange(range, TimeSpan.Zero, TimeSpan.FromMinutes(30)));
    }

    [Fact]
    public async Task Validation_search_matches_the_strict_code_before_grouping_and_paging()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        await SeedAsync(fixture, end, ct, bulkEvents: 0);
        await using (var db = await fixture.Pg.OpenAsync(ct))
        await using (var seed = new NpgsqlCommand("""
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            select n,@end-seconds*interval '1 second',4776,1,name,'client01','dc01.example.test',
                   '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}',
                   '{"Status":"0xc000006a"}','{}'
            from (values (710001,30,'search-user'),(710002,60,'SEARCH-USER'),(710003,601,'search-user'),
                         (710004,70,null),(710005,80,null),(710006,90,'machine$'),
                         (710007,45,'search-user'),(710008,86399,'search-user')) e(n,seconds,name);
            insert into event_cold_facts select * from event_hot where event_id in (710001,710003);
            delete from event_hot where event_id=710003;
            select public.create_failed_logon_partitions535((@end at time zone 'UTC')::date-1);
            insert into failed_logon_counts(hour,domain_id,server_id,computer,event_kind,source,attempts,first_at,last_at,samples)
            values(@end-interval '1 hour',1,900001,'dc01.example.test',4776,'client02',17,
                   @end-interval '25 minutes',@end-interval '20 minutes','[]');
            """, db))
        {
            seed.Parameters.AddWithValue("end", end);
            await seed.ExecuteNonQueryAsync(ct);
        }
        await using var host = await StartOverviewHost(new Connections(fixture));
        async Task<JsonObject> Read(string filter, string part, string collapse)
        {
            string path = OverviewPath(end, part, collapse) + "&" + filter;
            using var response = await host.Client.GetAsync(path, ct);
            var body = await ReportFixture.Body(response);
            Assert.True(response.IsSuccessStatusCode, body.ToJsonString());
            return body;
        }
        foreach (string collapse in new[] { "on", "off" })
        {
            var strict = await Read("event_code=4776", "rows", collapse);
            var page = await Read("q=4776", "rows", collapse);
            Assert.True(JsonNode.DeepEquals(strict["items"], page["items"]));
            Assert.All(page.Array("items"), item => Assert.Equal(4776, item.Number("event_id")));
            var summary = await Read("q=4776", "summary", collapse);
            Assert.Equal(25, summary.Number("journal_event_count"));
            Assert.Equal(1, summary["journal_counts"].Number("service"));
            Assert.Equal(collapse == "on" ? 7 : 9, summary.Number("filtered_count"));
            Assert.Equal(page.Array("items").Count, summary.Number("filtered_count"));
            Assert.Equal(page.Array("items").Sum(item => item.Number("event_count")), summary.Number("journal_event_count"));
            var overview = await Read("q=4776", "overview", collapse);
            Assert.True(JsonNode.DeepEquals(page["items"], overview["items"]));
            Assert.Equal(summary.Number("filtered_count"), overview.Number("filtered_count"));
            Assert.Equal(25, overview["journal_facets"]?["event_codes"].Number("4776"));
            Assert.Equal(25, overview["journal_facets"]?["computers"].Number("dc01.example.test"));
            Assert.Equal(collapse == "on" ? 3 : 1, page.Array("items")[0].Number("event_count"));
            Assert.Equal(710001, page.Array("items")[0].Number("id"));
        }
        var text = await Read("q=search-user", "summary", "on");
        Assert.Equal(5, text.Number("journal_event_count"));
        Assert.Equal(3, text.Number("filtered_count"));
    }

    [Fact(Explicit = true)]
    public async Task Address_and_computer_filters_at_week_volume()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        var end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        await fixture.StartAsync(ct);
        await SeedAsync(fixture, end, ct, bulkEvents: 0);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await using var seed = new NpgsqlCommand("""
            select create_event_storage_partitions((@end at time zone 'UTC')::date-30,(@end at time zone 'UTC')::date);
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            select 10000000+n,@end-case when n<=460000 then interval '1 day'*n/460000
                        else interval '1 day'+interval '6 days'*(n-460000)/1390000 end,
                case when n<=300000 then 4688 else 4624 end,1,'actor-'||(n%113),
                case when n%80000=0 then '192.0.2.104' else '192.0.2.10' end,
                case when n%80000=0 then 'USER-ПК' else 'LAB-DC01' end,
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}',
                '{"Status":"0x0"}','{"LogonType":"3"}'
            from generate_series(1,1850000) n;
            analyze event_hot;
            """, db) { CommandTimeout = 0 };
        seed.Parameters.AddWithValue("end", end);
        await seed.ExecuteNonQueryAsync(ct);
        await using var host = await StartOverviewHost(SearchConnections(fixture));
        foreach (var filter in new[] { "source_ip=192.0.2.104", "source_ip=192.0.2.99", "q=192.0.2.104",
            "computer=USER", "computer=US", "computer=ZZ", "computer=absent", "computer=LAB-DC01" })
        foreach (int days in filter.StartsWith("source_ip", StringComparison.Ordinal) ? new[] { 1, 30 } : new[] { 1 })
        foreach (string part in new[] { "rows", "summary" })
        {
            var path = OverviewPath(end, part, days: days) + "&" + filter;
            var timer = Stopwatch.StartNew();
            using var response = await host.Client.GetAsync(path, ct);
            var body = await ReportFixture.Body(response);
            timer.Stop();
            output.WriteLine(FormattableString.Invariant($"{days}d {filter} {part} {timer.Elapsed.TotalMilliseconds:F1} ms"));
            Assert.True(response.IsSuccessStatusCode, body.ToJsonString());
            bool absent = filter is "computer=ZZ" or "computer=absent" or "source_ip=192.0.2.99";
            if (part == "rows") Assert.Equal(absent, body.Array("items").Count == 0);
            else Assert.Equal(absent, body.Number("journal_event_count") == 0);
        }

        async Task<JsonObject> Scoped(bool forbidden, JournalPart part)
        {
            var plans = new PlannedConnections(fixture);
            await using var session = await new ReportDatabase(plans).OpenAsync(false, ct);
            var sql = new ReportQuery();
            var query = new Dictionary<string, string>
            {
                ["time_from"] = end.AddDays(-1).ToString("O", CultureInfo.InvariantCulture),
                ["time_to"] = end.ToString("O", CultureInfo.InvariantCulture),
            };
            var timer = Stopwatch.StartNew();
            var result = await JournalPage.ReadAsync(session, sql,
                $" where event.server_id={sql.Parameter(900001L)} and channel.value='Security'", new JsonObject(),
                ["id", "event_id", "time_created_utc", "channel", "subject_user_name", "target_user_name"], query,
                Options with { SourceIp = "192.0.2.104", PageOnly = part == JournalPart.Rows, Part = part,
                    IncludePeriodMetadata = true }, 50, end.AddDays(-14), ct);
            timer.Stop();
            // Npgsql delivers the last auto_explain notice with the next command.
            await session.QueryAsync("select 1", [], ct);
            var scans = plans.Statements.SelectMany(plan => PlanNodes(plan["Plan"]!))
                .Where(node => node["Alias"]?.ToString()?.StartsWith("h", StringComparison.Ordinal) == true
                    && node["Relation Name"] is not null && Number(node, "Actual Loops") > 0).ToArray();
            double blocks = plans.Statements.Sum(plan => Number(plan["Plan"]!, "Shared Hit Blocks") + Number(plan["Plan"]!, "Shared Read Blocks"));
            double hits = scans.Sum(node => Number(node, "Actual Rows") * Number(node, "Actual Loops"));
            string paths = string.Join(",", scans.Select(node => node["Node Type"]!.ToString()).Distinct());
            output.WriteLine(FormattableString.Invariant($"Forbidden={forbidden} {part}: {timer.Elapsed.TotalMilliseconds:F1} ms, {blocks} blocks, {hits} scan rows, {paths}"));
            Assert.NotEmpty(scans);
            return result;
        }
        var rows = await Scoped(false, JournalPart.Rows);
        var totals = await Scoped(false, JournalPart.Summary);
        await using var denied = new NpgsqlCommand("""
            insert into servers(id,domain_id,hostname,fqdn,role)
            values(900002,1,'restricted','restricted.example.test','domain_controller');
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            select 20000000+n,@end-n*interval '1 second',4624,1,'hidden','192.0.2.104','USER-ПК',
                '{"$server_id":900002,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}',
                '{"Status":"0x0"}','{"LogonType":"3"}'
            from generate_series(1,50000) n;
            analyze event_hot;
            """, db) { CommandTimeout = 0 };
        denied.Parameters.AddWithValue("end", end);
        await denied.ExecuteNonQueryAsync(ct);
        Assert.True(JsonNode.DeepEquals(rows, await Scoped(true, JournalPart.Rows)));
        Assert.True(JsonNode.DeepEquals(totals, await Scoped(true, JournalPart.Summary)));
    }

    [Fact]
    public async Task Daily_search_returns_page_and_exact_totals_within_the_read_budget()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        var end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        await fixture.StartAsync(ct);
        await SeedAsync(fixture, end, ct, bulkEvents: 0);
        await using (var db = await fixture.Pg.OpenAsync(ct))
        await using (var seed = new NpgsqlCommand("""
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            select 700000+n,@end-interval '1 day'+n*interval '720 milliseconds',
                case when n%2=0 then 4776 else 4624 end,1,'daily-'||(n/2%113),'192.0.2.10','dc01.example.test',
                jsonb_build_object('$server_id',900001,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                    'IpPort',n%65000,'$principals',jsonb_build_object('TargetUserName','daily-'||(n/2%113),'IpAddress','192.0.2.10')),
                '{"Status":"0x0"}',jsonb_build_object('Workstation','client01','LogonType','3','TargetLogonId','0x'||to_hex(n))
            from generate_series(0,120000) n
            """, db) { CommandTimeout = 0 })
        {
            seed.Parameters.AddWithValue("end", end);
            await seed.ExecuteNonQueryAsync(ct);
            seed.CommandText = "vacuum (analyze) event_hot";
            await seed.ExecuteNonQueryAsync(ct);
        }
        await using var host = await StartOverviewHost(SearchConnections(fixture));
        using var initial = await host.Client.GetAsync(OverviewPath(end, "rows"), ct);
        Assert.True(initial.IsSuccessStatusCode, (await ReportFixture.Body(initial)).ToJsonString());
        await using var owner = await fixture.Pg.OpenAsync(ct);
        foreach (string term in new[] { "4776", "4624", "daily" })
        {
            // All bulk events of each kind share the same recorder, result,
            // address, workstation and logon type. Only the actor and UTC
            // ten-minute bucket distinguish repeats within a kind.
            await using var count = new NpgsqlCommand("""
                select count(*),count(distinct (event_kind,actor,date_bin(interval '10 minutes',time_created_utc,timestamptz 'epoch')))
                from event_hot where domain_id=1 and time_created_utc>=@start and time_created_utc<@end
                  and case when @term='daily' then actor like 'daily-%' else event_kind::text=@term end
                """, owner);
            count.Parameters.AddWithValue("start", end.AddDays(-1));
            count.Parameters.AddWithValue("end", end);
            count.Parameters.AddWithValue("term", term);
            await using var expected = await count.ExecuteReaderAsync(ct);
            Assert.True(await expected.ReadAsync(ct));
            foreach (string part in new[] { "rows", "summary" })
            {
                var timer = Stopwatch.StartNew();
                using var response = await host.Client.GetAsync(OverviewPath(end, part) + "&q=" + term, ct);
                var body = await ReportFixture.Body(response);
                timer.Stop();
                output.WriteLine(FormattableString.Invariant($"{term} {part} {timer.Elapsed.TotalMilliseconds:F1} ms"));
                Assert.True(response.IsSuccessStatusCode, body.ToJsonString());
                Assert.True(timer.Elapsed < TimeSpan.FromMilliseconds(1800), $"{term} {part} took {timer.Elapsed.TotalMilliseconds:F1} ms");
                if (part == "rows")
                {
                    Assert.Equal(50, body.Array("items").Count);
                    Assert.True(body.Flag("has_more"));
                }
                else
                {
                    Assert.Equal(expected.GetInt64(0), body.Number("journal_event_count"));
                    Assert.Equal(expected.GetInt64(1), body.Number("filtered_count"));
                }
            }
        }
    }

    [Fact]
    public async Task Refreshed_hours_match_the_raw_journal_and_late_imports_are_immediately_visible()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var rolledBack = await fixture.RollbackAfterAsync(627, ct);
        var end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await using var seed = new NpgsqlCommand("""
            insert into servers(id,domain_id,hostname,fqdn,role) values(900001,1,'dc01','dc01.example.test','domain_controller');
            insert into storage_v2_channel(value) values ('Security') on conflict do nothing;
            select create_event_storage_partitions((@end at time zone 'UTC')::date-1,(@end at time zone 'UTC')::date);
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            select 700000+n,@end-n*interval '1 minute',4776,1,
                   case when n%5=0 then 'machine$' when n%2=0 then 'user' else 'USER' end,
                   'client01','dc01.example.test',
                   '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}',
                   jsonb_build_object('Status',case when n%3=0 then '0x0' else '0xc000006a' end),
                   '{"Workstation":"client01"}'
            from generate_series(1,1439) n;
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            select 720001,time_created_utc,4720,domain_id,actor,source,computer,method,outcome,fields
            from event_hot where event_id=700001;
            select public.refresh_journal_hour550(@end-interval '1 hour')
            """, db);
        seed.Parameters.AddWithValue("end", end);
        await seed.ExecuteNonQueryAsync(ct);
        await fixture.Pg.ApplyMigrationsAsync(rolledBack.Reverse().ToArray(), ct);
        var plans = new PlannedConnections(fixture);
        await using var host = await StartOverviewHost(plans);
        async Task<JsonObject> Read(string part, string filter = "")
        {
            plans.Statements.Clear();
            using var response = await host.Client.GetAsync(OverviewPath(end, part) + filter, ct);
            var body = await ReportFixture.Body(response);
            Assert.True(response.IsSuccessStatusCode, body.ToJsonString());
            return body;
        }
        var raw = await Read("summary", "&q=4776");
        var single = await Read("summary", "&q=4720");
        var overview = await Read("overview");
        seed.CommandText = """
            select public.refresh_journal_hour550(hour)
            from (select distinct hour from public.journal_hourly_dirty550) pending
            """;
        await seed.ExecuteNonQueryAsync(ct);
        var rolled = await Read("summary", "&q=4776");
        var scans = plans.Statements.SelectMany(statement => PlanNodes(statement["Plan"]!))
            .Where(node => node.Number("Actual Loops") > 0).ToArray();
        Assert.Contains(scans, node => node.Text("Relation Name") == "journal_codes629" && Number(node, "Actual Rows") > 0);
        Assert.DoesNotContain(scans, node => node.Text("Relation Name")?.StartsWith("event_hot_d", StringComparison.Ordinal) == true);
        foreach (string key in new[] { "filtered_count", "journal_counts", "journal_event_count", "journal_facets" })
            Assert.True(JsonNode.DeepEquals(raw[key], rolled[key]), key);
        var account = await Read("summary", "&q=4720");
        Assert.Equal(1, account.Number("journal_event_count"));
        Assert.Equal(1, account.Number("filtered_count"));
        Assert.True(JsonNode.DeepEquals(single["journal_counts"], account["journal_counts"]));
        var refreshed = await Read("overview");
        foreach (string key in new[] { "items", "histogram", "journal_change_count", "next_cursor", "has_more" })
            Assert.True(JsonNode.DeepEquals(overview[key], refreshed[key]), key);
        seed.CommandText = """
            select count(*) filter (where right(actor,1)<>'$'),
                   count(distinct (date_bin(interval '10 minutes',time_created_utc,timestamptz 'epoch'),lower(actor),outcome->>'Status'))
                       filter (where right(actor,1)<>'$'),
                   count(*) filter (where outcome->>'Status'='0x0'),count(*) filter (where outcome->>'Status'<>'0x0')
            from event_hot where event_kind=4776 and time_created_utc>=@end-interval '1 day' and time_created_utc<@end
            """;
        await using (var scan = await seed.ExecuteReaderAsync(ct))
        {
            Assert.True(await scan.ReadAsync(ct));
            Assert.Equal(scan.GetInt64(0), rolled.Number("journal_event_count"));
            Assert.Equal(scan.GetInt64(0), rolled["journal_facets"]?["event_codes"].Number("4776"));
            Assert.Equal(scan.GetInt64(0), rolled["journal_facets"]?["computers"].Number("dc01.example.test"));
            Assert.Equal(scan.GetInt64(1), rolled.Number("filtered_count"));
            var buckets = refreshed["histogram"].Array("buckets");
            Assert.Equal(scan.GetInt64(2), buckets.Sum(bucket => bucket.Number("success")));
            Assert.Equal(scan.GetInt64(3), buckets.Sum(bucket => bucket.Number("failure")));
        }
        seed.CommandText = """
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            select 710001,time_created_utc,event_kind,domain_id,'late',source,computer,method,outcome,fields
            from event_hot where event_id=700003
            """;
        await seed.ExecuteNonQueryAsync(ct);
        var late = await Read("summary", "&q=4776");
        Assert.Equal(rolled.Number("journal_event_count") + 1, late.Number("journal_event_count"));
        Assert.Equal(rolled.Number("filtered_count") + 1, late.Number("filtered_count"));
        Assert.Equal(1440, (await Read("overview"))["histogram"].Array("buckets")
            .Sum(bucket => bucket.Number("success") + bucket.Number("failure")));
    }

    [Fact]
    public async Task Pairing_requires_unique_mutual_neighbours_and_prefers_a_known_address()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        await SeedAsync(fixture, end, ct, bulkEvents: 0);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await using var seed = new NpgsqlCommand("""
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,computer,method,outcome,fields)
            select 720000+n,@end-interval '30 seconds'+ms*interval '1 ms',kind,1,name,'dc01.example.test',
                   jsonb_build_object('$server_id',900001,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                       '$principals',jsonb_build_object('TargetUserName',name,'IpAddress',address)),
                   '{"Status":"0xc000006a"}','{}'
            from (values
                (1,0,4625,'exact','192.0.2.1'),(2,1,4776,'exact',null),(3,2000,4776,'exact','192.0.2.1'),
                (4,0,4625,'conflict','192.0.2.1'),(5,1,4776,'conflict',null),(6,900,4625,'conflict','192.0.2.2'),
                (7,0,4625,'duplicate',null),(8,0,4625,'duplicate',null),(9,1,4776,'duplicate',null),
                (10,0,4625,'tie',null),(11,-100,4776,'tie',null),(12,100,4776,'tie',null),
                (13,0,4625,'outside',null),(14,2001,4776,'outside',null),
                (15,0,4625,'mutual',null),(16,1,4776,'mutual',null),(17,3,4625,'mutual',null)
            ) samples(n,ms,kind,name,address)
            """, db);
        seed.Parameters.AddWithValue("end", end);
        await seed.ExecuteNonQueryAsync(ct);
        await using var session = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
        var page = await ReadAsync(session, Options with { PageOnly = true }, end.AddMinutes(-1), end, end.AddDays(-14), ct);
        var items = page.Array("items");
        Assert.Equal(new long[] { 720001, 720015 }, items.Where(row => row.Number("journal_source_count") == 2)
            .Select(row => row.Number("id")).Order());
        Assert.Equal(Enumerable.Range(1, 17).Except([3, 16]).Select(n => 720000L + n),
            items.Select(row => row.Number("id")).Order());
    }

    [Fact]
    public Task Mixed_day_preserves_journal_pages() => MixedDayAsync(false);

    private static async Task SeedOpenFindingsAsync(NpgsqlConnection db, DateTimeOffset end, int count, CancellationToken ct)
    {
        await using var seed = new NpgsqlCommand("""
            insert into findings(id,fingerprint,rule_code,title,status,severity,source,evidence_count,first_seen_utc,last_seen_utc)
            select 910000+n,'semantic:'||encode(sha256(('old-'||n)::bytea),'hex'),'synthetic-old','Old finding','new','low',
                   'synthetic-journal',1,(@end-interval '30 days')::text,(@end-interval '2 days')::text
            from generate_series(1,@old) n;
            insert into semantic_security_scenarios(scenario_id,scenario_kind,result_class,identity_key,scenario_key,partition_key,
                strict_keys_json,merge_window_seconds,title,explanation,first_seen_utc,last_seen_utc,risk_class)
            select md5('old-scenario-'||n)::uuid,'synthetic','control_gap',sha256(('identity-'||n)::bytea),
                sha256(('scenario-'||n)::bytea),'old-'||n,'{}',300,'Old','Synthetic',@end-interval '2 days',@end-interval '2 days','low'
            from generate_series(1,@old) n;
            insert into semantic_control_health_observations(observation_id,observation_key,control_id,partition_key,coverage_status,
                reason,observed_at_utc,source_reference)
            select md5('old-observation-'||n)::uuid,sha256(('observation-'||n)::bytea),'synthetic','old-'||n,'unknown',
                'Old',@end-interval '2 days','old-'||n from generate_series(1,@old) n;
            insert into semantic_risk_evaluation_jobs(job_id,policy_id,policy_version,source_kind,control_health_id,source_reference,
                evaluation_mode,idempotency_key,evaluation_status,completed_at)
            select md5('old-job-'||n)::uuid,'synthetic-journal',1,'control_health',md5('old-observation-'||n)::uuid,
                (md5('old-observation-'||n)::uuid)::text,'enabled',sha256(('job-'||n)::bytea),'completed',now()
            from generate_series(1,@old) n;
            insert into semantic_risk_evaluation_results(job_id,scenario_id,evaluation_mode,risk_class,raw_score,display_score,
                hard_critical,confidence,confidence_score,coverage_status,evaluation_ms)
            select md5('old-job-'||n)::uuid,md5('old-scenario-'||n)::uuid,'enabled','low',1,1,false,'low',1,'unknown',1
            from generate_series(1,@old) n;
            insert into semantic_finding_publications(scenario_id,finding_id,first_job_id,finding_fingerprint,published_evidence_count)
            select md5('old-scenario-'||n)::uuid,910000+n,md5('old-job-'||n)::uuid,'semantic:'||encode(sha256(('old-'||n)::bytea),'hex'),1
            from generate_series(1,@old) n;
            """, db);
        seed.Parameters.AddWithValue("end", end);
        seed.Parameters.AddWithValue("old", count);
        await seed.ExecuteNonQueryAsync(ct);
    }

    private sealed class JournalClock(DateTimeOffset end) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => end;
    }

    [Fact]
    public Task Mixed_day_overview_reads_the_feed_once() => StandOverviewAsync(false);

    [Fact(Explicit = true)]
    public Task Mixed_day_at_stand_volume() => StandOverviewAsync(true);

    private async Task StandOverviewAsync(bool volume)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        if (!volume)
        {
            var upgrade = await fixture.RollbackAfterAsync(647, ct);
            await fixture.Pg.ApplyMigrationsAsync(upgrade.Reverse(), ct);
        }
        var midnight = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero).AddDays(-1);
        var end = midnight.AddHours(1).AddMinutes(29).AddSeconds(37);
        // Place the three boundary witnesses in the DC hour, before the dense head.
        await SeedAsync(fixture, midnight.AddMinutes(-90), ct, bulkEvents: 0);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await using var seed = new NpgsqlCommand("""
            insert into servers(id,domain_id,hostname,fqdn,role) values (900002,1,'pc01','pc01.example.test','workstation');
            select public.create_event_storage_partitions((@mid at time zone 'UTC')::date,(@mid at time zone 'UTC')::date);
            select public.create_failed_logon_partitions535((@mid at time zone 'UTC')::date-1);
            insert into failed_logon_counts(hour,domain_id,server_id,computer,event_kind,source,finding_id,attempts,first_at,last_at,samples)
            select hour,1,900001,'dc01.example.test',case when n%12=0 then 4776 else 4625 end,'192.0.2.'||(n%200+1),
                   case when n<=32 then 900001 when n<=63 then 910001 else 0 end,500,
                   hour+interval '2 minutes',hour+interval '25 minutes 53 seconds','[]'
            from generate_series(1,1313) n
            cross join lateral (select @mid-interval '2 hours'-((n+136)/200)*interval '1 hour' as hour) h;
            -- After midnight only 829 of 15,150 rows survive the process filter.
            -- Scheduled tasks are service events, leaving 319 repeated successes.
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            select 1000000+n,@mid+(n*149%15150)*interval '5376 seconds'/15150,
                case when n<=319 then 4624 when n<=829 then 102 else 4688 end,
                1,'desktop','192.0.2.10','pc01.example.test',
                case when n between 320 and 829 then
                    '{"$server_id":900002,"$channel":"Microsoft-Windows-TaskScheduler/Operational","$provider":"Microsoft-Windows-TaskScheduler"}'::jsonb
                else '{"$server_id":900002,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing","$origin":{"plugin_id":"sli.workstations"},"$principals":{"TargetUserName":"desktop"}}' end,
                '{}','{"LogonType":"3"}'
            from generate_series(1,15150) n;
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select 2000000+n,@mid-interval '22 hours 30 minutes'+case when n<=359905 then n*interval '22 hours 30 minutes'/359905
                     else (n-359905)*interval '20 hours 30 minutes'/(@background-359905) end,
                case when n<=359905 then 4688 when n<=387066 then 4624 when n<=777808 then 4625
                     when n<=1168542 then 4776 else 5156 end,1,'dc01.example.test',
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}',
                '{"Status":"0xc000006a"}','{}'
            from generate_series(1,@background) n;
            -- The late insertion below invalidates 22:20 only. Keep an older
            -- clean bucket even in the small CI sample.
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            select 4000000+n,@mid-interval '1 hour 34 minutes 8 seconds'-n*interval '48 milliseconds'
                   -case when @dense=3600 and n>2800 then interval '10 minutes' else interval '0' end,
                   case when n%2=0 then 4625 else 4776 end,1,name,'192.0.2.10','dc01.example.test',
                   jsonb_build_object('$server_id',900001,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                       '$principals',jsonb_build_object('TargetUserName',name,'IpAddress','192.0.2.10')),
                   '{"Status":"0xc000006a"}','{"LogonType":"3","Workstation":"client01"}'
            from generate_series(1,@dense) n
            cross join lateral (select 'burst-'||((n-1)/56) as name) account;
            select public.refresh_journal_hour550(hour)
            from (select distinct hour from public.journal_hourly_dirty550 where hour<@mid+interval '1 hour') pending;
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            select 5000000,@mid-interval '1 hour 34 minutes 8 seconds',event_kind,domain_id,actor,source,computer,method,outcome,fields
            from event_hot h where time_created_utc=@mid-interval '1 hour 34 minutes 8 seconds 96 milliseconds' and event_id=4000002;
            analyze event_hot;
            analyze findings;
            """, db) { CommandTimeout = 0 };
        seed.Parameters.AddWithValue("mid", midnight);
        await SeedOpenFindingsAsync(db, midnight, 613, ct);
        seed.Parameters.AddWithValue("background", volume ? 1226897 : 0);
        int dense = volume ? 31775 : 3600;
        seed.Parameters.AddWithValue("dense", dense);
        await seed.ExecuteNonQueryAsync(ct);

        const string path = "/api/v2/reports/events.journal/data?period=24h&view=all&collapse=on&tz=Asia%2FNovosibirsk&limit=50&journal_part=overview";
        var clock = new JournalClock(end);
        await using var host = await StartOverviewHost(SearchConnections(fixture), clock: clock);
        async Task<JsonObject> Read(HttpClient client, string url)
        {
            using var response = await client.GetAsync(url, ct);
            var body = await ReportFixture.Body(response);
            Assert.True(response.IsSuccessStatusCode, body.ToJsonString());
            return body;
        }

        var plans = new PlannedConnections(fixture);
        await using var probe = await StartOverviewHost(plans, clock: clock);
        var first = await Read(probe.Client, path);
        var feeds = plans.Statements.Where(s => IsOverviewPage(s.Text("Query Text"))).ToArray();
        var summary = plans.Statements.Single(s => s.Text("Query Text").Contains("journal_histogram", StringComparison.Ordinal));
        var nodes = PlanNodes(summary["Plan"]!).ToArray();
        static bool Hot(JsonNode node) => node["Relation Name"]?.ToString().StartsWith("event_hot_d", StringComparison.Ordinal) == true;
        double skipped = feeds.SelectMany(s => PlanNodes(s["Plan"]!)).Where(Hot).Sum(n => Number(n, "Rows Removed by Filter") * Number(n, "Actual Loops"));
        double rejected = nodes.Max(n => Number(n, "Rows Removed by Join Filter") * Number(n, "Actual Loops"));
        double tail = nodes.Where(Hot).Sum(n => Number(n, "Actual Rows") * Number(n, "Actual Loops"));
        output.WriteLine($"Feed reads {feeds.Length}, filtered {skipped}, summary join rejects {rejected}, hot rows {tail}");
        var times = new List<double>();
        for (int i = 0; i < (volume ? 5 : 1); i++)
        {
            var timer = Stopwatch.StartNew();
            var page = await Read(host.Client, path);
            times.Add(timer.Elapsed.TotalMilliseconds);
            Assert.True(JsonNode.DeepEquals(first, page));
        }
        double median = times.Order().ElementAt(times.Count / 2);
        string samples = string.Join(", ", times.Select(ms => ms.ToString("F1", CultureInfo.InvariantCulture)));
        output.WriteLine(FormattableString.Invariant($"Overview HTTP ms {samples}, median {median:F1}"));
        var buckets = first["histogram"].Array("buckets");
        Assert.Equal(volume ? 27480 : 319, buckets.Sum(b => b.Number("success")));
        Assert.Equal((volume ? 813255 : dense + 4) + 1313 * 500, buckets.Sum(b => b.Number("failure")));
        var problems = first.Array("items").Where(r => r?["journal_problem"] is not null).ToArray();
        Assert.Equal(16001, problems.Single(r => r!["journal_problem"].Number("id") == 900001).Number("event_count"));
        Assert.Equal(15500, problems.Single(r => r!["journal_problem"].Number("id") == 910001).Number("event_count"));
        Assert.True(first.Flag("has_more"));
        string next = path + "&cursor=" + Uri.EscapeDataString(first.Text("next_cursor"));
        var second = await Read(host.Client, next);
        Assert.NotEmpty(second.Array("items"));
        seed.CommandText = "select public.refresh_journal_hour550(@mid-interval '2 hours')";
        Assert.Equal(true, await seed.ExecuteScalarAsync(ct));
        Assert.True(JsonNode.DeepEquals(first, await Read(host.Client, path)));
        Assert.True(JsonNode.DeepEquals(second, await Read(host.Client, next)));
        Assert.Single(feeds);
        Assert.True(rejected < 80000);
        Assert.True(tail < (volume ? 10000 : 3200));
        if (volume)
        {
            Assert.True(median < 1000);
        }
    }

    [Fact(Explicit = true)]
    public Task Mixed_day_preserves_all_pages_at_volume() => MixedDayAsync(true);

    private async Task MixedDayAsync(bool volume)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero).AddHours(-5).AddMinutes(24);
        await SeedAsync(fixture, end, ct, bulkEvents: 0);
        await using var db = await fixture.Pg.OpenAsync(ct);
        int burst = volume ? 76 : 12;
        await using var seed = new NpgsqlCommand("""
            insert into servers(id,domain_id,hostname,fqdn,role) values (900002,1,'pc01','pc01.example.test','workstation');
            select public.create_failed_logon_partitions535((@end at time zone 'UTC')::date);
            insert into failed_logon_counts(hour,domain_id,server_id,computer,event_kind,source,finding_id,attempts,first_at,last_at,samples)
            select date_trunc('hour',@end,'UTC'),1,900001,'dc01.example.test',4625,'192.0.2.'||n,900001,20,
                   @end-interval '5 minutes',@end-interval '3 minutes','[]'
            from generate_series(1,4) n;
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            -- 6,840 rows at volume. Mix exact timestamp duplicates with
            -- millisecond-resolution bursts and equal-distance ties.
            select 700000+n,@end-interval '35 minutes'-
                   (case when n/@burst%10=0 then n else n/8*8 end)*interval '50 milliseconds',
                   case when n%2=0 then 4625 else 4776 end,
                   1,name,'192.0.2.10','dc01.example.test',
                   jsonb_build_object('$server_id',900001,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                       '$principals',jsonb_build_object('TargetUserName',name,'IpAddress','192.0.2.10')),
                   '{"Status":"0xc000006a"}','{"LogonType":"3","Workstation":"client01"}'
            from generate_series(0,90*@burst-1) n
            cross join lateral (select 'burst-'||(n/@burst) as name) account;
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select 800000+n,@end-interval '2 hours'-n*interval '10 minutes',4624,1,'dc01.example.test',
                   '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}','{}','{}'
            from generate_series(1,130) n;
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select 810000+n,@end-n*interval '1 minute',4688,1,'pc01.example.test',
                   jsonb_strip_nulls(jsonb_build_object('$server_id',900002,'$channel','Security',
                      '$provider',case when n=1 then 'Other' end)),'{}','{}'
            from generate_series(1,2) n;
            """, db) { CommandTimeout = 0 };
        seed.Parameters.AddWithValue("end", end);
        await SeedOpenFindingsAsync(db, end, volume ? 617 : 3, ct);
        seed.Parameters.AddWithValue("burst", burst);
        await seed.ExecuteNonQueryAsync(ct);
        await using var host = await StartOverviewHost(SearchConnections(fixture));
        string overview = OverviewPath(end);
        string rows = overview.Replace("&journal_part=overview", "", StringComparison.Ordinal);
        async Task<JsonObject> Read(string path)
        {
            using var response = await host.Client.GetAsync(path, ct);
            var body = await ReportFixture.Body(response);
            Assert.True(response.IsSuccessStatusCode, body.ToJsonString());
            return body;
        }
        // Neither the native process stream nor refreshing clean hours may
        // change any response field, including access, links and cursors.
        async Task<List<JsonObject>> RawPages(string path)
        {
            var pages = new List<JsonObject>();
            string next = path;
            while (true)
            {
                var page = await Read(next);
                pages.Add(page);
                if (!page.Flag("has_more")) return pages;
                Assert.InRange(pages.Count, 1, 10);
                Assert.NotEmpty(page.Text("next_cursor"));
                next = path + "&cursor=" + Uri.EscapeDataString(page.Text("next_cursor"));
            }
        }
        var rawRows = await RawPages(rows);
        var rawOverview = await RawPages(overview);

        seed.CommandText = """
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select 1000000+n,@end-interval '24 hours'+n*interval '24 hours'/@stream,4688,1,'pc01.example.test',
                   '{"$server_id":900002,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing","$origin":{"plugin_id":"sli.workstations"}}',
                   '{}','{"NewProcessName":"synthetic.exe"}'
            from generate_series(0,@stream-1) n;
            select public.refresh_journal_hour550(hour)
            from (select distinct hour from public.journal_hourly_dirty550
                  where hour<date_trunc('hour',@end,'UTC')-interval '1 hour') pending;
            analyze event_hot;
            analyze findings;
            """;
        seed.Parameters.AddWithValue("stream", volume ? 246000 : 240);
        await seed.ExecuteNonQueryAsync(ct);
        seed.CommandText = """
            select count(distinct hour) from public.journal_hourly_dirty550
            where hour>=date_trunc('hour',@end,'UTC')-interval '24 hours' and hour<@end
            """;
        Assert.Equal(2L, await seed.ExecuteScalarAsync(ct));
        foreach (var (path, expected, target) in new[] { (rows, rawRows, 500), (overview, rawOverview, 800) })
        {
            var clock = Stopwatch.StartNew();
            var page = await Read(path);
            clock.Stop();
            output.WriteLine(FormattableString.Invariant($"Journal {(path == rows ? "rows" : "overview")} {clock.Elapsed.TotalMilliseconds:F1} ms"));
            if (volume) Assert.InRange(clock.Elapsed.TotalMilliseconds, 0, target);
            Assert.True(page["access"]!["allowed"]!.GetValue<bool>());
            if (path == overview)
            {
                var buckets = page["histogram"].Array("buckets");
                Assert.Equal(130, buckets.Sum(bucket => bucket.Number("success")));
                Assert.Equal(90 * burst + 83, buckets.Sum(bucket => bucket.Number("failure")));
                var problem = Assert.Single(page.Array("items"), row => row?["journal_problem"] is not null);
                Assert.Equal(900001, problem!["journal_problem"].Number("id"));
                Assert.Equal(81, problem.Number("event_count"));
            }
            else
            {
                Assert.Null(page["histogram"]);
                Assert.Contains(page.Array("items"), row => row.Number("journal_finding_id") == 900001);
            }
            var seen = new HashSet<long>();
            long witnesses = 0;
            int pages = 0;
            while (true)
            {
                Assert.True(JsonNode.DeepEquals(expected[pages], page), $"Journal response changed on page {pages + 1}");
                foreach (var item in page.Array("items"))
                {
                    if (item?["id"] is null) continue;
                    long id = item.Number("id");
                    Assert.True(seen.Add(id), $"Duplicate journal row {id}");
                    if (id is >= 700000 and < 800000) witnesses += item.Number("journal_source_count");
                }
                pages++;
                if (!page.Flag("has_more")) break;
                Assert.InRange(pages, 1, 10);
                page = await Read(path + "&cursor=" + Uri.EscapeDataString(page.Text("next_cursor")));
            }
            Assert.Equal(expected.Count, pages);
            Assert.Equal(90 * burst, witnesses);
            Assert.True(pages >= 3);
            Assert.Contains(810001, seen);
            Assert.Contains(810002, seen);
            Assert.Equal(Enumerable.Range(800001, 130).Select(id => (long)id), seen.Where(id => id is > 800000 and < 810000).Order());
        }
    }

    [Fact(Explicit = true)]
    public async Task Stand_volume_validation_search_counts_the_entire_day()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        var end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero).AddHours(-5).AddMinutes(3);
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await using var seed = new NpgsqlCommand("""
            insert into servers(id,domain_id,hostname,fqdn,role) values (900001,1,'dc01','dc01.example.test','domain_controller');
            insert into storage_v2_channel(value) values ('Security') on conflict do nothing;
            select create_event_storage_partitions((@end at time zone 'UTC')::date-1,(@end at time zone 'UTC')::date);
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            select 1000000+n,@end-interval '24 hours'+n*interval '24 hours'/550000,
                   case when n%55<17 then 4776 when n%2=0 then 4624 else 4625 end,
                   1,account,'client01','dc01.example.test',
                   jsonb_build_object('$server_id',900001,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                       '$principals',jsonb_build_object('TargetUserName',account),'IpPort',n%65000),
                   jsonb_build_object('Status',case when n%5=0 then '0x0' else '0xc000006a' end),
                   '{"Workstation":"client01","LogonType":"3"}'
            from generate_series(0,549999) n
            cross join lateral (select 'account-'||((n/55*17+n%55)/2%10000) as account) names
            """, db) { CommandTimeout = 0 };
        seed.Parameters.AddWithValue("end", end);
        await seed.ExecuteNonQueryAsync(ct);
        seed.CommandText = "vacuum (analyze) event_hot";
        await seed.ExecuteNonQueryAsync(ct);
        seed.CommandText = """
            select public.refresh_journal_hour550(hour)
            from (select distinct hour from public.journal_hourly_dirty550) pending
            """;
        await seed.ExecuteNonQueryAsync(ct);
        // Only the account, status and UTC ten-minute bucket vary in the
        // repeat key. Every validation in this fixture is a user event.
        seed.CommandText = """
            select count(*),count(distinct (date_bin(interval '10 minutes',time_created_utc,timestamptz 'epoch'),
                   actor,outcome->>'Status'))
            from event_hot where event_kind=4776 and time_created_utc>=@end-interval '1 day' and time_created_utc<@end
            """;
        await using var expected = await seed.ExecuteReaderAsync(ct);
        Assert.True(await expected.ReadAsync(ct));
        long events = expected.GetInt64(0), groups = expected.GetInt64(1);
        Assert.Equal(170000, events);
        var connections = SearchConnections(fixture);
        await using var host = await StartOverviewHost(connections);
        using var initial = await host.Client.GetAsync(OverviewPath(end, "rows"), ct);
        Assert.True(initial.IsSuccessStatusCode, (await ReportFixture.Body(initial)).ToJsonString());
        async Task<(JsonObject Body, double Elapsed)> Read(string part, int limit = 50, string filter = "&q=4776")
        {
            string path = OverviewPath(end, part, limit: limit) + filter;
            var clock = Stopwatch.StartNew();
            using var response = await host.Client.GetAsync(path, ct);
            var body = await ReportFixture.Body(response);
            clock.Stop();
            output.WriteLine(FormattableString.Invariant($"{part} {filter} {response.StatusCode} {clock.Elapsed.TotalMilliseconds:F1} ms, events {body["journal_event_count"]}, groups {body["filtered_count"]}"));
            Assert.True(response.IsSuccessStatusCode, body.ToJsonString());
            return (body, clock.Elapsed.TotalMilliseconds);
        }
        var (allRows, rowsMs) = await Read("rows", filter: "");
        var (all, allMs) = await Read("overview", filter: "");
        var (page, codeRowsMs) = await Read("rows");
        var (summary, summaryMs) = await Read("summary", 1);
        var (overview, overviewMs) = await Read("overview");
        Assert.Equal(50, page.Array("items").Count);
        Assert.True(page.Flag("has_more"));
        Assert.All(page.Array("items"), row => Assert.Equal(4776, row.Number("event_id")));
        Assert.Equal(events, summary.Number("journal_event_count"));
        Assert.Equal(groups, summary.Number("filtered_count"));
        Assert.True(JsonNode.DeepEquals(page["items"], overview["items"]));
        Assert.Equal(groups, overview.Number("filtered_count"));
        Assert.Equal(summary.Number("journal_event_count"), overview.Number("journal_event_count"));
        Assert.Equal(summary.Number("journal_event_count"), overview["journal_facets"]?["event_codes"].Number("4776"));
        Assert.Equal(summary.Number("journal_event_count"), overview["journal_facets"]?["computers"].Number("dc01.example.test"));
        var plans = new PlannedConnections(fixture, trace: true);
        await using var profile = await StartOverviewHost(plans, output);
        foreach (string part in new[] { "overview", "rows", "summary" })
        {
            plans.Commands.Clear();
            plans.Statements.Clear();
            var clock = Stopwatch.StartNew();
            using var response = await profile.Client.GetAsync(OverviewPath(end, part) + (part == "summary" ? "&q=4776" : ""), ct);
            response.EnsureSuccessStatusCode();
            await ReportFixture.Body(response);
            output.WriteLine($"{part} profiled {clock.Elapsed.TotalMilliseconds:F1} ms");
            foreach (var command in plans.Commands)
            {
                string firstLine = command.Sql.Split('\n', 2)[0];
                output.WriteLine($"  {command.Milliseconds:F2} ms {firstLine[..Math.Min(78, firstLine.Length)]}");
            }
            foreach (var plan in plans.Statements)
            {
                output.WriteLine($"  {plan["Execution Time"]} ms {plan["Plan"].Number("Shared Read Blocks")} read {plan["Plan"].Number("Shared Hit Blocks")} hit");
                foreach (var node in PlanNodes(plan["Plan"]!).Where(n => n.Number("Actual Loops") > 0 &&
                    (n["Relation Name"] != null || Number(n, "Actual Rows") > 1000)))
                    output.WriteLine($"    {node["Node Type"]} {node["Relation Name"]} {node["Index Name"]} {node["Actual Rows"]} x {node["Actual Loops"]} rows {node["Shared Read Blocks"]}/{node["Shared Hit Blocks"]} blocks");
            }
        }
        Assert.Equal(550000, all["histogram"].Array("buckets").Sum(bucket => bucket.Number("success") + bucket.Number("failure")));
        Assert.True(JsonNode.DeepEquals(allRows["items"], all["items"]));
        Assert.True(summaryMs <= 200, $"Summary took {summaryMs:F1} ms");
        Assert.True(allMs <= 300, $"Overview took {allMs:F1} ms");
        Assert.True(rowsMs <= 300, $"Rows took {rowsMs:F1} ms");
        Assert.True(codeRowsMs <= 300, $"Code rows took {codeRowsMs:F1} ms");
        Assert.True(overviewMs <= 300, $"Code overview took {overviewMs:F1} ms");
    }

    [Fact(Explicit = true)]
    public async Task Million_events_code_search_returns_page_and_exact_summary_under_two_seconds()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        var end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        await fixture.StartAsync(ct);
        await SeedAsync(fixture, end, ct, bulkEvents: 0);
        await using (var db = await fixture.Pg.OpenAsync(ct))
        await using (var seed = new NpgsqlCommand("""
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            select 1000000+n,@end-interval '24 hours'+n*interval '86400 microseconds',
                case when n%25=0 then 4625 else 4776 end,1,'account-'||(n%113),'192.0.2.10','dc01.example.test',
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}',
                '{"Status":"0xc000006a"}','{"Workstation":"client01","LogonType":"3"}'
            from generate_series(0,999999) n
            """, db) { CommandTimeout = 0 })
        {
            seed.Parameters.AddWithValue("end", end);
            await seed.ExecuteNonQueryAsync(ct);
            seed.CommandText = "vacuum (analyze) event_hot";
            await seed.ExecuteNonQueryAsync(ct);
        }

        var connections = SearchConnections(fixture);
        await using var host = await StartOverviewHost(connections);
        using var initial = await host.Client.GetAsync(OverviewPath(end, "rows"), ct);
        Assert.True(initial.IsSuccessStatusCode, (await ReportFixture.Body(initial)).ToJsonString());
        var timer = Stopwatch.StartNew();
        using var rows = await host.Client.GetAsync(OverviewPath(end, "rows") + "&q=4776", ct);
        var page = await ReportFixture.Body(rows);
        double rowsMs = timer.Elapsed.TotalMilliseconds;
        using var summary = await host.Client.GetAsync(OverviewPath(end, "summary") + "&q=4776", ct);
        var totals = await ReportFixture.Body(summary);
        timer.Stop();
        output.WriteLine(FormattableString.Invariant($"24 h, 1,000,003 events, 4776: rows {rowsMs:F1} ms, summary {timer.Elapsed.TotalMilliseconds - rowsMs:F1} ms, combined {timer.Elapsed.TotalMilliseconds:F1} ms"));
        Assert.True(rows.IsSuccessStatusCode, page.ToJsonString());
        Assert.True(summary.IsSuccessStatusCode, totals.ToJsonString());

        Assert.Equal(50, page.Array("items").Count);
        Assert.True(page.Flag("has_more"));
        Assert.All(page.Array("items"), item => Assert.Equal(4776, item.Number("event_id")));
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var count = new NpgsqlCommand("""
            select count(*),count(distinct (date_bin(interval '10 minutes',time_created_utc,timestamptz 'epoch'),
                   actor,coalesce(fields->>'Workstation',source)))
            from event_hot where domain_id=1 and event_kind=4776 and time_created_utc>=@start and time_created_utc<@end
            """, owner);
        count.Parameters.AddWithValue("start", end.AddDays(-1));
        count.Parameters.AddWithValue("end", end);
        await using var expected = await count.ExecuteReaderAsync(ct);
        Assert.True(await expected.ReadAsync(ct));
        Assert.Equal(expected.GetInt64(0), totals.Number("journal_event_count"));
        Assert.Equal(expected.GetInt64(1), totals.Number("filtered_count"));
        Assert.True(timer.Elapsed < TimeSpan.FromSeconds(2), $"Page and summary took {timer.Elapsed.TotalMilliseconds:F1} ms");
    }

    [Fact]
    public async Task Search_returns_exact_codes_accounts_and_recorders_under_two_seconds()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        var end = await databases.StartFullCopyAsync(fixture, ct);
        await using (var db = await fixture.Pg.OpenAsync(ct))
        await using (var seed = new NpgsqlCommand("""
            update servers set hostname='LAB-DC01' where id=900001;
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
            values(610000,@end-interval '1 minute',4688,1,'EXAMPLE\Administrator',null,null,'LAB-DC01',
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing",
                  "$principals":{"SubjectUserName":"Administrator","SubjectDomainName":"EXAMPLE"}}',
                '{}','{"NewProcessName":"example.exe"}');
            """, db))
        {
            seed.Parameters.AddWithValue("end", end);
            await seed.ExecuteNonQueryAsync(ct);
        }

        var connections = SearchConnections(fixture);
        var facts = EventsJournalSemanticsTests.WithQueue(EventsJournalSemanticsTests.Facts());
        var reader = new EventsJournalReader(new ReportRunner(new SearchTimings(new ReportDatabase(connections), output)),
            new ReportFixture.FactsRepo(facts), new SemanticDatabase(connections), null!);
        await using var host = await ReportFixture.Start(facts,
            new ReportDefinitionRegistry().Get("events.journal")!, nativeReader: reader);
        string from = Uri.EscapeDataString(end.AddHours(-24).ToString("O", CultureInfo.InvariantCulture));
        string to = Uri.EscapeDataString(end.ToString("O", CultureInfo.InvariantCulture));
        string request = $"/api/v2/reports/events.journal/data?period=custom&from={from}&to={to}&collapse=on&journal_part=rows";
        using (var initialPage = await host.Client.GetAsync(request + "&limit=1", ct))
            Assert.True(initialPage.IsSuccessStatusCode, (await ReportFixture.Body(initialPage)).ToJsonString());
        var failures = new List<string>();
        foreach (string term in new[] { "4688", "Administrator", "LAB-DC01" })
        {
            var clock = Stopwatch.StartNew();
            using var response = await host.Client.GetAsync(
                request + "&limit=50&q=" + term, ct);
            var body = await ReportFixture.Body(response);
            clock.Stop();
            output.WriteLine(FormattableString.Invariant($"{term}: {clock.Elapsed.TotalMilliseconds:F1} ms"));
            if (!response.IsSuccessStatusCode) failures.Add($"{term}: {body["error"]}");
            else if (!body["items"]!.AsArray().Any(row => row!["id"]!.GetValue<long>() == 610000))
                failures.Add($"{term}: expected matching event missing");
            if (clock.Elapsed >= TimeSpan.FromSeconds(2)) failures.Add($"{term} took {clock.Elapsed.TotalMilliseconds:F1} ms");
        }
        Assert.Empty(failures);
    }

    private static PostgresConnectionFactory SearchConnections(SqlPostgresFixture fixture)
    {
        // The installed application reuses pooled connections across report reads.
        var settings = new NpgsqlConnectionStringBuilder(fixture.Dsn("adlog_user")) { Pooling = true };
        return new PostgresConnectionFactory(new ConfigurationBuilder().AddInMemoryCollection(
            new Dictionary<string, string?> { ["ConnectionStrings:Sli"] = settings.ConnectionString }).Build());
    }

    [Fact]
    public async Task Cold_postgres_page_preserves_rows_within_the_read_and_time_budgets()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        var end = await databases.StartFullCopyAsync(fixture, ct);
        // Measure the index on the current schema used by the journal reader.
        string indexDefinition;
        await using (var owner = await fixture.Pg.OpenAsync(ct))
        {
            await using var definition = new NpgsqlCommand("select pg_get_indexdef('public.finding_event_journal425'::regclass)", owner);
            indexDefinition = Assert.IsType<string>(await definition.ExecuteScalarAsync(ct));
            await PostCollectionPostgres.Sql(owner, "drop index public.finding_event_journal425", ct);
        }
        var connections = new Connections(fixture);
        var reportDatabase = new ReportDatabase(connections);
        var semanticDatabase = new SemanticDatabase(connections);
        var boundary = end.AddDays(-14);
        var baseline = new List<(JsonObject Page, JsonArray Links)>();
        for (int i = 0; i < Periods.Length; i++)
            baseline.Add(await RunAsync(i, pageOnly: false));

        await using (var owner = await fixture.Pg.OpenAsync(ct))
            await PostCollectionPostgres.Sql(owner, indexDefinition, ct);
        var facts = EventsJournalSemanticsTests.WithQueue(EventsJournalSemanticsTests.Facts());
        var reader = new EventsJournalReader(new ReportRunner(reportDatabase), new ReportFixture.FactsRepo(facts), semanticDatabase, null!);
        await using var host = await ReportFixture.Start(facts, new ReportDefinitionRegistry().Get("events.journal")!, nativeReader: reader);
        for (int i = 0; i < Periods.Length; i++)
        {
            var optimized = await RunAsync(i, pageOnly: true);
            foreach (string key in new[] { "items", "has_more", "next_cursor" })
                Assert.True(JsonNode.DeepEquals(baseline[i].Page[key], optimized.Page[key]), $"{Periods[i].Label}: {key} changed");
            Assert.True(JsonNode.DeepEquals(baseline[i].Links, optimized.Links), $"{Periods[i].Label}: problem links changed");
            Assert.NotEmpty(optimized.Links);

            await fixture.Pg.RestartExistingAsync(ct);
            var (label, hours) = Periods[i];
            string from = Uri.EscapeDataString(end.AddHours(-hours).ToString("O", CultureInfo.InvariantCulture));
            string to = Uri.EscapeDataString(end.ToString("O", CultureInfo.InvariantCulture));
            var clock = Stopwatch.StartNew();
            using var response = await host.Client.GetAsync($"/api/v2/reports/events.journal/data?period=custom&from={from}&to={to}&collapse=on&limit=50", ct);
            var body = await ReportFixture.Body(response);
            clock.Stop();
            Assert.True(response.IsSuccessStatusCode, body.ToJsonString());
            var items = body["items"]!.AsArray();
            Assert.Equal(baseline[i].Page["items"]!.AsArray().Select(row => row!["id"]!.GetValue<long>()),
                items.Select(row => row!["id"]!.GetValue<long>()));
            Assert.Equal(900001L, items[0]!["journal_finding_id"]!.GetValue<long>());
            output.WriteLine(FormattableString.Invariant($"{label} cold HTTP response: {clock.Elapsed.TotalMilliseconds:F1} ms"));
            Assert.True(clock.Elapsed <= TimeSpan.FromSeconds(2), $"{label} HTTP response took {clock.Elapsed.TotalMilliseconds:F1} ms");
        }

        await using (var db = await reportDatabase.OpenAsync(false, ct))
        {
            var first = baseline[0].Page;
            string cursor = first["next_cursor"]!.GetValue<string>();
            var previous = await ReadAsync(db, Options, end.AddHours(-2), end, boundary, ct, cursor: cursor);
            var next = await ReadAsync(db, Options with { PageOnly = true }, end.AddHours(-2), end, boundary, ct, cursor: cursor);
            Assert.True(JsonNode.DeepEquals(previous["items"], next["items"]));
            Assert.True(JsonNode.DeepEquals(previous["next_cursor"], next["next_cursor"]));
            var expanded = await ReadAsync(db, Options with { PageOnly = true, Expand = 600003 }, end.AddHours(-2), end, boundary, ct);
            Assert.Equal(new long[] { 600003, 600002, 600001 },
                expanded["items"]!.AsArray().Select(row => row!["id"]!.GetValue<long>()));
        }

        async Task<(JsonObject Page, JsonArray Links)> RunAsync(int period, bool pageOnly)
        {
            // A new postmaster starts with empty shared buffers. The host file cache is outside this fixture.
            await fixture.Pg.RestartExistingAsync(ct);
            var measurements = new List<Measurement>();
            var (label, hours) = Periods[period];
            await using var db = await reportDatabase.OpenAsync(false, ct);
            var page = await ReadAsync(new MeasuredSession(db, measurements), Options with { PageOnly = pageOnly },
                end.AddHours(-hours), end, boundary, ct);
            var items = page["items"]!.AsArray();
            Assert.Equal(50, items.Count);
            var ids = items.Select(row => row!["id"]!.GetValue<long>())
                .Concat(items.SelectMany(row => (row!["_journal_members"] as JsonArray ?? [])
                    .Select(member => member![0]!.GetValue<long>())))
                .Distinct().ToArray();
            await using var semantic = await semanticDatabase.OpenAsync(false, ct);
            object?[] args = [ids, new long[] { 1 }];
            var explain = await semantic.QueryAsync(Explain + EventsJournalReader.ProblemLinksSql, ct, args);
            measurements.Add(Measure("Link problems", explain.Single()!["QUERY PLAN"]![0]!));
            var links = await semantic.QueryAsync(EventsJournalReader.ProblemLinksSql, ct, args);
            double total = measurements.Sum(entry => entry.Milliseconds);
            string phase = pageOnly ? "After" : "Before";
            foreach (var entry in measurements)
                output.WriteLine(FormattableString.Invariant($"| {label} | {phase} | {entry.Statement} | {entry.Blocks} | {entry.Milliseconds:F1} |"));
            output.WriteLine(FormattableString.Invariant($"{label} {phase}: {total:F1} ms across the measured statements"));
            if (pageOnly)
            {
                Assert.All(measurements, entry => Assert.True(entry.Blocks <= 2000,
                    $"{label} {entry.Statement} read {entry.Blocks} blocks"));
                Assert.True(total <= 2000, $"{label} took {total:F1} ms");
            }
            return (page, links);
        }
    }

    [Fact]
    public async Task Journal_overview_groups_counted_attempts_and_keeps_changes_and_service_searchable()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        await SeedAsync(fixture, end, ct, bulkEvents: 0, pairedEvidence: true);
        await using var seed = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(seed, """
            update findings set status='repeated' where id=900001;
            select public.create_failed_logon_partitions535(current_date-1);
            insert into failed_logon_counts(hour,domain_id,server_id,computer,event_kind,source,finding_id,attempts,first_at,last_at,samples)
            select stamp,domain_id,(method->>'$server_id')::bigint,computer,4625,'192.0.2.'||n,900001,case when n=1 then 124 else 125 end,
                   stamp+interval '10 minutes',stamp+interval '20 minutes','[]'
            from event_hot cross join generate_series(1,40) n
            cross join lateral (select date_trunc('hour',time_created_utc,'UTC') stamp) bucket where event_id=600002;
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
            select id,h.time_created_utc-interval '10 minutes',code,h.domain_id,h.actor,h.target,h.source,h.computer,
                   h.method||case when code=7040 then '{"$channel":"System","$provider":"Service Control Manager"}' else '{}' end::jsonb,
                   '{}','{}'
            from event_hot h cross join (values (620001,4720),(620002,5136),(620003,7040),(620004,4624)) rows(id,code)
            where h.event_id=600002;
            """, ct);
        var connections = new Connections(fixture);
        var sourceFacts = EventsJournalSemanticsTests.WithQueue(EventsJournalSemanticsTests.Facts());
        var facts = sourceFacts with
        {
            Definitions = [..sourceFacts.Definitions, ReportFixture.J("""
                {"report_key":"security.events.chains","version":1,"dataset_version":1,"definition_json":{"actions":["view"]},"actions_json":["view"],"fields_json":[{"category":"security"},{"category":"technical"},{"category":"raw_evidence"}]}
                """)],
            ReportAssignments = [..sourceFacts.ReportAssignments, ReportFixture.J("""
                {"report_key":"security.events.chains","effect":"allow","allowed_actions":["view"],"field_categories":["security","technical","raw_evidence"],"scope_json":{"kind":"all"}}
                """)],
            AllCapabilities = [..sourceFacts.AllCapabilities, ReportFixture.J("""{"capability_key":"events.view"}""")],
        };
        var definition = new ReportDefinitionRegistry().Get("events.journal")!;
        Task<JsonObject> Read(string view = "all", string? search = null, bool attempts = false, AccessFacts? caller = null)
        {
            caller ??= facts;
            var reader = new EventsJournalReader(new ReportRunner(new ReportDatabase(connections)), new ReportFixture.FactsRepo(caller),
                new SemanticDatabase(connections), null!);
            var access = new ReportEligibility().Compose(caller, new CapabilityComposer().Compose(caller));
            var grants = access.Reports.Single(report => report.ReportKey == "events.explorer").Grants;
            return reader.QueryAsync(new(definition, access, new Principal("session", 7, caller.Role),
                new() {
                    ["period"] = new JsonObject { ["from_utc"] = end.AddHours(-1).ToString("O"), ["to_utc"] = end.ToString("O") },
                    ["collapse"] = "on", ["view"] = view, ["q"] = search, ["show_problem_attempts"] = attempts ? "on" : null,
                    ["journal_part"] = view == "all" && search is null ? "overview" : null,
                },
                new(null, 50, "UTC", null, "desc", null), ReportScope.All, null, "view", _ => true, grants), ct);
        }

        var overview = await Read();
        var rows = overview["items"]!.AsArray();
        var collapsed = Assert.Single(rows, row => row!["journal_problem"] is not null)!;
        Assert.Equal(900001, collapsed["journal_problem"]!["id"]!.GetValue<int>());
        Assert.Equal(5000, collapsed["event_count"]!.GetValue<int>());
        Assert.Equal(40, collapsed["journal_problem"]!["address_count"]!.GetValue<int>());
        Assert.Equal(2, overview["journal_change_count"]!.GetValue<int>());
        Assert.DoesNotContain(rows, row => row?["event_id"]?.GetValue<int>() is 4720 or 5136 or 7040);
        Assert.Contains((await Read(search: "4720"))["items"]!.AsArray(), row => row?["event_id"]?.GetValue<int>() == 4720);
        Assert.Contains((await Read(search: "5136"))["items"]!.AsArray(), row => row?["event_id"]?.GetValue<int>() == 5136);
        Assert.Contains((await Read("service"))["items"]!.AsArray(), row => row?["event_id"]?.GetValue<int>() == 7040);
        var buckets = overview["histogram"]!["buckets"]!.AsArray();
        Assert.Equal(1, buckets.Sum(bucket => bucket!["success"]!.GetValue<int>()));
        Assert.Equal(5002, buckets.Sum(bucket => bucket!["failure"]!.GetValue<int>()));
        await PostCollectionPostgres.Sql(seed, """
            select public.refresh_journal_hour550(hour)
            from (select distinct hour from public.journal_hourly_dirty550) pending
            """, ct);
        Assert.True(JsonNode.DeepEquals(overview["histogram"], (await Read())["histogram"]));
        await PostCollectionPostgres.Sql(seed, """
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields,source_sha256,evidence_role)
            select 900001,event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields,
                   sha256(event_id::text::bytea),'synthetic_witness' from event_hot where event_id=620004;
            """, ct);
        var expanded = Assert.Single((await Read(attempts: true))["items"]!.AsArray(), row => row!["journal_problem"] is not null)!;
        Assert.Equal(5001, expanded["event_count"]!.GetValue<int>());
        Assert.Equal(new[] { 600001, 620004 }, expanded["journal_problem"]!["attempts"]!.AsArray().Select(row => row!["id"]!.GetValue<int>()));
        var restricted = facts with {
            IsOwner = false, Role = "viewer",
            ReportAssignments = facts.ReportAssignments.Select(grant => RestrictToOtherDomain(grant)).ToArray(),
            DirectCapabilities = facts.DirectCapabilities.Select(grant => RestrictToOtherDomain(grant)).ToArray(),
        };
        var otherDomain = await Read(caller: restricted);
        Assert.Empty(otherDomain["items"]!.AsArray());
        Assert.Equal(0, otherDomain["journal_change_count"]?.GetValue<int>() ?? 0);
        Assert.Null(otherDomain["histogram"]);

        await PostCollectionPostgres.Sql(seed, "update findings set status='closed' where id=900001", ct);
        var closed = (await Read())["items"]!.AsArray();
        Assert.DoesNotContain(closed, row => row?["journal_problem"] is not null);
        Assert.Contains(closed, row => row?["journal_failed_logon_count"]?.GetValue<bool>() == true);

        static System.Text.Json.JsonElement RestrictToOtherDomain(System.Text.Json.JsonElement grant)
        {
            var restricted = JsonNode.Parse(grant.GetRawText())!.AsObject();
            restricted["scope_json"] = JsonNode.Parse("""{"kind":"domain","ids":[2]}""");
            return ReportFixture.J(restricted.ToJsonString());
        }
    }

    [Fact]
    public async Task Open_evidence_is_hidden_before_pairing_totals_and_paging_are_presented()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        await SeedAsync(fixture, end, ct, bulkEvents: 0, pairedEvidence: true);
        var connections = new Connections(fixture);
        var reportDatabase = new ReportDatabase(connections);
        var facts = EventsJournalSemanticsTests.WithQueue(EventsJournalSemanticsTests.Facts());
        var reader = new EventsJournalReader(new ReportRunner(reportDatabase), new ReportFixture.FactsRepo(facts),
            new SemanticDatabase(connections), null!);
        var access = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
        var definition = new ReportDefinitionRegistry().Get("events.journal")!;
        var grants = access.Reports.Single(report => report.ReportKey == "events.explorer").Grants;
        Task<JsonObject> Read(string toggle, string? search = null, string collapse = "off", long? expand = null, string? cursor = null, int limit = 50) => reader.QueryAsync(new(definition, access, new Principal("session", 7, "admin"),
            new() {
                ["period"] = new JsonObject { ["from_utc"] = end.AddMinutes(-11).ToString("O"), ["to_utc"] = end.ToString("O") },
                ["collapse"] = collapse, ["hide_open_problem_evidence"] = toggle, ["q"] = search,
                ["expand"] = expand is { } id ? JsonValue.Create(id) : null,
            },
            new(cursor, limit, "UTC", null, "desc", null), ReportScope.All, null, "view", _ => true, grants), ct);

        var visible = await Read("off");
        var rows = visible["items"]!.AsArray();
        Assert.Equal(new long[] { 600003, 600002 }, rows.Select(row => row!["id"]!.GetValue<long>()));
        Assert.Equal(900001L, rows[1]!["journal_finding_id"]!.GetValue<long>());
        Assert.Equal(2, rows[1]!["journal_source_count"]!.GetValue<int>());
        Assert.Equal(3, visible["journal_counts"]!["failures"]!.GetValue<int>());

        var hidden = await Read("on");
        Assert.Equal(600003L, Assert.Single(hidden["items"]!.AsArray())!["id"]!.GetValue<long>());
        Assert.Equal(1, hidden["journal_counts"]!["failures"]!.GetValue<int>());
        Assert.Equal(1, hidden["filtered_count"]!.GetValue<int>());
        Assert.Equal(1, hidden["journal_event_count"]!.GetValue<int>());
        Assert.Empty((await Read("on", "4776"))["items"]!.AsArray());
        Assert.Equal(600001L, Assert.Single((await Read("off", "4776"))["items"]!.AsArray())!["id"]!.GetValue<long>());

        await using var seed = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(seed, "update findings set status='closed' where id=900001", ct);
        Assert.Equal(2, (await Read("on"))["items"]!.AsArray().Count);

        await PostCollectionPostgres.Sql(seed, """
            update findings set status='new' where id=900001;
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
            select 610000+n,h.time_created_utc+n*interval '10 milliseconds',event_kind,domain_id,actor,target,source,computer,method,outcome,fields
            from event_hot h cross join generate_series(1,131) n where h.event_id=600002;
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields,source_sha256,evidence_role)
            select 900001,event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields,
                sha256(event_id::text::bytea),'synthetic_witness' from event_hot where event_id between 610001 and 610131;
            """, ct);
        var linked = await Read("off", collapse: "on");
        var group = Assert.Single(linked["items"]!.AsArray())!;
        Assert.Equal(133, group["event_count"]!.GetValue<int>());
        Assert.Equal(134, group["journal_source_count"]!.GetValue<int>());
        long anchor = group["id"]!.GetValue<long>();
        var firstPage = await Read("off", collapse: "on", expand: anchor, limit: 100);
        var lastPage = await Read("off", collapse: "on", expand: anchor, cursor: firstPage["next_cursor"]!.GetValue<string>(), limit: 100);
        var members = firstPage["items"]!.AsArray().Concat(lastPage["items"]!.AsArray()).ToArray();
        Assert.Equal(134, members.Select(row => row!["id"]!.GetValue<long>()).Distinct().Count());
        Assert.Equal(134, members.Length);
        Assert.False(lastPage["has_more"]!.GetValue<bool>());
        Assert.Equal(900001L, group["journal_finding_id"]!.GetValue<long>());
        var remaining = await Read("on", collapse: "on");
        var unrelated = Assert.Single(remaining["items"]!.AsArray())!;
        Assert.Equal(600003L, unrelated["id"]!.GetValue<long>());
        Assert.Null(unrelated["journal_finding_id"]);
        Assert.Equal(1, remaining["journal_event_count"]!.GetValue<int>());
    }

    [Fact]
    public async Task Problem_journal_pages_groups_from_880435_copied_attempts_across_38_addresses()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        await SeedAsync(fixture, end, ct, bulkEvents: 0);
        await using (var db = await fixture.Pg.OpenAsync(ct))
        await using (var seed = new NpgsqlCommand("""
            delete from finding_event_copies337 where finding_id=900001;
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,actor,target,
                source,computer,method,outcome,fields,source_sha256,evidence_role)
            select 900001,1000000+n,@end-interval '69 hours 51 minutes'+n*interval '285 milliseconds'
                +case when n=880435 then interval '4 seconds' else interval '0' end,
                4625,1,'Administrator','dc01.example.test','192.0.2.'||(1+n%38),'dc01.example.test',
                jsonb_build_object('$server_id',900001,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                    '$principals',jsonb_build_object('TargetUserName','Administrator')),
                '{"Status":"0xc000006a"}','{"LogonType":"3"}',sha256(n::text::bytea),'synthetic_witness'
            from generate_series(1,880435) n;
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,actor,target,
                source,computer,method,outcome,fields,source_sha256,evidence_role)
            select finding_id,1880436,time_created_utc+interval '10 milliseconds',4776,domain_id,actor,target,
                'n7e0278',computer,jsonb_set(method,'{$principals,Workstation}','"n7e0278"'),outcome,'{}',
                sha256('companion'::bytea),'synthetic_witness'
            from finding_event_copies337 where finding_id=900001 and event_id=1880435;
            -- Fourteen distinct targeted accounts from the same source.
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
            select 2000000+n,@end-interval '24 minutes'+n*interval '73 milliseconds',
                4625,1,'spray-target-'||(n%14),'dc01.example.test','203.0.113.23','dc01.example.test',
                jsonb_build_object('$server_id',900001,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                    '$principals',jsonb_build_object('TargetUserName','spray-target-'||(n%14))),
                '{"Status":"0xc000006a"}','{"LogonType":"3"}'
            from generate_series(1,14*1080) n;
            analyze finding_event_copies337;
            """, db) { CommandTimeout = 0 })
        {
            seed.Parameters.AddWithValue("end", end);
            await seed.ExecuteNonQueryAsync(ct);
        }
        var connections = new Connections(fixture);
        var facts = EventsJournalSemanticsTests.WithQueue(EventsJournalSemanticsTests.Facts());
        var reader = new EventsJournalReader(new ReportRunner(new ReportDatabase(connections)), new ReportFixture.FactsRepo(facts),
            new SemanticDatabase(connections), null!);
        await using var host = await ReportFixture.Start(facts, new ReportDefinitionRegistry().Get("events.journal")!, nativeReader: reader);
        const string path = "/api/v2/reports/events.journal/data?finding=900001&view=failures&collapse=on&limit=25";
        var clock = Stopwatch.StartNew();
        var first = await Read(path + "&journal_part=rows");
        output.WriteLine(FormattableString.Invariant($"880435 attempts / 38 addresses, first group page HTTP: {clock.Elapsed.TotalMilliseconds:F1} ms"));
        Assert.True(first["journal_summary_pending"]?.GetValue<bool>() == true);
        Assert.Null(first["filtered_count"]);
        var rows = first["items"]!.AsArray();
        Assert.Equal(25, rows.Count);
        Assert.All(rows, row =>
        {
            Assert.Equal(900001L, row!["journal_finding_id"]!.GetValue<long>());
            Assert.True(row["event_count"]!.GetValue<long>() > 1);
            Assert.EndsWith("\\Administrator", row["journal_account"]!.GetValue<string>());
        });
        var paired = rows[0]!;
        Assert.Equal(4625, paired["event_id"]!.GetValue<int>());
        Assert.Equal("n7e0278", paired["journal_workstation"]!.GetValue<string>());
        Assert.StartsWith("192.0.2.", paired["journal_address"]!.GetValue<string>());
        Assert.Equal(paired["event_count"]!.GetValue<long>() + 1, paired["journal_source_count"]!.GetValue<long>());

        clock.Restart();
        var next = await Read(path + "&cursor=" + Uri.EscapeDataString(first["next_cursor"]!.GetValue<string>()));
        output.WriteLine(FormattableString.Invariant($"880435 attempts / 38 addresses, second group page HTTP: {clock.Elapsed.TotalMilliseconds:F1} ms"));
        Assert.Equal(25, next["items"]!.AsArray().Count);
        Assert.Empty(rows.Select(row => row!["id"]!.ToString()).Intersect(next["items"]!.AsArray().Select(row => row!["id"]!.ToString())));
        var expanded = await Read(path + "&expand=1880435");
        Assert.Equal(new long[] { 1880436, 1880435 }, expanded["items"]!.AsArray().Take(2).Select(row => row!["id"]!.GetValue<long>()));
        clock.Restart();
        var summary = await Read(path + "&journal_part=summary");
        output.WriteLine(FormattableString.Invariant($"880435 attempts / 38 addresses, source totals HTTP: {clock.Elapsed.TotalMilliseconds:F1} ms"));
        Assert.Equal(880436L, summary["journal_event_count"]!.GetValue<long>());
        Assert.Empty(summary["items"]!.AsArray());

        async Task<JsonObject> Read(string url)
        {
            using var response = await host.Client.GetAsync(url, ct);
            var result = await ReportFixture.Body(response);
            Assert.True(response.IsSuccessStatusCode, result.ToJsonString());
            return result;
        }
    }

    [Fact]
    public async Task Cold_service_page_collapses_lab_process_bursts_without_waiting_for_totals()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        var end = await databases.StartFullCopyAsync(fixture, ct);
        await using (var db = await fixture.Pg.OpenAsync(ct))
        await using (var seed = new NpgsqlCommand("""
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
            select 700000+n,@end-interval '2 hours'+(n/6)*interval '26 seconds',
                case when n<1599 then 4688 else 4624 end,1,
                case when n<1599 then 'S-1-0-0' else 'NT AUTHORITY\СИСТЕМА' end,
                'dc01.example.test',null,'dc01.example.test',
                jsonb_build_object('$server_id',900001,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                    '$principals',case when n<1599 then jsonb_build_object('TargetUserSid','S-1-0-0','SubjectUserName','operator','SubjectDomainName','EXAMPLE')
                      else jsonb_build_object('TargetUserName','СИСТЕМА','TargetDomainName','NT AUTHORITY','TargetUserSid','S-1-5-18') end),
                '{}',case when n<1599 then jsonb_build_object('NewProcessName','synthetic-process-'||(n%8)||'.exe','ParentProcessName','synthetic-parent.exe')
                    else '{"LogonType":"5"}'::jsonb end
            from generate_series(1,1637) n;
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
            select 710000+n,@end-interval '3 minutes'+n*interval '1 second',4728,1,'EXAMPLE\operator',
                'test-group',null,'dc01.example.test',
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}','{}','{}'
            from generate_series(1,3) n;
            analyze event_hot;
            """, db) { CommandTimeout = 0 })
        {
            seed.Parameters.AddWithValue("end", end);
            await seed.ExecuteNonQueryAsync(ct);
        }
        var connections = new Connections(fixture);
        var facts = EventsJournalSemanticsTests.WithQueue(EventsJournalSemanticsTests.Facts());
        var reader = new EventsJournalReader(new ReportRunner(new ReportDatabase(connections)), new ReportFixture.FactsRepo(facts),
            new SemanticDatabase(connections), null!);
        await using var host = await ReportFixture.Start(facts, new ReportDefinitionRegistry().Get("events.journal")!, nativeReader: reader);
        await fixture.Pg.RestartExistingAsync(ct);
        string from = Uri.EscapeDataString(end.AddDays(-7).ToString("O", CultureInfo.InvariantCulture));
        string to = Uri.EscapeDataString(end.ToString("O", CultureInfo.InvariantCulture));
        var clock = Stopwatch.StartNew();
        using var response = await host.Client.GetAsync($"/api/v2/reports/events.journal/data?period=custom&from={from}&to={to}"
            + "&view=service&journal_part=rows&hide_open_problem_evidence=on&collapse=on&limit=50", ct);
        var body = await ReportFixture.Body(response);
        clock.Stop();
        output.WriteLine(FormattableString.Invariant($"7 d service cold first page HTTP: {clock.Elapsed.TotalMilliseconds:F1} ms"));
        Assert.True(response.IsSuccessStatusCode, body.ToJsonString());
        Assert.True(body["journal_summary_pending"]?.GetValue<bool>() == true);
        Assert.Null(body["filtered_count"]);
        var rows = body["items"]!.AsArray();
        Assert.Equal(50, rows.Count);
        Assert.Contains(rows, row => row!["event_id"]!.GetValue<int>() == 4688 && row["event_count"]!.GetValue<long>() > 1);
        Assert.Contains(rows, row => row!["event_id"]!.GetValue<int>() == 4624 && row["event_count"]!.GetValue<long>() > 1);
        await using var reportDb = await new ReportDatabase(connections).OpenAsync(false, ct);
        var measurements = new List<Measurement>();
        var access = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
        var service = Options with { View = "service", Domain = null, PageOnly = true, Part = JournalPart.Rows, HideOpenEvidenceFor = access };
        var explained = await ReadAsync(new MeasuredSession(reportDb, measurements), service, end.AddDays(-7), end, end.AddDays(-14), ct);
        Assert.Equal(50, explained["items"]!.AsArray().Count);
        Assert.NotEmpty(measurements);
        Assert.Contains(measurements, entry => entry.Statement == "Seek window" && entry.Indexes.Length > 0);
        foreach (var measurement in measurements)
            output.WriteLine(FormattableString.Invariant($"7 d service {measurement.Statement}: {measurement.Blocks} read blocks, {measurement.Milliseconds:F1} ms, indexes {string.Join(", ", measurement.Indexes)}"));
        var before = await ReadAsync(reportDb, Options with { Before = 701637 }, end.AddMinutes(-4), end, end.AddDays(-14), ct);
        Assert.Contains(before["items"]!.AsArray(), row => row!["id"]!.GetValue<long>() == 710003L);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(2), $"7 d service response took {clock.Elapsed.TotalMilliseconds:F1} ms");
    }

    [Fact]
    public async Task Stand_sized_journal_returns_cold_first_page_with_counts()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        await SeedAsync(fixture, end, ct, bulkEvents: 0);
        await using (var db = await fixture.Pg.OpenAsync(ct))
        await using (var seed = new NpgsqlCommand("""
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
            select 700000+n,@end-interval '2 hours'+(n/15)*interval '11 seconds',
                case when n<=9000 then 4688 else 4624 end,1,
                case when n<=9000 then 'S-1-0-0' else 'NT AUTHORITY\СИСТЕМА' end,
                'dc01.example.test',null,'dc01.example.test',
                jsonb_build_object('$server_id',900001,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                    '$principals',case when n<=9000 then jsonb_build_object('TargetUserSid','S-1-0-0',
                         'SubjectUserName','operator','SubjectDomainName','EXAMPLE')
                      else jsonb_build_object('TargetUserName','СИСТЕМА','TargetDomainName','NT AUTHORITY','TargetUserSid','S-1-5-18') end),
                '{}',case when n<=9000 then jsonb_build_object('NewProcessName','synthetic-process-'||(n%8)||'.exe',
                         'ParentProcessName','synthetic-parent-'||(n/8%2)||'.exe')
                    else '{"LogonType":"5"}'::jsonb end
            from generate_series(1,9117) n;
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
            select 710000+n,@end-interval '3 minutes'+n*interval '1 second',4728,1,'EXAMPLE\operator',
                'test-group',null,'dc01.example.test',
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}','{}','{}'
            from generate_series(1,3) n;
            insert into storage_v2_entity_type(value) values('ad_user') on conflict(value) do nothing;
            insert into entities_v2(entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
            select t.id,'sam:example:'||account,account,1,sha256(account::bytea)
            from storage_v2_entity_type t
            cross join (select 'test-user-'||n as account from generate_series(1,4000) n union all select 'operator') users
            where t.value='ad_user';
            insert into storage_v2_entity_type(value) values('asset'),('ip_address') on conflict(value) do nothing;
            insert into entities_v2(entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
            select t.id,k,k,d,sha256(k::bytea)
            from (values ('asset','server:dc01.example.test',1),('ip_address','ip:192.0.2.10',null)) v(kind,k,d)
            join storage_v2_entity_type t on t.value=v.kind;
            insert into entity_details_v2(entity_id,attributes_json,source_details_sha256)
            select id,jsonb_build_object('identity_aliases',jsonb_build_array(
                case when natural_key='sam:example:test-user-1' then 'IP:192.0.2.10' else 'alias:'||natural_key end)),
                sha256(natural_key::bytea)
            from entities_v2 where natural_key like 'sam:example:%';
            update event_hot set source='192.0.2.10' where event_id=708995;
            analyze event_hot;
            analyze entities_v2;
            """, db))
        {
            seed.Parameters.AddWithValue("end", end);
            await seed.ExecuteNonQueryAsync(ct);
            await PostCollectionPostgres.Sql(db, "vacuum (analyze) entity_details_v2", ct);
        }
        var pagePlans = new PlannedConnections(fixture);
        var facts = EventsJournalSemanticsTests.WithQueue(EventsJournalSemanticsTests.Facts());
        var reader = new EventsJournalReader(new ReportRunner(new ReportDatabase(pagePlans)), new ReportFixture.FactsRepo(facts),
            new SemanticDatabase(pagePlans), null!);
        await using var host = await ReportFixture.Start(facts, new ReportDefinitionRegistry().Get("events.journal")!, nativeReader: reader);
        await fixture.Pg.RestartExistingAsync(ct);
        using var definitionResponse = await host.Client.GetAsync("/api/v2/reports/events.journal", ct);
        Assert.True(definitionResponse.IsSuccessStatusCode);
        string from = Uri.EscapeDataString(end.AddHours(-2).ToString("O", CultureInfo.InvariantCulture));
        string to = Uri.EscapeDataString(end.ToString("O", CultureInfo.InvariantCulture));
        var clock = Stopwatch.StartNew();
        using var response = await host.Client.GetAsync($"/api/v2/reports/events.journal/data?period=custom&from={from}&to={to}"
            + "&view=service&hide_open_problem_evidence=on&collapse=on&limit=50", ct);
        var body = await ReportFixture.Body(response);
        clock.Stop();
        output.WriteLine(FormattableString.Invariant($"9,123 events, 2 h, cold first page with counts: {clock.Elapsed.TotalMilliseconds:F1} ms"));
        Assert.True(response.IsSuccessStatusCode, body.ToJsonString());
        Assert.Equal(9117, body["journal_counts"]!["service"]!.GetValue<int>());
        Assert.Equal(5, body["journal_counts"]!["all"]!.GetValue<int>());
        var rows = body["items"]!.AsArray();
        Assert.Equal(50, rows.Count);
        Assert.Contains(rows, row => row!["event_id"]!.GetValue<int>() == 4688 && row["event_count"]!.GetValue<long>() > 1
            && row["journal_account"]!.GetValue<string>() == @"EXAMPLE\operator");
        Assert.Contains(rows, row => row!["event_id"]!.GetValue<int>() == 4624 && row["event_count"]!.GetValue<long>() > 1);
        AssertJournalBudget("First page with counts", pagePlans.Statements, 9123);
        pagePlans.Statements.Clear();
        var earlierFrom = Uri.EscapeDataString(end.AddMinutes(-18).ToString("O", CultureInfo.InvariantCulture));
        clock.Restart();
        using var earlierResponse = await host.Client.GetAsync($"/api/v2/reports/events.journal/data?period=custom&from={earlierFrom}&to={to}&before=709117&limit=5", ct);
        var earlier = await ReportFixture.Body(earlierResponse);
        output.WriteLine(FormattableString.Invariant($"Earlier events: {clock.Elapsed.TotalMilliseconds:F1} ms"));
        Assert.True(earlierResponse.IsSuccessStatusCode, earlier.ToJsonString());
        Assert.Contains(earlier["items"]!.AsArray(), row => row!["event_count"]!.GetValue<long>() > 1);
        AssertJournalBudget("Earlier events", pagePlans.Statements, 1500);

        await using var events = new EventReadService(new Connections(fixture), new ConfigurationBuilder().Build(), null!);
        clock.Restart();
        var entities = await events.EntitiesAsync(708995, ct);
        output.WriteLine(FormattableString.Invariant($"Related objects from 4,003 entities: {clock.Elapsed.TotalMilliseconds:F1} ms"));
        Assert.Equal(new[] { "ip:192.0.2.10:source", "sam:example:operator:actor",
                "sam:example:test-user-1:source", "server:dc01.example.test:recorder" },
            entities["items"]!.AsArray().Select(row => $"{row!["natural_key"]}:{row["link_role"]}").Order(StringComparer.Ordinal));

        var captured = new PlannedConnections(fixture, nested: true);
        await using var explainedEvents = new EventReadService(captured, new ConfigurationBuilder().Build(), null!);
        Assert.True(JsonNode.DeepEquals(entities, await explainedEvents.EntitiesAsync(708995, ct)));
        AssertRelatedObjectBudget(captured.Statements);
    }

    [Fact]
    public async Task Cold_logon_pages_fit_the_seven_day_read_budget()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        var end = await databases.StartFullCopyAsync(fixture, ct);
        var connections = new Connections(fixture);
        var facts = EventsJournalSemanticsTests.WithQueue(EventsJournalSemanticsTests.Facts());
        var reader = new EventsJournalReader(new ReportRunner(new ReportDatabase(connections)), new ReportFixture.FactsRepo(facts),
            new SemanticDatabase(connections), null!);
        await using var host = await ReportFixture.Start(facts, new ReportDefinitionRegistry().Get("events.journal")!, nativeReader: reader);
        string from = Uri.EscapeDataString(end.AddDays(-7).ToString("O", CultureInfo.InvariantCulture));
        string to = Uri.EscapeDataString(end.ToString("O", CultureInfo.InvariantCulture));

        foreach (string view in new[] { "authentication", "failures" })
        {
            await fixture.Pg.RestartExistingAsync(ct);
            var clock = Stopwatch.StartNew();
            using var response = await host.Client.GetAsync($"/api/v2/reports/events.journal/data?period=custom&from={from}&to={to}"
                + $"&view={view}&journal_part=rows&hide_open_problem_evidence=on&collapse=on&limit=50", ct);
            var body = await ReportFixture.Body(response);
            clock.Stop();
            Assert.True(response.IsSuccessStatusCode, body.ToJsonString());
            Assert.True(body["journal_summary_pending"]?.GetValue<bool>() == true);
            Assert.Equal(50, body["items"]!.AsArray().Count);
            Assert.NotNull(body["next_cursor"]);
            output.WriteLine(FormattableString.Invariant($"7 d {view} cold rows HTTP response: {clock.Elapsed.TotalMilliseconds:F1} ms"));
            Assert.True(clock.Elapsed <= TimeSpan.FromSeconds(2), $"7 d {view} HTTP response took {clock.Elapsed.TotalMilliseconds:F1} ms");
        }
    }

    [Fact]
    public async Task Logon_pages_and_period_summary_match_the_complete_report()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        await SeedAsync(fixture, end, ct, bulkEvents: 0, pairedEvidence: true);
        await using (var db = await fixture.Pg.OpenAsync(ct))
        await using (var seed = new NpgsqlCommand("""
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
            select 600004,@end-interval '30 minutes',event_kind,domain_id,actor,target,source,computer,method,outcome,fields
            from event_hot where event_id=600003;
            """, db))
        {
            seed.Parameters.AddWithValue("end", end);
            await seed.ExecuteNonQueryAsync(ct);
        }
        var connections = new Connections(fixture);
        var facts = EventsJournalSemanticsTests.WithQueue(EventsJournalSemanticsTests.Facts());
        var reader = new EventsJournalReader(new ReportRunner(new ReportDatabase(connections)), new ReportFixture.FactsRepo(facts),
            new SemanticDatabase(connections), null!);
        await using var host = await ReportFixture.Start(facts, new ReportDefinitionRegistry().Get("events.journal")!, nativeReader: reader);
        string from = Uri.EscapeDataString(end.AddDays(-7).ToString("O", CultureInfo.InvariantCulture));
        string to = Uri.EscapeDataString(end.ToString("O", CultureInfo.InvariantCulture));

        foreach (string view in new[] { "authentication", "failures" })
        foreach (string hide in new[] { "on", "off" })
        {
            string path = $"/api/v2/reports/events.journal/data?period=custom&from={from}&to={to}&view={view}&result=failure"
                + $"&collapse=on&hide_open_problem_evidence={hide}&q=boundary-test&limit=1";
            async Task<JsonObject> Read(string suffix)
            {
                using var response = await host.Client.GetAsync(path + suffix, ct);
                var result = await ReportFixture.Body(response);
                Assert.True(response.IsSuccessStatusCode, result.ToJsonString());
                return result;
            }

            var complete = await Read("");
            var page = await Read("&journal_part=rows");
            Assert.True(page["journal_summary_pending"]?.GetValue<bool>() == true);
            Assert.Null(page["filtered_count"]);
            foreach (string key in new[] { "items", "has_more", "next_cursor" })
                Assert.True(JsonNode.DeepEquals(complete[key], page[key]), $"{view}, hide={hide}: {key}");

            var summary = await Read("&journal_part=summary");
            Assert.Empty(summary["items"]!.AsArray());
            Assert.Null(summary["next_cursor"]);
            foreach (string key in new[] { "filtered_count", "journal_event_count", "journal_counts", "journal_varying_columns" })
                Assert.True(JsonNode.DeepEquals(complete[key], summary[key]), $"{view}, hide={hide}: {key}");
            Assert.Equal(2, summary["filtered_count"]!.GetValue<int>());
            Assert.Equal(hide == "on" ? 2 : 4, summary["journal_event_count"]!.GetValue<int>());

            string cursor = page["next_cursor"]!.GetValue<string>();
            var next = await Read("&cursor=" + Uri.EscapeDataString(cursor));
            Assert.Equal(600004L, Assert.Single(next["items"]!.AsArray())!["id"]!.GetValue<long>());
            Assert.Null(next["next_cursor"]);
        }
    }

    [Fact]
    public async Task Authentication_journal_domain_slice_matches_full_report_within_read_and_time_budgets()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        await SeedAsync(fixture, end, ct, bulkEvents: 0);
        await using (var db = await fixture.Pg.OpenAsync(ct))
        await using (var seed = new NpgsqlCommand("""
            insert into domains(id,forest_id,fqdn,is_archived) values(2,1,'second.example.test',false),(3,1,'workstations.invalid',true);
            insert into servers(id,domain_id,hostname,fqdn,role) values
                (900002,2,'dc02','dc02.second.example.test','domain_controller'),
                (900003,3,'ws03','ws03.workstations.invalid','workstation');
            -- Dominate event_hot with domain 1 non-auth and service events so an unindexed
            -- event_hot_pkey backwards scan for domain=2&view=authentication would stall.
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
            select 100000+n,@end-interval '24 hours'+n*interval '864 milliseconds',
                case when n%5=0 then 4624 else 4688 end,1,'EXAMPLE\worker-'||(n%17),null,null,'dc01.example.test',
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing","$principals":{"TargetUserName":"worker","TargetDomainName":"EXAMPLE"}}',
                '{}','{"LogonType":"5","NewProcessName":"worker.exe","ParentProcessName":"services.exe"}'
            from generate_series(1,100000) n;
            -- Seed domain 2 with mixed auth (paired 4624+4672, paired 4625+4776, standalone 4776/4634/4768/4769/4771,
            -- service logons) and non-auth events (4688, 4720, 4728, 1102, 4740, 7040).
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
            select 1000000+n,@end-interval '24 hours'+n*interval '4320 milliseconds',
                case n%10
                    when 0 then 4624
                    when 1 then 4672
                    when 2 then 4625
                    when 3 then 4776
                    when 4 then 4634
                    when 5 then 4768
                    when 6 then 4769
                    when 7 then 4771
                    when 8 then 4688
                    else case when n%30=9 then 4720 when n%30=19 then 4728 when n%50=29 then 1102 when n%50=39 then 4740 else 7040 end
                end,
                2,
                case when n%20 in (0,1) and n%40=0 then 'NT AUTHORITY\SYSTEM' else 'SECOND\user-'||(n/10%37) end,
                null,
                case when n%10 in (0,2,3) then '192.0.2.'||(10+n%5) end,
                'dc02.second.example.test',
                jsonb_build_object('$server_id',900002,
                    '$channel',case when n%10=9 and n%30 not in (9,19) and n%50 not in (29,39) then 'System' else 'Security' end,
                    '$provider',case when n%10=9 and n%30 not in (9,19) and n%50 not in (29,39) then 'Service Control Manager' else 'Microsoft-Windows-Security-Auditing' end,
                    '$principals',jsonb_build_object('TargetUserName',case when n%20 in (0,1) and n%40=0 then 'SYSTEM' else 'user-'||(n/10%37) end,
                        'TargetDomainName',case when n%20 in (0,1) and n%40=0 then 'NT AUTHORITY' else 'SECOND' end,
                        'SubjectUserName',case when n%20 in (0,1) and n%40=0 then 'SYSTEM' else 'user-'||(n/10%37) end,
                        'SubjectDomainName',case when n%20 in (0,1) and n%40=0 then 'NT AUTHORITY' else 'SECOND' end,
                        'IpAddress',case when n%10 in (0,2,3) then '192.0.2.'||(10+n%5) end,
                        'Workstation',case when n%10=3 then 'WS-'||(n%4) end)),
                jsonb_build_object('Status',case when n%10 in (2,3,7) then '0xc000006a' else '0x0' end),
                jsonb_strip_nulls(jsonb_build_object(
                    'LogonType',case when n%10 in (0,2) then case when n%40=0 then '5' else '3' end end,
                    'TargetLogonId',case when n%10=0 then '0x'||to_hex(n/10+100) end,
                    'SubjectLogonId',case when n%10=1 then '0x'||to_hex(n/10+100) end,
                    'Workstation',case when n%10=3 then 'WS-'||(n%4) end,
                    'NewProcessName',case when n%10=8 then 'app-'||(n%6)||'.exe' end,
                    'ParentProcessName',case when n%10=8 then 'explorer.exe' end,
                    'ServiceName',case when n%10=9 and n%30 not in (9,19) and n%50 not in (29,39) then 'SvcA' end,
                    'State',case when n%10=9 and n%30 not in (9,19) and n%50 not in (29,39) then 'running' end))
            from generate_series(0,19999) n;
            -- Add archived workstation events (only sli.workstations belongs to domain 2),
            -- retained daily/cold-fact rows outside the hot boundary, and counted failures.
            select create_event_storage_partitions((@end at time zone 'UTC')::date-20,(@end at time zone 'UTC')::date-20);
            insert into event_cold_daily(day,grouping_key,event_kind,domain_id,actor,target,source,computer,method,outcome,event_count,first_seen_utc,last_seen_utc)
            select (@end at time zone 'UTC')::date-20,sha256(('auth-daily-'||kind)::bytea),kind,2,'SECOND\daily-user',null,'192.0.2.66','dc02.second.example.test',
                '{"$server_id":900002,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}','{}',
                9,@end-interval '20 days'+interval '1 hour',@end-interval '20 days'+interval '2 hours'
            from (values (4624),(4720),(4740)) d(kind);
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            values
                (2000010,@end-interval '19 days',4624,2,'SECOND\cold-user','192.0.2.67','dc02.second.example.test',
                    '{"$server_id":900002,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing","$principals":{"TargetUserName":"cold-user","TargetDomainName":"SECOND","IpAddress":"192.0.2.67"}}',
                    '{}','{"LogonType":"3"}'),
                (2000011,@end-interval '19 days',4728,2,'SECOND\cold-admin',null,'dc02.second.example.test',
                    '{"$server_id":900002,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}','{}','{}');
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            values
                (2000001,@end-interval '2 minutes',4624,3,'ws-user','192.0.2.88','ws03','{"$server_id":900003,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing","$origin":{"plugin_id":"sli.workstations"},"$principals":{"TargetUserName":"ws-user","IpAddress":"192.0.2.88"}}','{}','{"LogonType":"2"}'),
                (2000002,@end-interval '2 minutes',4720,3,'ws-admin',null,'ws03','{"$server_id":900003,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing","$origin":{"plugin_id":"sli.workstations"}}','{}','{}'),
                (2000003,@end-interval '1 minute',4624,3,'ignored-user','192.0.2.89','ws03','{"$server_id":900003,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing","$origin":{"plugin_id":"sli.windows.ad-dc"},"$principals":{"TargetUserName":"ignored-user","IpAddress":"192.0.2.89"}}','{}','{"LogonType":"2"}');
            select public.create_failed_logon_partitions535((@end at time zone 'UTC')::date-1);
            insert into failed_logon_counts(hour,domain_id,server_id,computer,event_kind,source,attempts,first_at,last_at,samples)
            values(@end-interval '2 hours',2,900002,'dc02.second.example.test',4776,'192.0.2.77',11,@end-interval '110 minutes',@end-interval '90 minutes','[]');
            -- Link two domain 2 events to open finding 900001 for hide_open_problem_evidence parity.
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields,source_sha256,evidence_role)
            select 900001,event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields,
                sha256(event_id::text::bytea),'synthetic_witness'
            from event_hot where event_id in (1019992,1019988);
            """, db) { CommandTimeout = 0 })
        {
            seed.Parameters.AddWithValue("end", end);
            await seed.ExecuteNonQueryAsync(ct);
            seed.CommandText = "vacuum (analyze) event_hot";
            await seed.ExecuteNonQueryAsync(ct);
        }

        var connections = new Connections(fixture);
        var facts = EventsJournalSemanticsTests.WithQueue(EventsJournalSemanticsTests.Facts());
        var reader = new EventsJournalReader(new ReportRunner(new ReportDatabase(connections)), new ReportFixture.FactsRepo(facts),
            new SemanticDatabase(connections), null!);
        await using var host = await ReportFixture.Start(facts, new ReportDefinitionRegistry().Get("events.journal")!, nativeReader: reader);
        string from = Uri.EscapeDataString(end.AddDays(-1).ToString("O", CultureInfo.InvariantCulture));
        string to = Uri.EscapeDataString(end.ToString("O", CultureInfo.InvariantCulture));

        foreach (string collapse in new[] { "on", "off" })
        foreach (string hide in new[] { "off", "on" })
        {
            string basePath = $"/api/v2/reports/events.journal/data?domain=2&period=custom&from={from}&to={to}&view=authentication&collapse={collapse}&hide_open_problem_evidence={hide}&limit=50";
            async Task<JsonObject> Read(string suffix)
            {
                using var response = await host.Client.GetAsync(basePath + suffix, ct);
                var body = await ReportFixture.Body(response);
                Assert.True(response.IsSuccessStatusCode, body.ToJsonString());
                return body;
            }

            var complete = await Read("");
            await fixture.Pg.RestartExistingAsync(ct);
            var rowsClock = Stopwatch.StartNew();
            var rows = await Read("&journal_part=rows");
            rowsClock.Stop();

            await fixture.Pg.RestartExistingAsync(ct);
            var summaryClock = Stopwatch.StartNew();
            var summary = await Read("&journal_part=summary");
            summaryClock.Stop();

            output.WriteLine(FormattableString.Invariant(
                $"domain=2 view=authentication collapse={collapse} hide={hide}: rows={rowsClock.Elapsed.TotalMilliseconds:F1} ms, summary={summaryClock.Elapsed.TotalMilliseconds:F1} ms"));

            Assert.True(rows["journal_summary_pending"]?.GetValue<bool>() == true);
            Assert.Null(rows["filtered_count"]);
            Assert.Equal(50, rows["items"]!.AsArray().Count);
            foreach (string key in new[] { "items", "has_more", "next_cursor" })
                Assert.True(JsonNode.DeepEquals(complete[key], rows[key]), $"collapse={collapse}, hide={hide}: {key}");

            Assert.Empty(summary["items"]!.AsArray());
            Assert.Null(summary["next_cursor"]);
            foreach (string key in new[] { "filtered_count", "journal_event_count", "journal_counts" })
                Assert.True(JsonNode.DeepEquals(complete[key], summary[key]), $"collapse={collapse}, hide={hide}: {key}");

            Assert.True(rowsClock.Elapsed < TimeSpan.FromMilliseconds(2000),
                $"rows (collapse={collapse}, hide={hide}) took {rowsClock.Elapsed.TotalMilliseconds:F1} ms");
            Assert.True(summaryClock.Elapsed < TimeSpan.FromMilliseconds(2000),
                $"summary (collapse={collapse}, hide={hide}) took {summaryClock.Elapsed.TotalMilliseconds:F1} ms");
        }

        // Verify mixed hot + cold_facts + cold_daily parity for view=authentication across collapse=on/off.
        string mixedFrom = Uri.EscapeDataString(end.AddDays(-21).ToString("O", CultureInfo.InvariantCulture));
        foreach (string collapse in new[] { "on", "off" })
        {
            string mixedPath = $"/api/v2/reports/events.journal/data?domain=2&period=custom&from={mixedFrom}&to={to}&view=authentication&collapse={collapse}&hide_open_problem_evidence=off&limit=50";
            using var fullResp = await host.Client.GetAsync(mixedPath, ct);
            using var summaryResp = await host.Client.GetAsync(mixedPath + "&journal_part=summary", ct);
            var fullBody = await ReportFixture.Body(fullResp);
            var summaryBody = await ReportFixture.Body(summaryResp);
            Assert.True(fullResp.IsSuccessStatusCode, fullBody.ToJsonString());
            Assert.True(summaryResp.IsSuccessStatusCode, summaryBody.ToJsonString());
            foreach (string key in new[] { "filtered_count", "journal_event_count", "journal_counts" })
                Assert.True(JsonNode.DeepEquals(fullBody[key], summaryBody[key]), $"mixed collapse={collapse}: {key}");
        }

        // Verify the rows seek query uses the (domain_id, event_kind, time_created_utc) index.
        await fixture.Pg.RestartExistingAsync(ct);
        var measurements = new List<Measurement>();
        await using var reportDb = await new ReportDatabase(connections).OpenAsync(false, ct);
        var authRows = await ReadAsync(new MeasuredSession(reportDb, measurements),
            Options with { View = "authentication", Domain = 2, PageOnly = true, Part = JournalPart.Rows },
            end.AddDays(-1), end, end.AddDays(-14), ct);
        Assert.Equal(50, authRows["items"]!.AsArray().Count);
        var seek = Assert.Single(measurements, entry => entry.Statement == "Seek window");
        Assert.Contains(seek.Indexes, index => index.Contains("domain_id_event_kind_time_created_utc", StringComparison.Ordinal));
        output.WriteLine(FormattableString.Invariant($"domain=2 view=authentication Seek window: {seek.Blocks} read blocks, {seek.Milliseconds:F1} ms, indexes {string.Join(", ", seek.Indexes)}"));
    }

    private void AssertJournalBudget(string label, List<JsonObject> statements, int windowRows)
    {
        var plans = statements.Select(statement => statement["Plan"]!).ToArray();
        var eventScans = plans.SelectMany(PlanNodes).Where(node =>
            node["Relation Name"]?.ToString().StartsWith("event_hot_d", StringComparison.Ordinal) == true).ToArray();
        double rows = eventScans.Sum(RowsExamined);
        double blocks = plans.Sum(BlocksAccessed);
        output.WriteLine($"{label} plans: {blocks} blocks, {rows} hot scan rows");
        // The page and its exact counts can revisit a window to group and count events.
        Assert.InRange(rows, 1, 4 * windowRows);
        Assert.InRange(blocks, 1, 2 * windowRows);
    }

    private void AssertRelatedObjectBudget(List<JsonObject> statements)
    {
        var requests = statements.Where(statement => statement["Query Text"]!.ToString()
            .StartsWith("with short_events as", StringComparison.Ordinal)).ToArray();
        Assert.NotEmpty(requests);
        var plans = requests.Select(statement => statement["Plan"]!).ToArray();
        var scans = statements.SelectMany(statement => PlanNodes(statement["Plan"]!))
            .Where(node => Number(node, "Actual Loops") > 0 && (node["Relation Name"] is not null || node["Index Name"] is not null))
            .ToArray();
        double blocks = plans.Sum(BlocksAccessed);
        double rows = scans.Sum(RowsExamined);
        double milliseconds = requests.Sum(statement => Number(statement, "Execution Time"));
        output.WriteLine(FormattableString.Invariant($"Related object plans: {blocks} blocks, {rows} scan rows, {milliseconds:F1} ms SQL execution"));
        foreach (var scan in scans.Where(node => RowsExamined(node) > 0)
            .DistinctBy(node => (node["Relation Name"]?.ToString(), node["Index Name"]?.ToString())))
            output.WriteLine($"  {scan["Node Type"]} {scan["Relation Name"]} {scan["Index Name"]} {scan["Index Cond"]}");

        Assert.Contains(scans, node => node["Index Name"]?.ToString() == "idx_entities_v2_natural_casefold");
        Assert.Contains(scans, node => node["Index Name"]?.ToString() == "event_entity_detail_alias506");
        Assert.All(plans, plan => Assert.Contains(PlanNodes(plan), node =>
            node["Relation Name"]?.ToString().StartsWith("event_hot_d", StringComparison.Ordinal) == true
            && node["Index Cond"]?.ToString().Contains("event_id =", StringComparison.Ordinal) == true
            && Number(node, "Actual Rows") == 1));
        Assert.DoesNotContain(scans, node => node["Node Type"]?.ToString() == "Seq Scan"
            && (node["Relation Name"]?.ToString() is "entities_v2" or "entity_details_v2"
                || node["Relation Name"]?.ToString().StartsWith("event_", StringComparison.Ordinal) == true
                && RowsExamined(node) > 0));
        // The anchor emits at most 11 keys and the fixture matches four entities.
        // Include catalog buffers for planning the nested SQL for each key.
        Assert.InRange(rows, 1, 128);
        Assert.InRange(blocks, 1, 1536);
    }

    private static double Number(JsonNode node, string key) => node[key]?.GetValue<double>() ?? 0;

    private static double RowsExamined(JsonNode node) =>
        (Number(node, "Actual Rows") + Number(node, "Rows Removed by Filter")
            + Number(node, "Rows Removed by Index Recheck")) * Number(node, "Actual Loops");

    private static double BlocksAccessed(JsonNode plan) =>
        Number(plan, "Shared Hit Blocks") + Number(plan, "Shared Read Blocks")
            + Number(plan, "Temp Read Blocks") + Number(plan, "Temp Written Blocks");

    private static IEnumerable<JsonNode> PlanNodes(JsonNode plan)
    {
        yield return plan;
        foreach (var child in plan["Plans"]?.AsArray() ?? [])
            foreach (var node in PlanNodes(child!)) yield return node;
    }

    private static Measurement Measure(string statement, JsonNode explanation)
    {
        static long ReadBlocks(JsonNode? node) => new[] { "Shared Read Blocks", "Local Read Blocks", "Temp Read Blocks" }
            .Sum(key => node?[key]?.GetValue<long>() ?? 0);
        static IEnumerable<string> Indexes(JsonNode? node)
        {
            if (node?["Index Name"] is { } name) yield return name.GetValue<string>();
            foreach (var child in node?["Plans"] as JsonArray ?? [])
                foreach (string index in Indexes(child)) yield return index;
        }
        return new(statement, ReadBlocks(explanation["Plan"]) + ReadBlocks(explanation["Planning"]),
            explanation["Planning Time"]!.GetValue<double>() + explanation["Execution Time"]!.GetValue<double>(),
            Indexes(explanation["Plan"]).Distinct().ToArray());
    }

    private static Task<JsonObject> ReadAsync(IReportSession db, JournalOptions options, DateTimeOffset start,
        DateTimeOffset end, DateTimeOffset boundary, CancellationToken ct, string? cursor = null, JsonObject? definition = null, int limit = 50, string? term = null)
    {
        var query = new Dictionary<string, string>
        {
            ["time_from"] = start.ToString("O", CultureInfo.InvariantCulture),
            ["time_to"] = end.ToString("O", CultureInfo.InvariantCulture),
        };
        if (cursor is not null) query["cursor"] = cursor;
        if (term is not null) query["q"] = term;
        return JournalPage.ReadAsync(db, new ReportQuery(), "", definition ?? new JsonObject(),
            ["id", "event_id", "time_created_utc", "channel", "subject_user_name", "target_user_name"], query, options, limit, boundary, ct);
    }

    internal static async Task SeedAsync(SqlPostgresFixture fixture, DateTimeOffset end, CancellationToken ct,
        int bulkEvents, bool pairedEvidence = false)
    {
        await using var db = await fixture.Pg.OpenAsync(ct);
        await using var seed = new NpgsqlCommand("""
            insert into servers(id,domain_id,hostname,fqdn,role) values (900001,1,'dc01','dc01.example.test','domain_controller');
            insert into storage_v2_channel(value) values ('Security') on conflict do nothing;
            select create_event_storage_partitions((@end at time zone 'UTC')::date-1,(@end at time zone 'UTC')::date);
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
            select n,@end-interval '24 hours'+n*interval '171 milliseconds',
                case pair_position when 1 then 4776 when 2 then 4625 when 3 then 4672
                    else case when n%10=5 then 4728 else 4624 end end,
                1,'test-'||(n/10%97),'dc01.example.test','192.0.2.10','dc01.example.test',
                jsonb_build_object('$server_id',900001,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                    '$principals',jsonb_build_object('TargetUserName','test-'||(n/10%97),'IpAddress','192.0.2.10')),
                jsonb_build_object('Status',case when pair_position in (1,2) then '0xc000006a' else '0x0' end),
                jsonb_build_object('LogonType','3','TargetLogonId',case when pair_position=4 then '0x'||to_hex(session_key) end,
                    'SubjectLogonId',case when pair_position=3 then '0x'||to_hex(session_key) end,
                    'synthetic_payload',repeat(md5(n::text),22))
            from generate_series(1,@bulk) n
            -- Keep pairing dense near the 50-row page and spread independent
            -- events over the whole partition to exercise the legacy scan.
            cross join lateral (select n % stride as pair_position,n / stride + 1 as session_key
                from (select case when n>495000 then 10 else 1000 end as stride) mix) pairs;
            -- The validation witness crosses the repeat bucket boundary. The
            -- two failures inside the later bucket must still collapse together.
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
            select id,@end-interval '10 minutes'+offset_seconds*interval '1 second',
                kind,1,'boundary-test','dc01.example.test','192.0.2.20','dc01.example.test',
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing","$principals":{"TargetUserName":"boundary-test","IpAddress":"192.0.2.20"}}',
                '{"Status":"0xc000006a"}','{"LogonType":"3"}'
            from (values(600001,-0.5,4776),(600002,0.5,4625),(600003,3.0,4625)) e(id,offset_seconds,kind);
            insert into findings(id,fingerprint,rule_code,title,status,severity,source,evidence_count,first_seen_utc,last_seen_utc)
                values(900001,'semantic:'||encode(sha256('journal-finding'::bytea),'hex'),'synthetic-journal-rule','Synthetic journal finding','new','high',
                       'synthetic-journal',@evidence_count,now()::text,now()::text);
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields,source_sha256,evidence_role)
            select 900001,event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields,
                sha256(event_id::text::bytea),'synthetic_witness'
            from event_hot where event_id%10=0 or event_id=case when @paired then 600001 else 600003 end;
            insert into semantic_security_scenarios(scenario_id,scenario_kind,result_class,identity_key,scenario_key,partition_key,strict_keys_json,merge_window_seconds,title,explanation,first_seen_utc,last_seen_utc,risk_class)
            values(md5('journal-scenario')::uuid,'synthetic','control_gap',sha256('journal-identity'::bytea),sha256('journal-scenario'::bytea),
                'synthetic','{}',300,'Synthetic journal scenario','Synthetic journal scenario',now(),now(),'low');
            insert into semantic_risk_policies(policy_id,policy_version,source_kind,lifecycle_status,definition_json,definition_sha256)
            values('synthetic-journal',1,'control_health','disabled','{}',sha256('{}'::bytea));
            insert into semantic_control_health_observations(observation_id,observation_key,control_id,partition_key,coverage_status,reason,observed_at_utc,source_reference)
            values(md5('journal-observation')::uuid,sha256('journal-observation'::bytea),'synthetic','synthetic','unknown','Synthetic journal',now(),'synthetic-journal');
            insert into semantic_risk_evaluation_jobs(job_id,policy_id,policy_version,source_kind,control_health_id,source_reference,evaluation_mode,idempotency_key,evaluation_status,completed_at)
            values(md5('journal-job')::uuid,'synthetic-journal',1,'control_health',md5('journal-observation')::uuid,
                (md5('journal-observation')::uuid)::text,'enabled',sha256('journal-job'::bytea),'completed',now());
            insert into semantic_risk_evaluation_results(job_id,scenario_id,evaluation_mode,risk_class,raw_score,display_score,hard_critical,confidence,confidence_score,coverage_status,evaluation_ms)
            values(md5('journal-job')::uuid,md5('journal-scenario')::uuid,'enabled','low',1,1,false,'low',1,'unknown',1);
            insert into semantic_finding_publications(scenario_id,finding_id,first_job_id,finding_fingerprint,published_evidence_count)
            values(md5('journal-scenario')::uuid,900001,md5('journal-job')::uuid,'semantic:'||encode(sha256('journal-finding'::bytea),'hex'),@evidence_count);
            """, db) { CommandTimeout = 0 };
        seed.Parameters.AddWithValue("end", end);
        seed.Parameters.AddWithValue("bulk", bulkEvents);
        seed.Parameters.AddWithValue("paired", pairedEvidence);
        seed.Parameters.AddWithValue("evidence_count", bulkEvents / 10 + 1);
        await seed.ExecuteNonQueryAsync(ct);
        foreach (string statement in new[]
        {
            "vacuum (analyze) event_hot",
            "vacuum (analyze) finding_event_copies337",
            "analyze findings",
        })
        {
            seed.CommandText = statement;
            await seed.ExecuteNonQueryAsync(ct);
        }
    }
}
