using System.Diagnostics;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Sli.Server.Infrastructure;
using Sli.Server.Problems;
using Sli.Server.Reporting;
using Sli.Server.Reporting.V2;
using Sli.Server.Semantic;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Domains;
using Sli.Server.Tests.Problems;
using Xunit;

namespace Sli.Server.Tests.Reporting;

public sealed class ProblemQueueLoadPostgresTests(ITestOutputHelper output)
{
    private const int FindingCount = 20_000;
    private const int PageSize = 50;
    private const int ReviewSampleSize = 21;
    private const int WitnessRowLimit = 20;

    [Fact(Explicit = true)]
    public async Task FirstSevenDayQueuePageAfterStartupWithClearedPlans()
    {
        const int findings = 1_200;
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using (var owner = await fixture.Pg.OpenAsync(ct))
        {
            await ProblemQueuePagingTests.SeedPopulation(owner, ct);
            await using var seed = new NpgsqlCommand(Seed, owner) { CommandTimeout = 0 };
            seed.Parameters.AddWithValue("finding_count", findings);
            seed.Parameters.AddWithValue("copy_count", 60_000);
            seed.Parameters.AddWithValue("event_count", 264);
            await seed.ExecuteNonQueryAsync(ct);
            await PostCollectionPostgres.Sql(owner, "analyze", ct);
        }
        await fixture.Pg.RestartExistingAsync(ct);
        var dsn = new NpgsqlConnectionStringBuilder(fixture.Dsn("adlog_user")) { Pooling = true, MaxPoolSize = 1 }.ConnectionString;
        var config = new ConfigurationBuilder().AddInMemoryCollection(
            new Dictionary<string, string?> { ["ConnectionStrings:Sli"] = dsn }).Build();
        var database = new PostgresConnectionFactory(config);
        var startup = Stopwatch.StartNew();
        await JournalWarmupService.WarmCardAndQueueAsync(new ReportDatabase(database), DateTimeOffset.UtcNow, ct);
        output.WriteLine($"Metadata startup: {startup.Elapsed.TotalMilliseconds:F1} ms");
        await using (var fresh = await database.OpenAsync(ct))
            await PostCollectionPostgres.Sql(fresh, "discard plans", ct);
        var definition = new ReportDefinitionRegistry().Get("security.problems")!;
        await using var host = await ReportFixture.Start(ProblemEndpointTests.Facts(), definition,
            nativeReader: new SecurityProblemsReader(new ProblemRepository(database, TimeProvider.System),
                new SecurityProblemEvidence(new SemanticDatabase(database))));
        var today = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        var from = ProblemJson.Iso(today.AddDays(-6));
        var to = ProblemJson.Iso(today.AddDays(1));
        string path = "/api/v2/reports/security.problems/data?queue_view=open&domain=1&limit=50&direction=desc"
            + $"&time_from={Uri.EscapeDataString(from)}&time_to={Uri.EscapeDataString(to)}";
        using (var metadata = await host.Client.GetAsync("/api/v2/reports/security.problems", ct))
            metadata.EnsureSuccessStatusCode();
        var timer = Stopwatch.StartNew();
        var first = await host.Client.GetByteArrayAsync(path, ct);
        timer.Stop();
        output.WriteLine($"First seven-day queue page: {timer.Elapsed.TotalMilliseconds:F1} ms");
        var repeat = Stopwatch.StartNew();
        var next = await host.Client.GetByteArrayAsync(path, ct);
        repeat.Stop();
        output.WriteLine($"Repeated seven-day queue page: {repeat.Elapsed.TotalMilliseconds:F1} ms");
        var page = JsonNode.Parse(first)!;
        var second = JsonNode.Parse(next)!;
        Assert.Equal(PageSize, page["items"]!.AsArray().Count);
        Assert.DoesNotContain(page["items"]!.AsArray(), row => row!["id"]!.GetValue<long>() is 210 or 211 or 213 or 214 or findings);
        Assert.True(JsonNode.DeepEquals(page["items"], second["items"]));
        Assert.True(JsonNode.DeepEquals(page["series"]!["queue_counts"], second["series"]!["queue_counts"]));

        // Reproduce the buffer state separately so EXPLAIN does not prime the HTTP measurement.
        await using (var pooled = await database.OpenAsync(ct))
            NpgsqlConnection.ClearPool(pooled);
        await fixture.Pg.RestartExistingAsync(ct);
        await using var reader = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await reader.OpenAsync(ct);
        await PostCollectionPostgres.Sql(reader, "set jit=off; set " + ProblemRepository.QueueWorkMem, ct);
        var query = new FindingQuery(null, null, null, from, to, null, null, [1], PageSize, false) {
            QueueView = "open", QueueList = true, PageQueue = true, GroupQueue = true, SeverityFirst = true,
            KeepOpenOutsidePeriod = true
        };
        var sql = ProblemRepository.FindingsQueries(query, useStoredRows: true, countedAttempts: true);
        var plan = await Measure(reader, "Cold seven-day page", sql.Page, sql.Arguments, ct);
        var warm = await Measure(reader, "Repeated seven-day page", sql.Page, sql.Arguments, ct);
        foreach (var root in new[] { plan, warm })
            output.WriteLine($"Page buffers: {root["Shared Read Blocks"]} reads, {root["Shared Hit Blocks"]} hits");
        var scans = PlanNodes(plan).Where(n => n["Relation Name"]?.ToString() == "problem_queue_rows").ToArray();
        Assert.True(timer.Elapsed.TotalMilliseconds < 1000, $"First page took {timer.Elapsed.TotalMilliseconds:F1} ms");
        Assert.InRange(scans.Sum(RowsExamined), PageSize, findings + PageSize + 1);
    }

    [Fact]
    public async Task InstalledQueueReaderMeetsFirstPageBudgetAndPreservesResults()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 442);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, "alter system set max_wal_size='4GB'", ct);
        await PostCollectionPostgres.Sql(owner, "select pg_reload_conf()", ct);
        await PostCollectionPostgres.Sql(owner, "set work_mem='128MB'", ct);
        await ProblemQueuePagingTests.SeedPopulation(owner, ct);
        await using (var seed = new NpgsqlCommand(Seed, owner) { CommandTimeout = 0 })
        {
            seed.Parameters.AddWithValue("finding_count", FindingCount);
            seed.Parameters.AddWithValue("copy_count", 2_000_000);
            seed.Parameters.AddWithValue("event_count", 500_000);
            await seed.ExecuteNonQueryAsync(ct);
        }
        await using var vacuum = new NpgsqlCommand("vacuum analyze", owner) { CommandTimeout = 0 };
        await vacuum.ExecuteNonQueryAsync(ct);
        await using var reader = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await reader.OpenAsync(ct);
        await PostCollectionPostgres.Sql(reader, "set jit=off", ct);

        var query = new FindingQuery(null, null, null, null, null, null, null, [1], PageSize, false) {
            QueueView = "all", QueueList = true, PageQueue = true, GroupQueue = true, QueueAssigneesVisible = true
        };
        var before = ProblemRepository.FindingsQueries(query, usePasswordProjection: true);
        await Measure(reader, "Before page", before.Page, before.Arguments, ct);
        await Measure(reader, "Before counts", before.Summary, before.Arguments, ct);

        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/443_problem_queue_read.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await vacuum.ExecuteNonQueryAsync(ct);
        await PostCollectionPostgres.Sql(reader, "set " + ProblemRepository.QueueWorkMem, ct);
        var after = ProblemRepository.FindingsQueries(query, usePasswordProjection: true, useQueueRead: true);
        var page = await Measure(reader, "After page", after.Page, after.Arguments, ct);
        var counts = await Measure(reader, "After counts", after.Summary, after.Arguments, ct);
        AssertQueueBudget(page, "First page", PageSize + 1);
        AssertQueueBudget(counts, "Counts", 0);
        var pageNodes = PlanNodes(page).ToArray();
        Assert.Contains(pageNodes, node => UsesIndex(node, "findings_pkey"));
        Assert.Contains(pageNodes, node => UsesIndex(node, "finding_event_copies337_pkey"));
        await VerifyEndpoint(fixture, query, reader, ct);

        foreach (var variant in new[] {
            query, query with { GroupQueue = false }, query with { QueueView = "active", GroupQueue = false },
            query with { QueueView = "deferred" }, query with { QueueView = "resolved", OldestFirst = true },
            query with { QueueView = "open", Domains = [1, 2], Suppressed = true, Risk = "all" },
            query with { Domains = [] }, query with { Search = "Synthetic", QueueAssignee = "synthetic-user" }
        })
        {
            await AssertParity(reader, variant, ct);
        }
        var first = await Read(reader, after.Page, after.Arguments, ct);
        Assert.Equal(PageSize + 1, first.Count);
        var last = first[PageSize - 1]!;
        await AssertParity(reader, query with {
            BeforeId = last["queue_cursor_id"]!.GetValue<long>(),
            BeforeSeen = DateTimeOffset.Parse(last["queue_sort_at"]!.ToString(), System.Globalization.CultureInfo.InvariantCulture)
        }, ct);

        await PostCollectionPostgres.Sql(owner, """
            update findings set status='active',target='changed-object',last_seen_utc=(now()+interval '1 day')::text where id=217;
            update finding_event_copies337 set domain_id=2 where finding_id=217;
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,computer,
                method,outcome,fields,source_sha256,evidence_role)
            select finding_id,event_id,time_created_utc,event_kind,domain_id,computer,
                method,outcome,fields,source_sha256,'synthetic-duplicate' from finding_event_copies337
            where finding_id=217 and event_kind in (104,1102) limit 1;
            update semantic_security_scenarios set strict_keys_json='{"entity":"synthetic-moved"}'
                where scenario_id=md5('load-221')::uuid;
            delete from finding_event_copies337 where finding_id=216;
            delete from findings where id=20000 and not exists (
                select 1 from semantic_finding_publications where finding_id=20000);
            """, ct);
        await AssertParity(reader, query, ct);
        await AssertParity(reader, query with { Domains = [2] }, ct);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await AssertParity(reader, query, ct);
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task HomeAndOpenQueueBoundEvidenceReadsOnStandSizedPopulation()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using (var owner = await fixture.Pg.OpenAsync(ct))
        {
            await ProblemQueuePagingTests.SeedPopulation(owner, ct);
            await using var seed = new NpgsqlCommand(Seed, owner) { CommandTimeout = 0 };
            seed.Parameters.AddWithValue("finding_count", 227);
            seed.Parameters.AddWithValue("copy_count", 213);
            seed.Parameters.AddWithValue("event_count", 264);
            await seed.ExecuteNonQueryAsync(ct);
            await using var evidence = new NpgsqlCommand("""
                insert into finding_evidence_refs(finding_id,installation_id,plugin_id,source_instance_id,
                    source_generation,collection_scope_id,storage_kind,native_id,sha256)
                select f.id,'10000000-0000-4000-8000-000000000001','sli.windows.ad-dc','synthetic-source',
                    'synthetic-generation','','core_event',n::text,encode(sha256(n::text::bytea),'hex')
                from findings f cross join generate_series(1,264) n;
                insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,computer,
                    method,outcome,fields,source_sha256,evidence_role)
                select f.id,1000+n,date_trunc('day',now())+n*interval '100 milliseconds',4625,1,'dc01.example.test',
                    jsonb_build_object('$server_id',1,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                        '$principals',jsonb_build_object('SubjectUserSid',case when f.id=213 then
                            'S-1-5-21-100000001-200000002-300000003-9999' else 'S-1-5-21-100000001-200000002-300000003-1101' end)),
                    '{}','{}',sha256(n::text::bytea),'semantic_scenario'
                from findings f cross join generate_series(1,264) n where f.id<>211;
                update findings set evidence_count=265 where id<>211;
                analyze;
                """, owner) { CommandTimeout = 0 };
            await evidence.ExecuteNonQueryAsync(ct);
            await PostCollectionPostgres.Sql(owner, "alter system set shared_preload_libraries='pg_stat_statements'", ct);
            await PostCollectionPostgres.Sql(owner, "alter system set pg_stat_statements.track='all'", ct);
            await PostCollectionPostgres.Sql(owner, "alter system set pg_stat_statements.save=off", ct);
            await PostCollectionPostgres.Sql(owner, "alter system set track_functions='all'", ct);
        }
        await fixture.Pg.RestartExistingAsync(ct);
        await using var stats = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(stats, "create extension pg_stat_statements", ct);
        var config = new ConfigurationBuilder().AddInMemoryCollection(
            new Dictionary<string, string?> { ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user") }).Build();
        var database = new PostgresConnectionFactory(config);
        var problems = new ProblemRepository(database, TimeProvider.System);
        var definition = new ReportDefinitionRegistry().Get("security.problems")!;
        await using var host = await ReportFixture.Start(ProblemEndpointTests.Facts(), definition,
            nativeReader: new SecurityProblemsReader(problems, new SecurityProblemEvidence(new SemanticDatabase(database))));
        const string queuePath = "/api/v2/reports/security.problems/data?queue_view=open&limit=50";
        async Task ReadQueue()
        {
            using var response = await host.Client.GetAsync(queuePath, ct);
            response.EnsureSuccessStatusCode();
            var items = (await ReportFixture.Body(response))["items"]!.AsArray();
            Assert.Equal(PageSize, items.Count);
            Assert.DoesNotContain(items, row => row!["id"]!.GetValue<long>() is 210 or 213 or 214 or 227);
        }
        var queueBudget = await MeasureRead(stats, "Open queue", ReadQueue, 13_000, 0, ct);
        var homeBudget = await MeasureRead(stats, "Home (default contract)", async () =>
        {
            var body = await HomeSummaryEndpointTests.ReadFixtureHome(config, database, problems, "?period=24h", ct);
            Assert.Equal(5, body["action_queue"]!["items"]!.AsArray().Count);
            Assert.DoesNotContain(body["action_queue"]!["items"]!.AsArray(),
                row => row!["id"]!.GetValue<long>() is 210 or 211 or 213 or 214 or 227);
        }, 15_000, 227, ct);
        var browserBudget = await MeasureRead(stats, "Home (browser contract)", async () =>
        {
            var body = await HomeSummaryEndpointTests.ReadFixtureHome(config, database, problems, "?contract=v5&period=24h", ct);
            Assert.Equal(25, body["problems"]!["items"]!.AsArray().Count);
            Assert.DoesNotContain(body["problems"]!["items"]!.AsArray(),
                row => row!["id"]!.GetValue<long>() is 210 or 211 or 213 or 214 or 227);
        }, 12_000, 0, ct);
        await using var trendReader = await fixture.Pg.OpenAsync(ct, "adlog_user");
        await PostCollectionPostgres.Sql(trendReader, "set jit=off; set " + ProblemRepository.QueueWorkMem, ct);
        var end = DateTimeOffset.UtcNow;
        var trendQuery = new FindingQuery(null, null, null, null, null, null, null, null, PageSize, false) {
            QueueView = "open", QueueList = true, PageQueue = true, GroupQueue = true
        };
        foreach (int days in new[] { 1, 30 })
        {
            var from = end.AddDays(-days);
            var step = days == 1 ? TimeSpan.FromHours(1) : TimeSpan.FromDays(1);
            var (_, statement, args) = ProblemRepository.FindingsQueries(trendQuery, useQueueRead: true,
                useStoredRows: true, trend: true, countedAttempts: true);
            args["activity_from"] = from;
            args["activity_to"] = end;
            args["bucket_starts"] = Enumerable.Range(0, days == 1 ? 24 : days).Select(i => from + step * i).ToArray();
            await using var explain = Command(trendReader, "explain (analyze,buffers,format json) " + statement, args);
            var plan = JsonNode.Parse((string)(await explain.ExecuteScalarAsync(ct))!)![0]!;
            double planMs = plan["Planning Time"]!.GetValue<double>();
            double executionMs = plan["Execution Time"]!.GetValue<double>();
            var path = $"?contract=v5&section=trend&period={(days == 1 ? "24h" : "30d")}";
            var timer = Stopwatch.StartNew();
            var trend = await HomeSummaryEndpointTests.ReadFixtureHome(config, database, problems, path, ct);
            timer.Stop();
            output.WriteLine($"Trend {days}d: {timer.Elapsed.TotalMilliseconds:F1} ms server, {planMs:F1} ms planning, {executionMs:F1} ms SQL execution");
            if (planMs + executionMs > 150)
                foreach (var node in PlanNodes(plan["Plan"]!).OrderByDescending(node => (node["Actual Total Time"]?.GetValue<double>() ?? 0)
                    * (node["Actual Loops"]?.GetValue<int>() ?? 0)).Take(20))
                    output.WriteLine($"{node["Node Type"]} {node["Subplan Name"]} {node["Relation Name"]} {node["Index Name"]} {node["Actual Total Time"]} ms x {node["Actual Loops"]}, {SharedBlocks(node)} blocks, {node["Actual Rows"]} rows");
            Assert.Equal(days == 1 ? 24 : days, trend["items"]!.AsArray().Count);
            Assert.InRange(planMs + executionMs, 0, 150);
            Assert.InRange(timer.Elapsed.TotalMilliseconds, 0, 1000);
        }
        Assert.Multiple(queueBudget, homeBudget, browserBudget);
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    private async Task<Action> MeasureRead(NpgsqlConnection stats, string label, Func<Task> request,
        long bufferLimit, long admissionLimit, CancellationToken ct)
    {
        await request();
        await PostCollectionPostgres.Sql(stats, "select pg_stat_statements_reset(),pg_stat_reset()", ct);
        var timer = Stopwatch.StartNew();
        await request();
        timer.Stop();
        await using var command = new NpgsqlCommand("""
            select coalesce((select sum(calls)::bigint from pg_stat_user_functions
                where funcname in ('resolve_finding_evidence_ref','finding_evidence_scope_allowed',
                    'short_ref_allowed337','qw_signal_evidence_allowed','qw_signal_evidence_allowed_v228')),0),
                coalesce(sum(shared_blks_hit+shared_blks_read+temp_blks_read+temp_blks_written)
                    filter(where toplevel and userid='adlog_user'::regrole)::bigint,0),
                coalesce(sum(calls) filter(where not toplevel and
                    (query like '%bool_and(coalesce(case when verify%' or query like '%finding_evidence_source_bindings b join pg%'))::bigint,0),
                coalesce((select calls from pg_stat_user_functions where funcname='semantic_finding_in_domains_v265'),0)
            from pg_stat_statements where dbid=(select oid from pg_database where datname=current_database())
            """, stats);
        await using var row = await command.ExecuteReaderAsync(ct);
        Assert.True(await row.ReadAsync(ct));
        long functions = row.GetInt64(0), blocks = row.GetInt64(1), verifierStatements = row.GetInt64(2), admissionCalls = row.GetInt64(3);
        output.WriteLine($"{label}: {timer.Elapsed.TotalMilliseconds:F1} ms, {blocks} buffer blocks, "
            + $"{functions} scalar verifier calls, {verifierStatements} nested verifier statements, {admissionCalls} domain checks");
        await row.DisposeAsync();
        command.CommandText = """
            select left(query,140),shared_blks_hit+shared_blks_read+temp_blks_read+temp_blks_written as blocks
            from pg_stat_statements where toplevel and userid='adlog_user'::regrole
            order by blocks desc limit 3
            """;
        await using var statements = await command.ExecuteReaderAsync(ct);
        while (await statements.ReadAsync(ct))
            output.WriteLine($"  {statements.GetInt64(1)} blocks: {statements.GetString(0).ReplaceLineEndings(" ")}");
        return () => {
            Assert.Equal(0L, functions);
            Assert.Equal(0L, verifierStatements);
            Assert.InRange(blocks, 1, bufferLimit);
            Assert.InRange(admissionCalls, 0, admissionLimit);
        };
    }

    private async Task VerifyEndpoint(SqlPostgresFixture fixture, FindingQuery query, NpgsqlConnection db, CancellationToken ct)
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(
            new Dictionary<string, string?> { ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user") }).Build();
        var connections = new PostgresConnectionFactory(config);
        var definition = new ReportDefinitionRegistry().Get("security.problems")!;
        await using var host = await ReportFixture.Start(ProblemEndpointTests.Facts(), definition,
            nativeReader: new SecurityProblemsReader(new ProblemRepository(connections, TimeProvider.System),
                new SecurityProblemEvidence(new SemanticDatabase(connections))));

        // The fixture has one interactive operator, so the UI groups across assignees.
        var before = ProblemRepository.FindingsQueries(query with { QueueAssigneesVisible = false, SeverityFirst = true },
            usePasswordProjection: true);
        var watch = Stopwatch.StartNew();
        byte[] response = await host.Client.GetByteArrayAsync(
            $"/api/v2/reports/security.problems/data?queue_view=all&domain=1&limit={PageSize}&direction=desc", ct);
        watch.Stop();
        output.WriteLine($"First report request: {watch.Elapsed.TotalMilliseconds:F3} ms");
        var body = JsonNode.Parse(response)!;
        var expected = await Read(db, before.Page, before.Arguments, ct);
        Assert.Equal(expected.Take(PageSize).Select(r => r!["id"]!.ToString()),
            body["items"]!.AsArray().Select(r => r!["id"]!.ToString()));
        var counters = (await Read(db, before.Summary, before.Arguments, ct)).OfType<JsonObject>().ToArray();
        long Count(params string[] statuses) => counters
            .Where(r => statuses.Length == 0 || statuses.Contains(r["status"]!.ToString()))
            .Sum(r => r["count"]!.GetValue<long>());
        var tabs = body["series"]!["queue_counts"]!;
        Assert.False(body["series"]!["show_assignment"]!.GetValue<bool>());
        Assert.Equal(Count(), tabs["all"]!.GetValue<long>());
        Assert.Equal(Count("new", "confirmed", "repeated"), tabs["open"]!.GetValue<long>());
        Assert.Equal(Count("active", "review"), tabs["active"]!.GetValue<long>());
        Assert.Equal(Count("deferred"), tabs["deferred"]!.GetValue<long>());
        Assert.Equal(Count("closed", "false_positive"), tabs["resolved"]!.GetValue<long>());
    }

    private static async Task AssertParity(NpgsqlConnection db, FindingQuery query, CancellationToken ct)
    {
        var before = ProblemRepository.FindingsQueries(query, usePasswordProjection: true);
        var after = ProblemRepository.FindingsQueries(query, usePasswordProjection: true, useQueueRead: true);
        var expected = await Read(db, before.Page, before.Arguments, ct);
        var actual = await Read(db, after.Page, after.Arguments, ct);
        Assert.Equal(expected.Select(r => r!["id"]!.ToString()), actual.Select(r => r!["id"]!.ToString()));
        Assert.True(JsonNode.DeepEquals(expected, actual), "Queue rows changed.");
        var expectedCounts = await Read(db, before.Summary, before.Arguments, ct);
        var actualCounts = await Read(db, after.Summary, after.Arguments, ct);
        Assert.Equal(expectedCounts.Select(r => r!.ToJsonString()).Order(), actualCounts.Select(r => r!.ToJsonString()).Order());
    }

    private async Task<JsonNode> Measure(NpgsqlConnection db, string label, string sql,
        Dictionary<string, object?> args, CancellationToken ct)
    {
        await using var command = Command(db, "explain (analyze,buffers,timing off,format json) select to_jsonb(r) from (" + sql + ") r", args);
        var explain = JsonNode.Parse((string)(await command.ExecuteScalarAsync(ct))!)![0]!;
        var plan = explain["Plan"]!;
        double ms = explain["Execution Time"]!.GetValue<double>();
        output.WriteLine($"{label}: {ms:F3} ms, {SharedBlocks(plan)} shared blocks, {explain["Planning Time"]} ms planning");
        return plan;
    }

    private static long SharedBlocks(JsonNode plan) =>
        (plan["Shared Hit Blocks"]?.GetValue<long>() ?? 0) + (plan["Shared Read Blocks"]?.GetValue<long>() ?? 0);

    private void AssertQueueBudget(JsonNode plan, string label, int pageRows)
    {
        var scans = PlanNodes(plan).Where(node => node["Relation Name"] is not null).ToArray();
        double rows = scans.Sum(RowsExamined);
        double findingRows = scans.Where(node => node["Relation Name"]?.ToString() == "findings").Sum(RowsExamined);
        double evidenceRows = scans.Where(node => node["Relation Name"]?.ToString() == "finding_event_copies337").Sum(RowsExamined);
        long shared = SharedBlocks(plan);
        long temp = (plan["Temp Read Blocks"]?.GetValue<long>() ?? 0) + (plan["Temp Written Blocks"]?.GetValue<long>() ?? 0);
        // Grouping and exact counts read the compact queue metadata. Review sampling
        // is restricted to page representatives, with a small allowance for suppression witnesses.
        int evidenceLimit = pageRows * ReviewSampleSize + WitnessRowLimit;
        int findingLimit = 2 * pageRows; // The active findings view has two lookup branches.
        int rowLimit = 4 * FindingCount + findingLimit + evidenceLimit;
        int blockLimit = FindingCount * 3 / (pageRows > 0 ? 20 : 40);
        output.WriteLine($"{label}: {shared} shared blocks, {temp} temp blocks (combined limit {blockLimit}), "
            + $"{rows}/{rowLimit} scan rows, {findingRows}/{findingLimit} finding rows, {evidenceRows}/{evidenceLimit} evidence rows");
        output.WriteLine(string.Join(Environment.NewLine, scans.Select(node =>
            $"  {node["Node Type"]} {node["Relation Name"]} {node["Index Name"]}: {RowsExamined(node)} rows")));

        Assert.DoesNotContain(scans, node =>
        {
            string relation = node["Relation Name"]!.ToString();
            return node["Node Type"]?.ToString() == "Seq Scan"
                && (relation is "findings" or "finding_event_copies337" or "semantic_security_scenarios"
                    || relation.StartsWith("event_hot", StringComparison.Ordinal));
        });
        Assert.InRange(shared + temp, 0, blockLimit);
        Assert.InRange(rows, 0, rowLimit);
        Assert.InRange(findingRows, 0, findingLimit);
        Assert.InRange(evidenceRows, 0, evidenceLimit);
    }

    private static bool UsesIndex(JsonNode node, string index) =>
        node["Index Name"]?.ToString() == index && node["Actual Loops"]!.GetValue<double>() > 0;

    private static IEnumerable<JsonNode> PlanNodes(JsonNode plan)
    {
        yield return plan;
        foreach (var child in plan["Plans"]?.AsArray() ?? [])
            foreach (var node in PlanNodes(child!))
                yield return node;
    }

    private static double RowsExamined(JsonNode node)
    {
        double Read(string key) => node[key]?.GetValue<double>() ?? 0;
        return (Read("Actual Rows") + Read("Rows Removed by Filter") + Read("Rows Removed by Index Recheck"))
            * Read("Actual Loops");
    }

    private static async Task<JsonArray> Read(NpgsqlConnection db, string sql, Dictionary<string, object?> args, CancellationToken ct)
    {
        await using var command = Command(db, "select to_jsonb(r) from (" + sql + ") r", args);
        var result = new JsonArray();
        await using var rows = await command.ExecuteReaderAsync(ct);
        while (await rows.ReadAsync(ct)) result.Add(JsonNode.Parse(rows.GetString(0)));
        return result;
    }

    private static NpgsqlCommand Command(NpgsqlConnection db, string sql, Dictionary<string, object?> args)
    {
        var command = new NpgsqlCommand(sql, db) { CommandTimeout = 0 };
        foreach (var (name, value) in args) command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        return command;
    }

    private const string Seed = """
        insert into domains(id,forest_id,fqdn) select 2,forest_id,'other.example.test' from domains where id=1;
        insert into findings(id,fingerprint,rule_code,title,status,severity,source,actor,target,evidence_count,first_seen_utc,last_seen_utc,assigned_to,repeat_count)
        select n,'semantic:'||encode(sha256(('load-'||n)::bytea),'hex'),
            case n%31 when 0 then 'semantic.qw.security-log-cleared' when 1 then 'semantic.qw.privileged-group-addition'
                when 2 then 'semantic.qw.audit-disabled' else 'semantic.synthetic-load' end,'Synthetic load finding',
            (array['new','confirmed','repeated','active','review','closed','false_positive'])[1+n%7],
            (array['high','medium','low','critical'])[1+n%4],'synthetic-source','synthetic-actor',
            'object-'||(n%5249),100,(date_trunc('day', now())+n*interval '1 second')::text,
            (date_trunc('day', now())+n*interval '1 second')::text,
            case when n%11=0 then 'synthetic-user' end,n%3
        from generate_series(215,@finding_count) n;
        insert into semantic_security_scenarios(scenario_id,scenario_kind,result_class,identity_key,scenario_key,partition_key,strict_keys_json,merge_window_seconds,title,explanation,first_seen_utc,last_seen_utc,risk_class)
        select md5('load-'||n)::uuid,'synthetic-load','control_gap',sha256(('load-identity-'||n)::bytea),sha256(('load-'||n)::bytea),
            'synthetic',case when n%17=0 then jsonb_build_object('entity','synthetic-entity-'||(n%17)) else '{}'::jsonb end,
            300,'Synthetic load scenario','Synthetic queue load',now(),now(),'low' from generate_series(215,@finding_count) n;
        insert into semantic_control_health_observations(observation_id,observation_key,control_id,partition_key,coverage_status,reason,observed_at_utc,source_reference)
        select md5('load-observation-'||n)::uuid,sha256(('load-observation-'||n)::bytea),'synthetic','synthetic','unknown',
            'Synthetic queue load',now(),'synthetic-load-'||n from generate_series(215,@finding_count) n;
        insert into semantic_risk_evaluation_jobs(job_id,policy_id,policy_version,source_kind,control_health_id,source_reference,evaluation_mode,idempotency_key,evaluation_status,completed_at)
        select md5('load-job-'||n)::uuid,'synthetic-paging',1,'control_health',md5('load-observation-'||n)::uuid,
            md5('load-observation-'||n)::uuid::text,'enabled',sha256(('load-job-'||n)::bytea),'completed',now()
        from generate_series(215,@finding_count) n;
        insert into semantic_risk_evaluation_results(job_id,scenario_id,evaluation_mode,risk_class,raw_score,display_score,hard_critical,confidence,confidence_score,coverage_status,evaluation_ms)
        select md5('load-job-'||n)::uuid,md5('load-'||n)::uuid,'enabled','low',1,1,false,'low',1,'unknown',1
        from generate_series(215,@finding_count) n;
        insert into semantic_finding_publications(scenario_id,finding_id,first_job_id,finding_fingerprint,published_evidence_count)
        select md5('load-'||id)::uuid,id,md5('load-job-'||id)::uuid,fingerprint,100 from findings where id>=215 and id%97<>0 and id<>@finding_count;
        insert into finding_queue_deferrals(finding_id,until_at)
        select id,now()+(case when id%2=0 then interval '1 day' else interval '-1 day' end) from findings where id%59=0;
        insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,actor,computer,method,outcome,fields,source_sha256,evidence_role)
        select n,1000000+k,date_trunc('day',now())+k%500000*interval '100 milliseconds',
            case when k%10=0 then (array[1102,4728,4719,104,4732,4756])[1+k%6] else 4625 end,
            case when n%20=0 or n%43=0 and k%2=0 then 2 else 1 end,'synthetic-actor','dc01.example.test',
            '{"$channel":"Security"}','{}','{}',sha256(k::text::bytea),'semantic_scenario'
        from generate_series(1, @copy_count-(select count(*) from finding_event_copies337)) k
        cross join lateral (select 215+k%(@finding_count-214) as n) f order by n,k;
        select public.create_event_storage_partitions((now() at time zone 'UTC')::date,(now() at time zone 'UTC')::date);
        insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields,source_sha256)
        select n,date_trunc('day',now())+n*interval '100 milliseconds',4625,1,'synthetic-actor','synthetic-target',
            '192.0.2.1','dc01.example.test','{}','{}','{}',sha256(n::text::bytea)
        from generate_series(1,@event_count) n;
        """;
}
