using System.Diagnostics;
using System.Globalization;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Sli.Server.Ad;
using Sli.Server.Infrastructure;
using Sli.Server.Tests.Agents;
using Xunit;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Tests.Ad;

public sealed class AdDisabledAccountActivityTests
{
    private static readonly DateTimeOffset Day = new(DateTime.UtcNow.Date.AddDays(-1), TimeSpan.Zero);
    private static readonly DateTimeOffset End = Day.AddDays(1);
    private const string Sample = "synthetic-disabled";
    private const string SecondAccount = "synthetic-disabled-by-computer";
    private const string DomainController = "DC01";

    [Fact]
    public async Task Exported_logons_resolve_to_one_disabled_account_without_a_snapshot()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await SeedAsync(db, ct);
        var store = Store(fixture, out _);
        var http = new DefaultHttpContext();
        http.Request.QueryString = new("?domain=2&tab=disabled_active&period=7d");
        var request = AdV2Endpoints.Parse(http.Request, "ad.users.v2", "view", [2]);
        var result = await store.ReadAsync(request, _ => true, ct);
        Assert.Equal("ok", result.Text("state"));
        Assert.Equal(1, result.Int("filtered_count"));
        Assert.Empty(result["items"]!.AsArray());
        var row = Assert.Single(result["collections"]!["disabled_active"]!.AsArray());
        await AssertSampleAsync(store, request, row, ct);

        await SeedComputerSubjectAsync(db, ct);
        result = await store.ReadAsync(request, _ => true, ct);
        Assert.Equal(new[] { Sample, SecondAccount }, result["collections"]!["disabled_active"]!.AsArray()
            .Select(item => item.Text("sam")));
        AssertComputerSubject(result["collections"]!["disabled_active"]![1]);

        // The older Kerberos-only refusal has a name and an observed attempt time,
        // with no known lifecycle event. It is visible in the 30-day window.
        await using var cold = new NpgsqlCommand("""
            select create_event_storage_partitions((@at at time zone 'UTC')::date,(@at at time zone 'UTC')::date);
            insert into event_cold_daily(day,grouping_key,event_kind,domain_id,actor,source,computer,method,outcome,
                event_count,first_seen_utc,last_seen_utc)
            values((@at at time zone 'UTC')::date,sha256('synthetic-kerberos-only'::bytea),4768,2,
                'CORP\synthetic-kerberos-only','::1','DC01',
                '{"$server_id":1,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing",
                  "$principals":{"TargetSid":"S-1-0-0","TargetUserName":"synthetic-kerberos-only","TargetDomainName":"CORP"}}',
                '{"Status":"0x12"}',2,@at,@at);
            """, db);
        var coldAttempt = Day.AddDays(-16).AddHours(2);
        cold.Parameters.AddWithValue("at", coldAttempt);
        await cold.ExecuteNonQueryAsync(ct);
        result = await store.ReadAsync(Request(30), _ => true, ct);
        var unknown = Assert.Single(result["collections"]!["disabled_active"]!.AsArray(),
            item => item.Text("sam") == "synthetic-kerberos-only");
        Assert.Null(unknown!["disabled_at"]);
        Assert.Equal(Iso(coldAttempt), unknown.Text("last_attempt_at"));
        Assert.Equal(2, unknown.Int("refused_count"));
    }

    [Fact]
    public async Task Indexed_lifecycle_preserves_list_and_detail_after_a_reenable()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await SeedAsync(owner, ct);
        await SeedComputerSubjectAsync(owner, ct);
        // Both lifecycle changes are in the selected interval. The newer one wins.
        await using var lifecycle = new NpgsqlCommand("""
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,target,computer,method,outcome,fields)
            select 501,time_created_utc+interval '1 day',4722,domain_id,actor,target,computer,method,outcome,fields
            from event_cold_facts where event_id=500
            """, owner);
        Assert.Equal(1, await lifecycle.ExecuteNonQueryAsync(ct));
        var store = Store(fixture, out var config);
        var now = End;
        var start = now.AddDays(-7);
        var period = new AdPeriod(start, now);
        var request = Request(7);
        var report = await store.ReadAsync(request, _ => true, ct);
        var sample = Assert.Single(report["collections"]!["disabled_active"]!.AsArray());
        Assert.Equal(Sample, sample.Text("sam"));

        await using var reader = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await reader.OpenAsync(ct);
        foreach (var (detail, args) in new (bool, object[])[]
        {
            (false, [new long[] { 2 }, start, now, ""]),
            (true, [new long[] { 2 }, start, now, sample.Text("id")!, 0, 51]),
        })
        {
            var sequential = await ReadAsync(reader, AdDisabledAccountActivity.Sql(period, config, detail, indexedLifecycle: false), ct, args);
            var indexed = await ReadAsync(reader, AdDisabledAccountActivity.Sql(period, config, detail), ct, args);
            Assert.NotEmpty(indexed);
            Assert.Equal(sequential.Select(row => row.ToJsonString()), indexed.Select(row => row.ToJsonString()));
        }
    }

    [Fact(Explicit = true)]
    public async Task Exported_logons_with_a_million_daily_groups_stay_within_budget()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await SeedAsync(db, ct);
        await SeedComputerSubjectAsync(db, ct);
        await using (var seed = new NpgsqlCommand(Background, db) { CommandTimeout = 0 })
        {
            seed.Parameters.AddWithValue("day", Day);
            await seed.ExecuteNonQueryAsync(ct);
        }
        await using (var analyze = new NpgsqlCommand("analyze event_cold_daily", db) { CommandTimeout = 0 })
            await analyze.ExecuteNonQueryAsync(ct);
        // Restart the disposable database so seeding and ANALYZE cannot warm PostgreSQL shared buffers.
        await db.CloseAsync();
        await fixture.Pg.RestartExistingAsync(ct);
        await using var reader = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await reader.OpenAsync(ct);
        await PostCollectionPostgres.Sql(reader, "set jit=off; set join_collapse_limit=1", ct);
        var store = Store(fixture, out var config);
        var measured = new List<(AdV2Request Request, JsonArray Rows, double Wall, double Planning)>();
        // The first report follows the restart. EXPLAIN runs after the report
        // and records the plan with the buffers already touched by that report.
        foreach (var (days, firstRequest) in new[] { (7, true), (7, false), (30, false) })
        {
            var request = Request(days);
            var timer = Stopwatch.StartNew();
            var result = await store.ReadAsync(request, _ => true, ct);
            timer.Stop();
            var rows = result["collections"]!["disabled_active"]!.AsArray();
            var start = End.AddDays(-days);
            var plan = Assert.Single(await ReadAsync(reader, "explain (analyze, buffers, timing off, format json) "
                + AdDisabledAccountActivity.Sql(new(start, End), config, detail: false), ct, new long[] { 2 }, start, End, ""));
            var timings = JsonNode.Parse(plan.Text("QUERY PLAN")!)![0]!;
            double planning = timings["Planning Time"]!.GetValue<double>();
            double execution = timings["Execution Time"]!.GetValue<double>();
            double wall = timer.Elapsed.TotalMilliseconds;
            long readBlocks = timings["Plan"].Int("Shared Read Blocks");
            string phase = firstRequest ? "first request" : "steady state";
            TestContext.Current.TestOutputHelper!.WriteLine(FormattableString.Invariant(
                $"{days} days ({phase}) | {rows.Count} rows | {wall:F1} ms report | {planning:F1} ms planning | {execution:F1} ms execution | {readBlocks} blocks read"));
            if (firstRequest)
                foreach (var (relation, hits, reads, visited) in StorageVisits(timings["Plan"]!))
                    TestContext.Current.TestOutputHelper!.WriteLine($"  {relation}: {hits} hits, {reads} reads, {visited:F0} rows visited");
            if (!firstRequest)
                measured.Add((request, rows, wall, planning));
        }
        foreach (var (request, rows, wall, planning) in measured)
        {
            Assert.Equal(new[] { Sample, SecondAccount }, rows.Select(item => item.Text("sam")));
            await AssertSampleAsync(store, request, rows[0], ct);
            AssertComputerSubject(rows[1]);
            Assert.InRange(wall, 0, 2100);
            Assert.InRange(planning, 0, 105);
        }
    }

    private static IEnumerable<(string Relation, long Hits, long Reads, double Visited)> StorageVisits(JsonNode plan)
    {
        static IEnumerable<JsonNode> Nodes(JsonNode node) => new[] { node }
            .Concat((node["Plans"] as JsonArray ?? []).OfType<JsonObject>().SelectMany(Nodes));
        static double Number(JsonNode node, string key) => node[key]?.GetValue<double>() ?? 0;
        return Nodes(plan).Where(node => node.Text("Relation Name")?.StartsWith("event_") == true)
            .GroupBy(node => node.Text("Relation Name")!.Split("_d20")[0].Split("_m20")[0])
            .Select(group => (group.Key, group.Sum(node => node.Int("Shared Hit Blocks")), group.Sum(node => node.Int("Shared Read Blocks")),
                group.Sum(node => (Number(node, "Actual Rows") + Number(node, "Rows Removed by Filter")) * Number(node, "Actual Loops"))));
    }

    [Fact(Explicit = true)]
    public async Task Disabled_refusals_index_upgrades_populated_daily_partitions_with_writers()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 586);
        await using (var owner = await fixture.Pg.OpenAsync(ct))
        {
            await SeedAsync(owner, ct);
            await SeedComputerSubjectAsync(owner, ct);
            await using var seed = new NpgsqlCommand(Background.Replace("1150000", "180000").Replace("1000000", "150000"), owner) { CommandTimeout = 0 };
            seed.Parameters.AddWithValue("day", Day);
            await seed.ExecuteNonQueryAsync(ct);
            await PostCollectionPostgres.Sql(owner, "analyze event_cold_daily", ct);
        }
        Store(fixture, out var config);
        var start = End.AddDays(-7);
        string query = AdDisabledAccountActivity.Sql(new(start, End), config, detail: false);
        string migration = MigrationDirectory.Read(587).Single(item => item.Version == 587).Path;
        const string indexBytes = """
            select sum(pg_relation_size(inhrelid))::bigint as bytes from pg_inherits where inhparent='disabled_account_refusal587'::regclass
            """;

        async Task<(List<JsonObject> Rows, long Reads)> Probe(string phase)
        {
            await fixture.Pg.RestartExistingAsync(ct);
            await using var reader = new NpgsqlConnection(fixture.Dsn("adlog_user"));
            await reader.OpenAsync(ct);
            await PostCollectionPostgres.Sql(reader, "set jit=off; set join_collapse_limit=1", ct);
            object?[] args = [new long[] { 2 }, start, End, ""];
            var plan = Assert.Single(await ReadAsync(reader, "explain (analyze, buffers, timing off, format json) " + query, ct, args));
            var details = JsonNode.Parse(plan.Text("QUERY PLAN")!)![0]!;
            TestContext.Current.TestOutputHelper!.WriteLine($"{phase}: {details["Execution Time"]} ms, {details["Plan"]?["Shared Read Blocks"]} blocks read");
            foreach (var (relation, hits, reads, visited) in StorageVisits(details["Plan"]!))
                TestContext.Current.TestOutputHelper!.WriteLine($"  {relation}: {hits} hits, {reads} reads, {visited:F0} rows visited");
            return (await ReadAsync(reader, query, ct, args), details["Plan"].Int("Shared Read Blocks"));
        }

        var baseline = await Probe("before");
        await using (var writer = await fixture.Pg.OpenAsync(ct))
        await using (var observer = await fixture.Pg.OpenAsync(ct))
        {
            await using (var parentWrite = await writer.BeginTransactionAsync(ct))
            {
                await PostCollectionPostgres.Sql(writer, "lock table only event_cold_daily in row exclusive mode", ct);
                var blocked = Stopwatch.StartNew();
                var error = await Assert.ThrowsAsync<InvalidOperationException>(() => fixture.Pg.ApplyMigrationsAsync([migration], ct));
                Assert.Contains("lock timeout", error.Message);
                TestContext.Current.TestOutputHelper!.WriteLine($"Conflicting parent writer caused a bounded metadata retry after {blocked.Elapsed.TotalMilliseconds:F0} ms");
                await parentWrite.RollbackAsync(ct);
            }
            var populated = Assert.Single(await ReadAsync(writer, "select tableoid::regclass::text as name from event_cold_daily where day=$1 limit 1",
                ct, DateOnly.FromDateTime(Day.UtcDateTime)));
            string leaf = populated.Text("name")!;
            await using var activeWrite = await writer.BeginTransactionAsync(ct);
            await PostCollectionPostgres.Sql(writer, $"lock table {leaf} in row exclusive mode", ct);
            var total = Stopwatch.StartNew();
            var build = fixture.Pg.ApplyMigrationsAsync([migration], ct);
            bool sawConcurrentBuild = false;
            try
            {
                while (!build.IsCompleted && total.Elapsed < TimeSpan.FromSeconds(10))
                {
                    var locks = await ReadAsync(observer, """
                        select mode from pg_locks where relation=$1::regclass and mode='ShareUpdateExclusiveLock' and granted
                        """, ct, leaf);
                    if (locks.Count != 0)
                    {
                        await using var concurrentWrite = await observer.BeginTransactionAsync(ct);
                        await PostCollectionPostgres.Sql(observer, $"lock table {leaf} in row exclusive mode nowait", ct);
                        await concurrentWrite.RollbackAsync(ct);
                        sawConcurrentBuild = true;
                        break;
                    }
                    await Task.Delay(20, ct);
                }
            }
            finally { await activeWrite.RollbackAsync(ct); }
            await build;
            Assert.True(sawConcurrentBuild, "Concurrent index build should permit a second writer while the first is active.");
            var size = Assert.Single(await ReadAsync(observer, indexBytes, ct));
            TestContext.Current.TestOutputHelper!.WriteLine($"Concurrent migration finished in {total.Elapsed.TotalMilliseconds:F0} ms; {size["bytes"]} bytes");
        }
        var candidate = await Probe("indexed");
        Assert.Equal(baseline.Rows.Select(row => row.ToJsonString()), candidate.Rows.Select(row => row.ToJsonString()));
        Assert.True(candidate.Reads < baseline.Reads / 10);

        await using var verification = await fixture.Pg.OpenAsync(ct);
        var sizeBefore = Assert.Single(await ReadAsync(verification, indexBytes, ct)).Int("bytes");
        await PostCollectionPostgres.Sql(verification, "select create_event_storage_partitions('2040-06-01','2040-06-01')", ct);
        Assert.True(Assert.Single(await ReadAsync(verification, indexBytes, ct)).Int("bytes") > sizeBefore);
        await fixture.RollbackAfterAsync(586, ct);
        Assert.Equal("true", Assert.Single(await ReadAsync(verification,
            "select (to_regclass('disabled_account_refusal587') is null)::text as removed", ct)).Text("removed"));
        await fixture.Pg.ApplyMigrationsAsync([migration], ct);
        Assert.True(Assert.Single(await ReadAsync(verification, indexBytes, ct)).Int("bytes") >= sizeBefore);
    }

    private static async Task AssertSampleAsync(AdV2Store store, AdV2Request request, JsonNode? row, CancellationToken ct)
    {
        Assert.Equal(Sample, row.Text("sam"));
        Assert.Equal("corp.example", row.Text("domain_name"));
        Assert.Equal(OnFixtureDay("02:07:20.917156"), row.Text("disabled_at"));
        Assert.Equal(@"CORP\Administrator", row.Text("disabled_by"));
        Assert.Equal(0L, row!["successful_count"]!.GetValue<long>());
        Assert.Equal(4, row.Int("refused_count"));
        Assert.Equal(OnFixtureDay("02:09:28.342712"), row.Text("last_attempt_at"));
        Assert.Equal(DomainController, row.Text("last_source"));

        var detail = await store.ReadAsync(request with { Action = "detail", Row = row.Text("id") }, _ => true, ct);
        var attempts = detail["items"]!.AsArray();
        Assert.Equal(new long[] { 4768, 4768, 4625, 4776 }, attempts.Select(item => item.Int("event")));
        Assert.Equal(new[] { "02:09:28.342712", "02:09:28.339230", "02:09:28.309129", "02:09:28.308789" }
            .Select(OnFixtureDay), attempts.Select(item => item.Text("observed_at")));
        Assert.All(attempts, item =>
        {
            Assert.Equal("refused", item.Text("outcome"));
            Assert.Equal(1, item.Int("event_count"));
        });
        Assert.Equal(DomainController, attempts[2].Text("address"));
        Assert.Equal("DC01", attempts[3].Text("address"));
    }

    private static string OnFixtureDay(string time) => Iso(Day.Add(TimeSpan.Parse(time, CultureInfo.InvariantCulture)));

    private static void AssertComputerSubject(JsonNode? row)
    {
        Assert.Equal(Iso(Day.AddDays(-4).AddHours(2)), row.Text("disabled_at"));
        Assert.Equal(@"CORP\DC01$", row.Text("disabled_by"));
        Assert.Equal(0, row.Int("successful_count"));
        Assert.Equal(0, row.Int("refused_count"));
    }

    private static AdV2Request Request(int days) => new("ad.users.v2", "view", null, [2],
        Obj(new { period = new { from_utc = Iso(End.AddDays(-days)), to_utc = Iso(End) } }),
        "disabled_active", null, false, 50, null, "UTC");

    private static AdV2Store Store(SqlPostgresFixture fixture, out IConfiguration config)
    {
        config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            { ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user") }).Build();
        return new AdV2Store(new PostgresConnectionFactory(config), config);
    }

    private static async Task SeedAsync(NpgsqlConnection db, CancellationToken ct)
    {
        using var stream = typeof(AdDisabledAccountActivityTests).Assembly.GetManifestResourceStream(
            "Sli.Server.Tests.Ad.disabled-account-events.json")!;
        using var resource = new StreamReader(stream);
        // Shift the whole export to a recent UTC day so hot and daily storage retain the same coverage.
        await using var seed = new NpgsqlCommand("""
            insert into domains(id,forest_id,fqdn,netbios_name) values(2,1,'corp.example','CORP');
            insert into servers(id,domain_id,hostname,fqdn,role)
                values(1,2,'DC01',null,'domain_controller');
            select create_event_storage_partitions((@day at time zone 'UTC')::date-7,(@day at time zone 'UTC')::date);
            create temp table exported_events as
            select * from jsonb_to_recordset(@events::jsonb) as r(tbl text,event_id bigint,event_kind integer,
                domain_id bigint,time_created_utc timestamptz,actor text,target text,source text,computer text,
                method jsonb,outcome jsonb,fields jsonb,first_seen_utc timestamptz,last_seen_utc timestamptz,event_count bigint);
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
            select event_id,time_created_utc-timestamptz '2026-12-06 00:00:00+00'+@day,event_kind,domain_id,
                actor,target,source,computer,method,outcome,fields from exported_events where tbl='event_hot';
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
            select event_id,time_created_utc-timestamptz '2026-12-06 00:00:00+00'+@day,event_kind,domain_id,
                actor,target,source,computer,method,outcome,fields from exported_events where tbl='event_cold_facts';
            insert into event_cold_daily(day,grouping_key,event_kind,domain_id,actor,target,source,computer,method,outcome,
                event_count,first_seen_utc,last_seen_utc)
            select (@day at time zone 'UTC')::date,sha256(to_jsonb(r)::text::bytea),event_kind,domain_id,
                actor,target,source,computer,method,outcome,event_count,
                first_seen_utc-timestamptz '2026-12-06 00:00:00+00'+@day,
                last_seen_utc-timestamptz '2026-12-06 00:00:00+00'+@day
            from exported_events r where tbl='event_cold_daily';
            drop table exported_events;
            """, db);
        seed.Parameters.AddWithValue("day", Day);
        seed.Parameters.AddWithValue("events", await resource.ReadToEndAsync(ct));
        await seed.ExecuteNonQueryAsync(ct);
    }

    private static async Task SeedComputerSubjectAsync(NpgsqlConnection db, CancellationToken ct)
    {
        await using var seed = new NpgsqlCommand("""
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,target,computer,method,outcome,fields)
            values(500,@at,4725,2,'CORP\DC01$','S-1-5-21-100000001-200000002-300000003-1002','DC01',
                '{"$server_id":1,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing",
                  "$principals":{"TargetSid":"S-1-5-21-100000001-200000002-300000003-1002",
                    "TargetUserName":"synthetic-disabled-by-computer","TargetDomainName":"CORP",
                    "SubjectUserName":"DC01$","SubjectDomainName":"CORP"}}','{}','{}');
            """, db);
        seed.Parameters.AddWithValue("at", Day.AddDays(-4).AddHours(2));
        await seed.ExecuteNonQueryAsync(ct);
    }

    private const string Background = """
        insert into event_cold_daily(day,grouping_key,event_kind,domain_id,actor,target,source,computer,method,outcome,
            event_count,first_seen_utc,last_seen_utc)
        select (at at time zone 'UTC')::date,sha256(n::text::bytea),kind,2,
            case when kind=4625 then 'S-1-0-0' else sam end,'DC01','192.0.2.20','DC01',
            jsonb_build_object('$server_id',1,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                '$principals',case when kind=4625
                    then jsonb_build_object('TargetUserSid','S-1-0-0','TargetUserName',sam,'TargetDomainName','CORP')
                    else jsonb_build_object('TargetUserName',sam,'Workstation','DC01') end),
            case when kind=4625 then '{"Status":"0xc000006e","SubStatus":"0xc000006a"}'::jsonb
                else '{"Status":"0xc000006a"}'::jsonb end,1,at,at
        from generate_series(1,1150000) n
        cross join lateral (select @day-(n%7)*interval '1 day'+interval '1 hour' as at,
            'synthetic-unrelated-'||n as sam,case when n<=1000000 then 4625 else 4776 end as kind) input;
        """;
}
