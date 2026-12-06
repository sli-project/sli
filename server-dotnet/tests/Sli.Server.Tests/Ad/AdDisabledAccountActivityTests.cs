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
        await using var reader = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await reader.OpenAsync(ct);
        await PostCollectionPostgres.Sql(reader, "set jit=off; set join_collapse_limit=1", ct);
        var store = Store(fixture, out var config);
        var measured = new List<(AdV2Request Request, JsonArray Rows, double Wall, double Planning)>();
        // A fresh test cluster starts with empty relation caches. Log the first
        // request as well as the subsequent requests against the populated server.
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
