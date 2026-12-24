using System.Diagnostics;
using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Npgsql;
using Sli.Server.Access;
using Sli.Server.Auth;
using Sli.Server.Infrastructure;
using Sli.Server.Reporting;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Reporting;

public sealed class JournalSearchWindowsPostgresTests(ITestOutputHelper output)
{
    private sealed class Connections(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public Task<NpgsqlConnection> OpenAsync(CancellationToken ct) => fixture.Pg.OpenAsync(ct, "adlog_user");
    }

    private sealed class RecordingSession(IReportSession db) : IReportSession
    {
        internal readonly List<(string Sql, object?[] Values)> Statements = [];
        internal readonly List<(string Phase, DateTimeOffset? From, DateTimeOffset? To, TimeSpan Elapsed)> Calls = [];
        public async Task<IReadOnlyList<JsonObject>> QueryAsync(string sql, IReadOnlyList<object?> values, CancellationToken ct)
        {
            Statements.Add((sql, values.ToArray()));
            var range = Regex.Match(sql, @"h\.time_created_utc>=@p(\d+) and h\.time_created_utc<@p(\d+)");
            DateTimeOffset? Bound(int group) => range.Success
                ? (DateTimeOffset?)values[int.Parse(range.Groups[group].Value, CultureInfo.InvariantCulture)] : null;
            string phase = sql.Contains("short_events", StringComparison.Ordinal) ? "window"
                : sql.Contains("count(*) as matches", StringComparison.Ordinal) ? "count"
                : range.Success ? "probe" : "setup";
            var clock = Stopwatch.StartNew();
            var result = await db.QueryAsync(sql, values, ct);
            Calls.Add((phase, Bound(1), Bound(2), clock.Elapsed));
            return result;
        }

        public Task CommitAsync(CancellationToken ct) => db.CommitAsync(ct);
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private static readonly DateTimeOffset End = new(DateTime.UtcNow.Date, TimeSpan.Zero);

    // Password guessing seen by several domain controllers: every attempt is a
    // 4625 with the address and a 4776 without it, one millisecond later.
    private static string Guessing(int firstId, int pairs, string account, string from, string step, int recorders,
        string table = "event_hot") => $$"""
        insert into {{table}}(event_id,time_created_utc,event_kind,domain_id,actor,computer,method,outcome,fields)
        select {{firstId}}+n*2+side,timestamptz '{{End:O}}'+interval '{{from}}'+n*interval '{{step}}'+side*interval '1 millisecond',
               case side when 0 then 4625 else 4776 end,1,'{{account}}','dc.example.test',
               jsonb_build_object('$server_id',900001+n%{{recorders}},'$channel','Security',
                   '$provider','Microsoft-Windows-Security-Auditing','$principals',jsonb_build_object(
                       'TargetUserName','{{account}}','IpAddress',case side when 0 then '192.0.2.7' end)),
               '{"Status":"0xc000006a"}','{"LogonType":"3"}'
        from generate_series(0,{{pairs - 1}}) n cross join generate_series(0,1) side;
        """;

    private static async Task<SqlPostgresFixture> SeedAsync(string events, CancellationToken ct)
    {
        var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        // Seeding tens of thousands of indexed events outlasts the default command timeout.
        await using var seed = new NpgsqlCommand($"""
            insert into servers(id,domain_id,hostname,fqdn,role)
            select 900000+n,1,'dc'||n,'dc'||n||'.example.test','domain_controller' from generate_series(1,12) n;
            select create_event_storage_partitions(current_date-30,current_date);
            {events}
            analyze event_hot;
            analyze event_cold_facts;
            """, db) { CommandTimeout = 0 };
        await seed.ExecuteNonQueryAsync(ct);
        return fixture;
    }

    private static Task<JsonObject> ReadAsync(IReportSession db, string term, CancellationToken ct, bool pageOnly = true,
        string? cursor = null, int limit = 50, JournalPart part = JournalPart.Rows, bool collapse = true,
        Func<ReportQuery, string>? scope = null, int days = 30, int retentionDays = 14, AccessDecision? hide = null,
        DateTimeOffset? end = null, string? ip = null, string? computer = null, string view = "all")
    {
        var sql = new ReportQuery();
        var query = new Dictionary<string, string>
        {
            ["time_from"] = End.AddDays(-days).ToString("O", CultureInfo.InvariantCulture),
            ["time_to"] = (end ?? End).ToString("O", CultureInfo.InvariantCulture),
            ["q"] = term,
        };
        if (cursor is not null) query["cursor"] = cursor;
        // Written as the report runner writes the grants of a reader.
        string admitted = scope?.Invoke(sql) ?? " where event.domain_id=" + sql.Parameter(1L);
        return JournalPage.ReadAsync(db, sql, admitted, new JsonObject(),
            ["id", "event_id", "time_created_utc", "channel", "subject_user_name", "target_user_name"], query,
            new JournalOptions(collapse, null, null, view, "", "", null)
                { SourceIp = ip, Computer = computer, PageOnly = pageOnly, Part = part, IncludePeriodMetadata = true, HideOpenEvidenceFor = hide }, limit, End.AddDays(-retentionDays), ct);
    }

    [Fact]
    public async Task Address_includes_service_logons_and_empty_computer_rows_supply_scoped_totals()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = await SeedAsync($$"""
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            select n,timestamptz '{{End:O}}'-n*interval '11 minutes',4624,1,'SYSTEM','::ffff:192.0.2.104','USER-ПК',
                jsonb_build_object('$server_id',case when n=3 then 900002 else 900001 end,
                    '$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                    '$principals',jsonb_build_object('TargetUserName','SYSTEM','TargetUserSid','S-1-5-18',
                        'WorkstationName','CLIENT_%\test','IpAddress','::ffff:192.0.2.104')),
                '{"Status":"0x0"}','{"LogonType":"3"}' from generate_series(1,3) n;
            insert into event_cold_facts select * from event_hot where event_id=2;
            update event_hot set journal_search=null where event_id=2;
            """, ct);
        await using var db = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
        const string address = "192.0.2.104";
        Task<JsonObject> Page(string? ip = null, string? computer = null, string term = "", string view = "all",
            string? cursor = null, JournalPart part = JournalPart.Rows) =>
            ReadAsync(db, term, ct, pageOnly: part == JournalPart.Rows, part: part, days: 1, ip: ip, computer: computer,
                view: view, limit: 1, cursor: cursor, scope: sql => " where server.id=" + sql.Parameter(900001L));
        foreach (string view in new[] { "all", "authentication", "failures", "service" })
        {
            var page = await Page(address, view: view);
            var search = await Page(term: address, view: view);
            Assert.Equal(search["items"]!.ToJsonString(), page["items"]!.ToJsonString());
            var totals = await Page(address, view: view, part: JournalPart.Summary);
            Assert.Equal("2", totals["journal_counts"]!["all"]!.ToString());
            Assert.Equal("2", totals["journal_counts"]!["service"]!.ToString());
        }
        foreach (string name in new[] { "USER", "user", "USER-ПК", "пк", "U", "US", "%", "_", @"\", "client" })
        {
            var empty = await Page(computer: name);
            Assert.Empty(empty.Array("items"));
            Assert.Null(empty["journal_summary_pending"]);
            Assert.Equal("2", empty["journal_counts"]!["service"]!.ToString());
            Assert.Equal("0", empty["journal_event_count"]!.ToString());
        }
        Assert.Equal("0", (await Page(computer: "SYSTEM"))["journal_counts"]!["service"]!.ToString());
        Assert.Empty((await Page(address, "absent")).Array("items"));
        var first = await Page(address, "пк");
        Assert.True(first.Flag("journal_summary_pending"));
        Assert.Equal("1", Assert.Single(first.Array("items"))!["id"]!.ToString());
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, "delete from event_hot where event_id=1", ct);
        var second = await Page(address, "пк", cursor: first["next_cursor"]!.ToString());
        Assert.Equal("2", Assert.Single(second.Array("items"))!["id"]!.ToString());
    }

    [Fact]
    public async Task Address_precedence_and_current_recorder_keep_only_resolved_fields()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = await SeedAsync($$"""
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            select n,timestamptz '{{End:O}}'-n*interval '1 minute',kind,1,'account',source,host,
                jsonb_build_object('$server_id',900001,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                    '$principals',principals::jsonb),'{}',payload::jsonb
            from (values
              (1,5156,'192.0.2.3','dc01','{"SourceNetworkAddress":"192.0.2.3"}','{"SourceAddress":"192.0.2.8"}'),
              (2,4776,'192.0.2.8','dc01','{}','{}'),
              (3,4624,'192.0.2.8','dc01','{"IpAddress":"192.0.2.4","ClientAddress":"192.0.2.8"}','{}'),
              (4,4624,'RAW-STATION','','{}','{}'),
              (5,4624,'2001:0db8:0:0:0:0:0:8','dc01','{}','{}'),
              (6,4624,'::1','dc01','{}','{}')
            ) e(n,kind,source,host,principals,payload);
            update servers set hostname='renamed' where id=900001;
            """, ct);
        await using var db = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
        foreach (var (id, ip, computer) in new (int, string?, string?)[]
            { (1, "192.0.2.8", null), (3, "192.0.2.4", null), (4, null, "raw-st"), (4, null, "NAMED"),
              (5, "2001:db8::8", null), (6, "::1", null) })
        {
            var page = await ReadAsync(db, "", ct, days: 1, ip: ip, computer: computer);
            Assert.Equal(id, Assert.Single(page.Array("items"))!["id"]!.GetValue<long>());
        }
        Assert.Empty((await ReadAsync(db, "", ct, days: 1, ip: "192.0.2.3")).Array("items"));
    }

    [Fact]
    public async Task Hot_ip_rows_preserve_visible_members_pairs_and_cursor_after_anchor_deletion()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await JournalPagePerformanceTests.SeedAsync(fixture, End, ct, bulkEvents: 0);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, $$"""
            insert into servers(id,domain_id,hostname,fqdn,role)
            values (900002,1,'dc02','dc02.example.test','domain_controller');
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            select n,timestamptz '{{End:O}}'-n*interval '3 seconds',4625,1,
                case when n<=3 then 'repeated' else 'user-'||n end,
                case when n=4 then '::ffff:192.0.2.1' else '192.0.2.1' end,'dc01.example.test',
                jsonb_build_object('$server_id',case when n=6 then 900002 else 900001 end,
                    '$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                    '$principals',jsonb_build_object('TargetUserName',case when n<=3 then 'repeated' else 'user-'||n end,
                        'IpAddress',case when n=4 then '::ffff:192.0.2.1' else '192.0.2.1' end)),
                '{"Status":"0xc000006a"}','{"LogonType":"3"}' from generate_series(1,110) n;
            update event_hot set journal_search=null where event_id=5;
            insert into event_cold_facts select * from event_hot where event_id=7;
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields,source_sha256,evidence_role)
            select 900001,event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields,
                sha256(event_id::text::bytea),'synthetic_witness' from event_hot where event_id=1;
            -- Only the validation across the ten-minute edge matches the stored text.
            update event_hot set journal_search='192.0.2.1' where event_id=600001;
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,computer,method,outcome,fields)
            select 800001,timestamptz '{{End:O}}'-interval '2 hours',4625,domain_id,'older',computer,method,outcome,fields
            from event_hot where event_id=7;
            update event_hot set journal_search='198.51.100.9' where event_id=800001;
            select public.create_failed_logon_partitions535(date '{{End:yyyy-MM-dd}}'-1);
            insert into failed_logon_counts(hour,domain_id,server_id,computer,event_kind,source,attempts,first_at,last_at,samples)
            select at-interval '1 hour',1,900001,'dc01',4771,'192.0.2.1',17,at-interval '9 minutes',at-interval '8 minutes','[]'
            from (select timestamptz '{{End:O}}' as at) stamp;
            """, ct);
        var facts = EventsJournalSemanticsTests.WithQueue(EventsJournalSemanticsTests.Facts());
        var access = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
        async Task<JsonObject> Page(bool windowed, string? cursor = null, string term = "192.0.2.1")
        {
            await using var db = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
            var session = new RecordingSession(db);
            var page = await ReadAsync(session, term, ct, pageOnly: windowed, cursor: cursor, days: 1, hide: access,
                scope: sql => " where server.id=" + sql.Parameter(900001L));
            if (windowed && term.Length > 0)
            {
                var seek = session.Statements.First(q => q.Sql.StartsWith("select max(time_created_utc) as window_event", StringComparison.Ordinal));
                Assert.Equal(End.AddMinutes(-10), seek.Values[0]);
                Assert.Contains(session.Statements, q => q.Sql.Contains("open_problem_evidence as materialized", StringComparison.Ordinal));
            }
            return page;
        }
        async Task<(JsonArray Rows, string? Next)> Compare(string? cursor = null, string term = "192.0.2.1")
        {
            var baseline = await Page(false, cursor, term);
            var actual = await Page(true, cursor, term);
            Assert.Equal(baseline["items"]!.ToJsonString(), actual["items"]!.ToJsonString());
            Assert.Equal(baseline["next_cursor"]?.ToString(), actual["next_cursor"]?.ToString());
            Assert.Equal(baseline["has_more"]?.ToString(), actual["has_more"]?.ToString());
            return (actual["items"]!.AsArray(), actual["next_cursor"]?.ToString());
        }

        await Compare(term: "");
        var (older, _) = await Compare(term: "198.51.100.9");
        Assert.Equal("800001", Assert.Single(older)!["id"]!.ToString());
        var (first, cursor) = await Compare();
        Assert.Equal(50, first.Count);
        Assert.Equal("2", first[0]!["id"]!.ToString());
        Assert.Equal("2", first[0]!["event_count"]!.ToString());
        Assert.Contains(first, row => row!["id"]?.ToString() == "4");
        Assert.Contains(first, row => row!["id"]?.ToString() == "5");
        Assert.DoesNotContain(first, row => row!["id"]?.ToString() == "6");
        Assert.NotNull(cursor);
        await using var delete = new NpgsqlCommand("delete from event_hot where event_id=@id", owner);
        delete.Parameters.AddWithValue("id", first.Last()!["id"]!.GetValue<long>());
        Assert.Equal(1, await delete.ExecuteNonQueryAsync(ct));
        var (second, next) = await Compare(cursor);
        Assert.Equal(50, second.Count);
        var ids = first.Concat(second).Select(row => row!["id"]!.ToString()).ToArray();
        Assert.Distinct(ids);
        Assert.NotNull(next);
        var (last, tail) = await Compare(next);
        Assert.Null(tail);
        Assert.Contains(last, row => row!["journal_failed_logon_count"] is not null && row["event_count"]!.ToString() == "17");
        Assert.Contains(last, row => row!["id"]?.ToString() == "600002");
    }

    // The statement without windows reads the whole period at once.
    private static async Task<JsonObject> ReferenceAsync(SqlPostgresFixture fixture, string term, CancellationToken ct,
        string? cursor = null, int limit = 50)
    {
        await using var db = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
        await db.QueryAsync("set local enable_nestloop=off", [], ct);
        return await ReadAsync(db, term, ct, pageOnly: false, cursor: cursor, limit: limit);
    }

    // The number of matching events inside the time range of each page statement.
    private static async Task<long[]> HydratedAsync(SqlPostgresFixture fixture, RecordingSession session, string account,
        CancellationToken ct)
    {
        await using var db = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
        var counts = new List<long>();
        foreach (var (sql, values) in session.Statements.Where(s => s.Sql.Contains("short_events", StringComparison.Ordinal)))
        {
            var range = Regex.Match(sql, @"h\.time_created_utc>=(@p\d+) and h\.time_created_utc<(@p\d+)");
            Assert.True(range.Success);
            object? Value(int group) => values[int.Parse(range.Groups[group].Value[2..], CultureInfo.InvariantCulture)];
            var row = (await db.QueryAsync("""
                select count(*) as events from (
                    select 1 from event_hot where time_created_utc>=@p0 and time_created_utc<@p1 and actor=@p2
                    union all select 1 from event_cold_facts where time_created_utc>=@p0 and time_created_utc<@p1 and actor=@p2) matched
                """, [Value(1), Value(2), account], ct)).Single();
            counts.Add(row["events"]!.GetValue<long>());
        }
        return counts.ToArray();
    }

    private static string CommonAndRare() =>
        // A quiet last two hours, 20,000 pairs in the eight hours before them,
        // and one rare name spread over the period.
        Guessing(1, 20000, "guess-account", "-10 hours", "1440 milliseconds", 12) + $$"""
        insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,computer,method,outcome,fields)
        select 100000+n,timestamptz '{{End:O}}'-n*interval '2 days 20 hours',4625,1,'rare-account','dc.example.test',
               '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}','{}','{}'
        from generate_series(1,10) n;
        """;

    [Fact]
    public async Task Word_probe_bounds_the_time_walk_before_a_quiet_flood()
    {
        var ct = TestContext.Current.CancellationToken;
        // Build only the relevant indexes after loading the isolated day.
        // An earlier burst skews the day's selectivity outside the last hour.
        await using var fixture = await SeedAsync($$"""
            create schema flood;
            create table flood.event_hot (like public.event_hot including defaults)
                partition by range(time_created_utc);
            create table flood.hot_day partition of flood.event_hot
                for values from ('{{End.AddDays(-1):O}}') to ('{{End:O}}');
            insert into flood.event_hot(event_id,time_created_utc,event_kind,domain_id,actor,computer,method,outcome,fields,journal_search)
            select n,case when n>302000 then timestamptz '{{End:O}}'-interval '8 hours'
                        else timestamptz '{{End:O}}'-interval '55 minutes'+n*interval '10 milliseconds' end,
                   4688,1,case when n between 2001 and 302000 then 'service' else 'Administrator' end,'dc.example.test',
                   '{"$server_id":900001,"$channel":"Security"}','{}','{}',
                   case when n between 2001 and 302000 then 'service' else 'administrator' end
            from generate_series(1,322000) n;
            alter table flood.event_hot add primary key(time_created_utc,event_id);
            create index journal_search on flood.hot_day using gin(journal_search public.gin_trgm_ops) where journal_search is not null;
            create index pending on flood.hot_day(time_created_utc desc) where journal_search is null;
            grant usage on schema flood to adlog_user;
            grant select on flood.event_hot to adlog_user;
            analyze flood.event_hot;
            """, ct);
        await using var session = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
        await session.QueryAsync("set local search_path=flood,public", [], ct);
        var db = new RecordingSession(session);
        var page = await ReadAsync(db, "Administrator", ct, scope: _ => "", collapse: false);
        Assert.Equal(50, page["items"]!.AsArray().Count);
        static IEnumerable<JsonNode> Nodes(JsonNode root)
        {
            yield return root;
            foreach (var child in root["Plans"]?.AsArray() ?? [])
                foreach (var node in Nodes(child!)) yield return node;
        }
        long blocks = 0;
        bool bitmap = false, pending = false;
        for (int i = 0; i < db.Calls.Count; i++)
        {
            var call = db.Calls[i];
            output.WriteLine($"{call.Phase} {call.From:O}..{call.To:O} {call.Elapsed.TotalMilliseconds:F1} ms");
            if (call.Phase != "probe") continue;
            var (sql, values) = db.Statements[i];
            var plan = (await session.QueryAsync("explain (analyze,buffers,format json) " + sql, values, ct))
                .Single()["QUERY PLAN"]![0]!["Plan"]!;
            foreach (var node in Nodes(plan))
            {
                long Metric(string key) => (long)(node[key]?.GetValue<double>() ?? 0);
                var index = node.Text("Index Name");
                if (index.Length == 0) continue;
                output.WriteLine($"{node.Text("Node Type")} {index} rows={Metric("Actual Rows")} removed={Metric("Rows Removed by Filter")}");
                bitmap |= node.Text("Node Type") == "Bitmap Index Scan" && index.Contains("journal_search", StringComparison.Ordinal);
                pending |= node.Text("Node Type") == "Bitmap Index Scan" && index == "pending";
            }
            long reads = plan.Number("Shared Hit Blocks") + plan.Number("Shared Read Blocks");
            output.WriteLine($"blocks={reads}");
            blocks += reads;
        }
        // Count both passes. The day bitmap also visits earlier matching
        // rows outside the hour, which legitimately fail the time filter.
        Assert.InRange(blocks, 1, 2000);
        Assert.True(bitmap);
        Assert.True(pending);
    }

    [Fact]
    public async Task Dense_word_tail_preserves_equal_times_and_deleted_cursor_across_shifted_bounds()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = await SeedAsync($$"""
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,computer,method,outcome,fields)
            select n,timestamptz '{{End:O}}'-(n/4)*interval '1 second',4688,1,'Administrator','dc.example.test',
                   '{"$server_id":900001,"$channel":"Security"}','{}','{}'
            from generate_series(4,6003) n;
            """, ct);
        async Task<JsonObject> Compare(DateTimeOffset end, string? cursor = null)
        {
            await using var session = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
            var db = new RecordingSession(session);
            var page = await ReadAsync(db, "administrator", ct, cursor: cursor, collapse: false, end: end);
            output.WriteLine($"Dense tail {end:O}: {string.Join(", ", db.Calls.Select(c => $"{c.Phase} {c.Elapsed.TotalMilliseconds:F1} ms"))}");
            var probe = Assert.Single(db.Calls, call => call.Phase == "probe");
            var (sql, values) = db.Statements[db.Calls.IndexOf(probe)];
            var plan = (await session.QueryAsync("explain (analyze,buffers,format json) " + sql, values, ct))
                .Single()["QUERY PLAN"]![0]!["Plan"]!;
            static double HotRows(JsonNode node) =>
                (node.Text("Relation Name").StartsWith("event_hot", StringComparison.Ordinal)
                    ? node["Actual Rows"]!.GetValue<double>() * node["Actual Loops"]!.GetValue<double>() : 0)
                + node.Array("Plans").Sum(child => HotRows(child!));
            Assert.InRange(HotRows(plan), 2001, 4002);
            await using var oracle = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
            var full = await ReadAsync(oracle, "administrator", ct, pageOnly: false, cursor: cursor, collapse: false, end: end);
            foreach (string key in new[] { "items", "next_cursor", "has_more" })
                Assert.True(JsonNode.DeepEquals(full[key], page[key]), key);
            return page;
        }

        var first = await Compare(End);
        await Compare(End);
        await Compare(End.AddMinutes(-1));
        string cursor = first["next_cursor"]!.GetValue<string>();
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var delete = new NpgsqlCommand("delete from event_hot where event_id=@id", owner);
        delete.Parameters.AddWithValue("id", first["items"]!.AsArray().Last()!["id"]!.GetValue<long>());
        Assert.Equal(1, await delete.ExecuteNonQueryAsync(ct));
        await Compare(End, cursor);
    }

    [Fact]
    public async Task Common_word_page_hydrates_a_bounded_number_of_events_per_statement()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = await SeedAsync(CommonAndRare(), ct);
        await using var session = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
        var db = new RecordingSession(session);
        var clock = Stopwatch.StartNew();
        var page = await ReadAsync(db, "guess-account", ct);
        output.WriteLine($"common word: {clock.ElapsedMilliseconds} ms, {db.Statements.Count} database calls");

        long[] hydrated = await HydratedAsync(fixture, db, "guess-account", ct);
        output.WriteLine("hydrated per page statement: " + string.Join(", ", hydrated));
        var rows = page["items"]!.AsArray();
        Assert.Equal(50, rows.Count);
        var times = rows.Select(row => DateTimeOffset.Parse(row!["time_created_utc"]!.ToString(), CultureInfo.InvariantCulture)).ToArray();
        Assert.Equal(times.OrderDescending(), times);
        Assert.InRange(hydrated.Max(), 1, 12000);
        var expected = await ReferenceAsync(fixture, "guess-account", ct);
        Assert.Equal(expected["items"]!.ToJsonString(), rows.ToJsonString());
        Assert.Equal(expected["next_cursor"]?.ToString(), page["next_cursor"]?.ToString());
    }

    [Fact]
    public async Task Rare_word_and_missing_word_match_the_full_page()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = await SeedAsync(CommonAndRare(), ct);
        foreach (var (term, count) in new[] { ("rare-account", 10), ("absent-word", 0) })
        {
            var times = new List<double>();
            int calls = 0;
            string items = "";
            long largest = 0;
            for (int run = 0; run < 5; run++)
            {
                await using var session = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
                var db = new RecordingSession(session);
                var clock = Stopwatch.StartNew();
                items = (await ReadAsync(db, term, ct))["items"]!.ToJsonString();
                times.Add(clock.Elapsed.TotalMilliseconds);
                calls = db.Statements.Count;
                largest = (await HydratedAsync(fixture, db, term, ct)).Max();
            }
            output.WriteLine(FormattableString.Invariant(
                $"{term}: median {times.Order().ElementAt(2):F0} ms, {calls} database calls, at most {largest} events in a statement"));
            Assert.Equal(count, JsonNode.Parse(items)!.AsArray().Count);
            Assert.Equal((await ReferenceAsync(fixture, term, ct))["items"]!.ToJsonString(), items);
        }
    }

    [Fact]
    public async Task Cursor_walks_bursts_and_gaps_without_losing_or_repeating_rows()
    {
        var ct = TestContext.Current.CancellationToken;
        // Two bursts days apart, a third one in the archive, then a daily group
        // and counted attempts.
        await using var fixture = await SeedAsync(
            Guessing(1, 3000, "walk-account", "-3 hours", "800 milliseconds", 4)
            + Guessing(10001, 3000, "walk-account", "-4 days", "800 milliseconds", 4)
            + Guessing(20001, 1500, "walk-account", "-20 days", "800 milliseconds", 2, "event_cold_facts") + $$"""
            insert into event_cold_daily(day,grouping_key,event_kind,domain_id,actor,computer,method,outcome,event_count,first_seen_utc,last_seen_utc)
            select current_date-25,sha256('walk'::bytea),4625,1,'walk-account','dc.example.test',
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}','{}',5,
                current_date-25,current_date-25;
            select create_failed_logon_partitions535(current_date-2);
            insert into failed_logon_counts(hour,domain_id,server_id,computer,event_kind,source,attempts,first_at,last_at,samples)
            values(current_date-2,1,900001,'counted.example.test',4625,'192.0.2.9',3,current_date-2,current_date-2,
                '[{"name":"walk-account","count":3}]');
            """, ct);
        var expected = await ReferenceAsync(fixture, "walk-account", ct, limit: 200);
        Assert.Null(expected["next_cursor"]);
        var all = expected["items"]!.AsArray();
        Assert.InRange(all.Count, 30, 199);

        await using var session = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
        var walked = new JsonArray();
        string? cursor = null;
        do
        {
            var page = await ReadAsync(session, "walk-account", ct, cursor: cursor, limit: 9);
            foreach (var row in page["items"]!.AsArray())
                walked.Add(row!.DeepClone());
            cursor = page["next_cursor"]?.ToString();
            Assert.True(walked.Count <= all.Count, "The cursor repeats rows.");
        } while (cursor is not null);
        Assert.Equal(all.ToJsonString(), walked.ToJsonString());
    }

    [Fact]
    public async Task Cursor_inside_a_dense_burst_hydrates_one_bucket()
    {
        var ct = TestContext.Current.CancellationToken;
        // Six buckets of 3,000 matches each in the last hour, twelve rows per bucket.
        await using var fixture = await SeedAsync(
            Guessing(1, 9000, "burst-account", "-1 hour", "400 milliseconds", 12), ct);
        await using var session = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
        // Fifteen rows end inside the second bucket.
        string cursor = (await ReadAsync(session, "burst-account", ct, limit: 15))["next_cursor"]!.ToString();
        var db = new RecordingSession(session);
        var page = await ReadAsync(db, "burst-account", ct, cursor: cursor, limit: 8);

        long[] hydrated = await HydratedAsync(fixture, db, "burst-account", ct);
        output.WriteLine("hydrated per page statement: " + string.Join(", ", hydrated));
        Assert.InRange(Assert.Single(hydrated), 1, 3100);
        var expected = await ReferenceAsync(fixture, "burst-account", ct, cursor: cursor, limit: 8);
        Assert.Equal(expected["items"]!.ToJsonString(), page["items"]!.ToJsonString());
        Assert.Equal(expected["next_cursor"]?.ToString(), page["next_cursor"]?.ToString());
    }

    [Fact]
    public async Task Validation_without_an_address_stays_alone_between_conflicting_addresses()
    {
        var ct = TestContext.Current.CancellationToken;
        // Offsets are milliseconds from the validation of each account. The
        // nearest logon is one millisecond away; a second address at most two
        // seconds from the validation makes its source ambiguous.
        (string Account, int Logon, string Address, int? Other, string? OtherAddress, bool Paired)[] cases =
        [
            ("one-address", -1, "192.0.2.1", 900, "192.0.2.1", true),
            ("two-addresses", -1, "192.0.2.1", 900, "192.0.2.2", false),
            ("two-seconds-after", -1, "192.0.2.1", 2000, "192.0.2.2", false),
            ("over-two-after", -1, "192.0.2.1", 2001, "192.0.2.2", true),
            ("two-seconds-before", 1, "192.0.2.1", -2000, "192.0.2.2", false),
            ("over-two-before", 1, "192.0.2.1", -2001, "192.0.2.2", true),
            ("old-change", -2000, "192.0.2.1", -2001, "192.0.2.2", true),
            ("same-instant", -1, "192.0.2.1", -1, "192.0.2.2", false),
        ];
        var values = new List<string>();
        for (int i = 0; i < cases.Length; i++)
        {
            var (account, logon, address, other, otherAddress, _) = cases[i];
            values.Add($"({i * 10 + 1},{i},{logon},4625,'{account}','{address}')");
            values.Add($"({i * 10 + 2},{i},0,4776,'{account}',null)");
            values.Add($"({i * 10 + 3},{i},{other},4625,'{account}','{otherAddress}')");
        }
        await using var fixture = await SeedAsync($$"""
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,computer,method,outcome,fields)
            select id,timestamptz '{{End:O}}'-interval '1 hour'+slot*interval '1 minute'+ms*interval '1 millisecond',kind,1,name,
                'dc.example.test',jsonb_build_object('$server_id',900001,'$channel','Security',
                    '$provider','Microsoft-Windows-Security-Auditing',
                    '$principals',jsonb_build_object('TargetUserName',name,'IpAddress',address)),
                '{"Status":"0xc000006a"}','{}'
            from (values {{string.Join(",", values)}}) samples(id,slot,ms,kind,name,address);
            """, ct);
        await using var session = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
        var rows = (await ReadAsync(session, "", ct, limit: 100, collapse: false))["items"]!.AsArray();
        var listed = rows.Select(row => row!["id"]!.GetValue<long>()).ToHashSet();
        for (int i = 0; i < cases.Length; i++)
            Assert.True(cases[i].Paired != listed.Contains(i * 10 + 2), cases[i].Account);
    }

    [Theory]
    [InlineData("totals-account")]
    [InlineData("4625")]
    public async Task Summary_counts_are_absent_above_the_bound_and_exact_at_it(string term)
    {
        var ct = TestContext.Current.CancellationToken;
        // Half of the facts also have their archived copy; a copy is one match.
        await using var fixture = await SeedAsync($$"""
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,computer,method,outcome,fields)
            select n,timestamptz '{{End:O}}'-n*interval '10 seconds',4625,1,'totals-account','dc.example.test',
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}','{}','{}'
            from generate_series(1,20001) n;
            insert into event_cold_facts select h.* from event_hot h where h.event_id<=10000;
            """, ct);
        await using (var session = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct))
        {
            var db = new RecordingSession(session);
            var above = await ReadAsync(db, term, ct, pageOnly: false, limit: 1, part: JournalPart.Summary);
            Assert.Equal("empty", above["state"]!.ToString());
            foreach (string field in new[] { "filtered_count", "journal_event_count", "journal_counts", "journal_facets" })
                Assert.False(above.ContainsKey(field), field);
            Assert.DoesNotContain(db.Statements, s => s.Sql.Contains("short_events", StringComparison.Ordinal));
        }
        await using (var seed = await fixture.Pg.OpenAsync(ct))
            await PostCollectionPostgres.Sql(seed, "delete from event_hot where event_id=20001", ct);
        await using var again = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
        var exact = await ReadAsync(again, term, ct, pageOnly: false, limit: 1, part: JournalPart.Summary);
        Assert.Equal(20000, exact["journal_event_count"]!.GetValue<long>());
        Assert.Equal(20000, exact["journal_counts"]!["all"]!.GetValue<long>());
        Assert.NotNull(exact["filtered_count"]);
    }

    [Theory]
    [InlineData("scope-account")]
    [InlineData("4625")]
    public async Task Events_outside_the_readers_scope_change_nothing_the_reader_gets(string term)
    {
        var ct = TestContext.Current.CancellationToken;
        static string Events(string table, int firstId, int count, int server, string channel, string computer) => $$"""
            insert into {{table}}(event_id,time_created_utc,event_kind,domain_id,actor,computer,method,outcome,fields)
            select {{firstId}}+n,timestamptz '{{End:O}}'-n*interval '10 seconds'-{{firstId}}*interval '1 millisecond',4625,1,
                'scope-account','{{computer}}',
                '{"$server_id":{{server}},"$channel":"{{channel}}","$provider":"Microsoft-Windows-Security-Auditing"}','{}','{}'
            from generate_series(1,{{count}}) n;
            """;
        await using var fixture = await SeedAsync(
            Events("event_hot", 0, 3, 900001, "Security", "visible.example.test")
            + Events("event_cold_facts", 100, 2, 900001, "Security", "visible.example.test"), ct);
        Func<ReportQuery, string>[] restricted =
        [
            sql => " where (event.server_id=any(" + sql.Parameter(new long[] { 900001 }) + "))",
            sql => " where (channel.value=any(" + sql.Parameter(new[] { "Security" }) + "))",
        ];
        Func<ReportQuery, string> both = sql => " where (event.server_id=any(" + sql.Parameter(new long[] { 900001, 900002 }) + "))";
        async Task<(JsonObject Summary, JsonObject Page)> Both(Func<ReportQuery, string> scope)
        {
            await using var session = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
            var summary = await ReadAsync(session, term, ct, pageOnly: false, limit: 1, part: JournalPart.Summary, scope: scope);
            return (summary, await ReadAsync(session, term, ct, scope: scope));
        }
        var alone = new List<(string Summary, string Page)>();
        foreach (var scope in restricted)
        {
            var (summary, page) = await Both(scope);
            Assert.Equal(5, summary["journal_event_count"]!.GetValue<long>());
            Assert.Equal(5, summary["journal_counts"]!["all"]!.GetValue<long>());
            Assert.NotEmpty(page["items"]!.AsArray());
            alone.Add((summary.ToJsonString(), page.ToJsonString()));
        }

        // Each store alone holds more than the bound outside the scope.
        await using (var seed = await fixture.Pg.OpenAsync(ct))
        await using (var hidden = new NpgsqlCommand(
            Events("event_hot", 1000, 20001, 900002, "ForwardedEvents", "hidden.example.test")
            + Events("event_cold_facts", 30000, 20001, 900002, "ForwardedEvents", "hidden.example.test")
            + "analyze event_hot; analyze event_cold_facts;", seed) { CommandTimeout = 0 })
            await hidden.ExecuteNonQueryAsync(ct);

        for (int i = 0; i < restricted.Length; i++)
        {
            var (summary, page) = await Both(restricted[i]);
            Assert.Equal(alone[i].Summary, summary.ToJsonString());
            Assert.Equal(alone[i].Page, page.ToJsonString());
            Assert.DoesNotContain("hidden.example.test", summary.ToJsonString() + page.ToJsonString());
        }
        var (all, _) = await Both(both);
        foreach (string field in new[] { "filtered_count", "journal_event_count", "journal_counts", "journal_facets" })
            Assert.False(all.ContainsKey(field), field);
    }
}
