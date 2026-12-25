using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Npgsql;
using Sli.Server.Infrastructure;
using Sli.Server.Reporting;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Reporting;

public sealed class JournalPagePostgresTests(ITestOutputHelper output)
{
    private sealed class Connections(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public Task<Npgsql.NpgsqlConnection> OpenAsync(CancellationToken ct) => fixture.Pg.OpenAsync(ct, "adlog_user");
    }
    private sealed class MeasuredSession(IReportSession db, ITestOutputHelper output, int budgetMs) : IReportSession
    {
        private bool measured;
        public async Task<IReadOnlyList<JsonObject>> QueryAsync(string sql, IReadOnlyList<object?> values, CancellationToken ct)
        {
            if (!measured && sql.StartsWith("with short_events", StringComparison.Ordinal))
            {
                measured = true;
                var result = await db.QueryAsync("explain (analyze, timing off, serialize text, format json) " + sql, values, ct);
                var plan = result.Single()["QUERY PLAN"]![0]!;
                double planning = plan["Planning Time"]!.GetValue<double>();
                double execution = plan["Execution Time"]!.GetValue<double>();
                double statement = planning + execution;
                output.WriteLine($"PostgreSQL journal query with output serialization: {statement:F1} ms (budget {budgetMs} ms)");
                Assert.True(statement < budgetMs, $"Journal PostgreSQL query exceeded {budgetMs} ms: {statement:F1} ms");
            }
            return await db.QueryAsync(sql, values, ct);
        }

        public Task CommitAsync(CancellationToken ct) => db.CommitAsync(ct);
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    }

    private sealed class CountingSession(IReportSession db) : IReportSession
    {
        internal int Calls;
        internal readonly List<(string Sql, object?[] Values)> Statements = [];
        public Task<IReadOnlyList<JsonObject>> QueryAsync(string sql, IReadOnlyList<object?> values, CancellationToken ct)
        {
            Calls++;
            Statements.Add((sql, values.ToArray()));
            return db.QueryAsync(sql, values, ct);
        }

        public Task CommitAsync(CancellationToken ct) => db.CommitAsync(ct);
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    [Fact]
    public async Task Long_search_batches_sparse_windows_and_matches_full_paging()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using (var seed = await fixture.Pg.OpenAsync(ct))
            await PostCollectionPostgres.Sql(seed, """
                insert into servers(id,domain_id,hostname,fqdn,role)
                values (900001,1,'recorder','recorder.example.test','domain_controller');
                update domains set netbios_name='LOCALPREFIX' where id=1;
                select create_event_storage_partitions(current_date-30,current_date);
                insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
                select n,current_date-n*interval '4 hours',4625,1,'needle','target','192.0.2.8','client.example.test',
                    '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}','{}','{}'
                from generate_series(1,60) n;
                insert into event_cold_facts select h.* from event_hot h where event_id>=30;
                delete from event_hot where event_id>30;
                insert into event_cold_daily(day,grouping_key,event_kind,domain_id,actor,source,computer,method,outcome,event_count,first_seen_utc,last_seen_utc)
                select current_date-20,sha256('daily'::bytea),event_kind,domain_id,actor,source,computer,method,outcome,3,current_date-20,current_date-20
                from event_hot where event_id=1;
                insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,computer,method,outcome,fields)
                select code,current_date-interval '1 hour'+delta,code,1,'border-user','other.example.test',
                    '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}',
                    '{}',data from (values
                    (4624,interval '-1 second','{"TargetLogonId":"0x42","LogonType":"3"}'::jsonb),
                    (4672,interval '0 seconds','{"SubjectLogonId":"0x42"}'::jsonb)) pair(code,delta,data);
                select create_failed_logon_partitions535(current_date-1);
                insert into failed_logon_counts(hour,domain_id,server_id,computer,event_kind,source,attempts,first_at,last_at,samples)
                values(current_date-1,1,900001,'client.example.test',4625,'192.0.2.8',3,current_date-1,current_date-1,'[{"name":"needle","count":3}]');
                insert into servers(id,domain_id,hostname,fqdn,role)
                values (900002,1,'second','second.example.test','domain_controller');
                insert into failed_logon_counts(hour,domain_id,server_id,computer,event_kind,source,attempts,first_at,last_at,samples)
                select current_date-1,1,900002,'spray-'||n||'.example.test',4771,'198.51.100.'||n,1,current_date-1,current_date-1,
                    '[{"name":"spray","count":1}]' from generate_series(1,40) n;
                insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
                values(900,current_date-9,4720,1,'v6-user','2001:db8::8','v6.example.test',
                    '{"$server_id":900002,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}','{}','{}');
                update event_cold_facts c set journal_search=journal_event_search542(row(c.*)::event_hot) where event_id=900;
                """, ct);
        var end = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        await using var session = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
        var db = new CountingSession(session);
        async Task<JsonObject> Read(string term, bool collapse, bool pageOnly, string? cursor = null, long domain = 1, int days = 30,
            string? ip = null, string? computer = null, JournalPart part = JournalPart.Rows)
        {
            var sql = new ReportQuery();
            var query = new Dictionary<string, string>
            {
                ["time_from"] = end.AddDays(-days).ToString("O", CultureInfo.InvariantCulture),
                ["time_to"] = end.ToString("O", CultureInfo.InvariantCulture),
                ["q"] = term
            };
            if (cursor is not null) query["cursor"] = cursor;
            db.Calls = 0;
            return await JournalPage.ReadAsync(db, sql, " where event.domain_id=" + sql.Parameter(domain), new JsonObject(),
                ["id", "event_id", "time_created_utc", "channel", "subject_user_name", "target_user_name"],
                query, new JournalOptions(collapse, null, null, "all", "", "", null)
                    { SourceIp = ip, Computer = computer, PageOnly = pageOnly, Part = part }, 50, end.AddDays(-14), ct);
        }

        foreach (bool collapse in new[] { true, false })
        foreach (var term in new[] { "needle", "192.0.2.8", "client.example.test", "4625", "recorder", @"LOCALPREFIX\needle", "absent" })
        {
            string? cursor = null;
            int count = 0;
            do
            {
                var expected = await Read(term, collapse, false, cursor);
                var actual = await Read(term, collapse, true, cursor);
                Assert.InRange(db.Calls, 1, 7);
                Assert.Equal(expected["items"]!.ToJsonString(), actual["items"]!.ToJsonString());
                Assert.Equal(expected["next_cursor"]?.ToString(), actual["next_cursor"]?.ToString());
                count += actual["items"]!.AsArray().Count;
                cursor = actual["next_cursor"]?.ToString();
            } while (cursor is not null);
            Assert.Equal(term switch { "absent" => 0, @"LOCALPREFIX\needle" => 61, "recorder" => collapse ? 63 : 64, _ => 62 }, count);
        }
        // The unwindowed account search selects exactly these 60 distinct facts,
        // one retained daily group and one counted group, independently of the filters.
        string? next = null;
        do
        {
            var expected = await Read("needle", true, false, next);
            var filtered = await Read("", true, true, next, ip: "192.0.2.8", computer: "LiEn");
            Assert.Equal(expected["items"]!.ToJsonString(), filtered["items"]!.ToJsonString());
            Assert.Equal(expected["next_cursor"]?.ToString(), filtered["next_cursor"]?.ToString());
            next = filtered["next_cursor"]?.ToString();
        } while (next is not null);
        var totals = await Read("", true, false, ip: "192.0.2.8", computer: "LiEn", part: JournalPart.Summary);
        Assert.Equal("66", totals["journal_event_count"]!.ToString());
        Assert.Equal("62", totals["filtered_count"]!.ToString());
        Assert.Empty((await Read("", true, true, computer: "needle"))["items"]!.AsArray());
        Assert.Single((await Read("", true, true, ip: "2001:db8::8"))["items"]!.AsArray());
        // An address outside IPv4 reaches the archive through its entity key.
        var address = await Read("2001:db8::8", true, true);
        Assert.Single(address["items"]!.AsArray());
        Assert.Equal((await Read("2001:db8::8", true, false))["items"]!.ToJsonString(), address["items"]!.ToJsonString());
        // A day is read window by window; its recorder names are still looked
        // up once, however many counted rows the period holds.
        db.Statements.Clear();
        Assert.Equal(40, (await Read("second", true, true, days: 1))["items"]!.AsArray().Count);
        var lookups = new List<long>();
        void Visit(JsonNode node)
        {
            if (node["Alias"]?.ToString().StartsWith("recorder", StringComparison.Ordinal) == true)
                lookups.Add(node["Actual Loops"]!.GetValue<long>());
            foreach (var child in node["Plans"]?.AsArray() ?? [])
                Visit(child!);
        }
        foreach (var (sql, values) in db.Statements.Where(s => s.Sql.Contains("failed_logon_counts", StringComparison.Ordinal)).ToArray())
        {
            var explained = (await session.QueryAsync("explain (analyze, format json) " + sql, values, ct)).Single();
            Visit(explained["QUERY PLAN"]![0]!["Plan"]!);
        }
        Assert.NotEmpty(lookups);
        Assert.All(lookups, loops => Assert.InRange(loops, 0, 1));
        var pair = await Read("border-user", true, true);
        Assert.Single(pair["items"]!.AsArray());
        Assert.Equal((await Read("border-user", true, false))["items"]!.ToJsonString(), pair["items"]!.ToJsonString());
        Assert.Empty((await Read("needle", true, true, domain: 2))["items"]!.AsArray());
    }

    [Fact]
    public async Task Certificate_rows_use_requesters_even_with_legacy_serial_and_template_targets()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using (var seed = await fixture.Pg.OpenAsync(ct))
            await PostCollectionPostgres.Sql(seed, """
                insert into servers(id,domain_id,hostname,fqdn,role) values
                    (900001,1,'dc01','dc01.example.test','domain_controller');
                select create_event_storage_partitions(current_date-1,current_date);
                insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
                select id,((current_date-1)::timestamp at time zone 'UTC')+interval '11 hours'+id*interval '1 second',
                    code,1,'operator',legacy,null,'dc01.example.test',
                    '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}',
                    '{}',data::jsonb
                from (values
                    (1,4886,'alice','{"Requester":"alice","TemplateName":"User"}'),
                    (2,4887,'alice','{"Requester":"alice","TemplateName":"User"}'),
                    (3,4870,'00AB12','{"CertificateSerialNumber":"00AB12","RevocationReason":"0"}'),
                    (4,4898,'User','{"TemplateName":"User"}'),
                    (5,4870,'00CD34','{"CertificateSerialNumber":"00CD34","Requester":"bob"}')
                ) e(id,code,legacy,data);
                """, ct);

        var day = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-1), TimeSpan.Zero);
        await using var db = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
        var sql = new ReportQuery();
        var page = await JournalPage.ReadAsync(db, sql, $" where event.domain_id={sql.Parameter(1L)} and event.server_id={sql.Parameter(900001L)}",
            new JsonObject(), ["id", "event_id", "time_created_utc", "channel", "subject_user_name", "target_user_name"],
            new Dictionary<string, string> {
                ["time_from"] = day.AddHours(11).ToString("O", CultureInfo.InvariantCulture),
                ["time_to"] = day.AddHours(12).ToString("O", CultureInfo.InvariantCulture)
            }, new JournalOptions(true, null, null, "all", "", "", null), 30, day.AddDays(-13), ct);
        var rows = page["items"]!.AsArray().ToDictionary(r => r!["id"]!.ToString(), r => r!);
        foreach (string id in new[] { "1", "2" })
        {
            Assert.Equal("alice", rows[id]["journal_account"]!.ToString());
            Assert.Equal("User", rows[id]["journal_certificate"]!["template"]!.ToString());
        }
        Assert.Null(rows["2"]["journal_certificate"]!["serial"]);
        Assert.True(string.IsNullOrEmpty(rows["3"]["journal_account"]?.ToString()));
        Assert.Equal("00AB12", rows["3"]["journal_certificate"]!["serial"]!.ToString());
        Assert.Equal("0", rows["3"]["journal_certificate"]!["reason"]!.ToString());
        Assert.True(string.IsNullOrEmpty(rows["4"]["journal_account"]?.ToString()));
        Assert.Equal("User", rows["4"]["journal_certificate"]!["template"]!.ToString());
        Assert.Equal("bob", rows["5"]["journal_account"]!.ToString());
    }

    [Fact]
    public async Task Adws_source_shows_the_link_local_address_without_the_port()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using (var seed = await fixture.Pg.OpenAsync(ct))
            await PostCollectionPostgres.Sql(seed, """
                insert into servers(id,domain_id,hostname,fqdn,role) values
                    (900001,1,'dc01','dc01.example.test','domain_controller');
                select create_event_storage_partitions(current_date-1,current_date);
                insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
                values (1,((current_date-1)::timestamp at time zone 'UTC')+interval '11 hours 1 second',
                    5156,1,null,null,null,'dc01.example.test',
                    '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}',
                    '{}','{"SourceAddress":"fe80::1234","SourcePort":"50123","DestPort":"9389"}');
                """, ct);

        var day = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-1), TimeSpan.Zero);
        await using var db = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
        var sql = new ReportQuery();
        var page = await JournalPage.ReadAsync(db, sql, $" where event.domain_id={sql.Parameter(1L)} and event.server_id={sql.Parameter(900001L)}",
            new JsonObject(), ["id", "event_id", "time_created_utc", "channel", "subject_user_name", "target_user_name"],
            new Dictionary<string, string> {
                ["time_from"] = day.AddHours(11).ToString("O", CultureInfo.InvariantCulture),
                ["time_to"] = day.AddHours(12).ToString("O", CultureInfo.InvariantCulture)
            }, new JournalOptions(true, null, null, "all", "", "", null), 30, day.AddDays(-13), ct);
        var row = Assert.Single(page["items"]!.AsArray());
        Assert.Equal("fe80::1234", row!["journal_address"]!.GetValue<string>());
    }

    [Fact]
    public async Task Earlier_process_rows_collapse_missing_targets_without_merging_distinct_executions()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using (var seed = await fixture.Pg.OpenAsync(ct))
            await PostCollectionPostgres.Sql(seed, """
                insert into servers(id,domain_id,hostname,fqdn,role) values
                    (900001,1,'dc01','dc01.example.test','domain_controller'),
                    (900002,1,'private','private.example.test','domain_controller');
                select create_event_storage_partitions(current_date-1,current_date);
                insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
                select id,((current_date-1)::timestamp at time zone 'UTC')+interval '11 hours'+id*interval '1 second',
                    code,1,'EXAMPLE\operator',target,'192.0.2.10',computer,
                    jsonb_build_object('$server_id',recorder,'$channel','Security',
                        '$provider','Microsoft-Windows-Security-Auditing',
                        '$principals',jsonb_build_object('SubjectUserName',account,'SubjectDomainName','EXAMPLE',
                            'SubjectUserSid',sid,'TargetUserSid',target,
                            'TargetUserName',case when code=4624 then account when id=9 then 'run-as' end,'TargetDomainName','EXAMPLE')),
                    '{}',jsonb_strip_nulls(jsonb_build_object('NewProcessName',image,'ParentProcessName',parent,'CommandLine',arguments))
                from (values
                    (1,4688,900001,'dc01.example.test',null,'operator','S-1-5-21-1-2-3-1001','worker.exe','shell.exe','worker.exe --read'),
                    (2,4688,900001,'dc01.example.test','S-1-0-0','operator','S-1-5-21-1-2-3-1001','worker.exe','shell.exe','worker.exe --read'),
                    (3,4688,900001,'dc01.example.test',null,'operator','S-1-5-21-1-2-3-1001','worker.exe','shell.exe','worker.exe --read'),
                    (4,4688,900001,'dc01.example.test',null,'operator','S-1-5-21-1-2-3-1001','worker.exe','shell.exe','worker.exe --READ'),
                    (5,4688,900001,'dc01.example.test',null,'operator','S-1-5-21-1-2-3-1001','other.exe','shell.exe','worker.exe --read'),
                    (6,4688,900001,'dc01.example.test',null,'other-user','S-1-5-21-1-2-3-1002','worker.exe','shell.exe','worker.exe --read'),
                    (7,4688,900001,'other.example.test',null,'operator','S-1-5-21-1-2-3-1001','worker.exe','shell.exe','worker.exe --read'),
                    (8,4688,900001,'dc01.example.test',null,'operator','S-1-5-21-1-2-3-1001','worker.exe','other-shell.exe','worker.exe --read'),
                    (9,4688,900001,'dc01.example.test','S-1-5-21-1-2-3-1004','operator','S-1-5-21-1-2-3-1001','worker.exe','shell.exe','worker.exe --read'),
                    (10,4688,900002,'private.example.test',null,'operator','S-1-5-21-1-2-3-1001','worker.exe','shell.exe','worker.exe --read'),
                    (11,4688,900001,'dc01.example.test',null,'operator','S-1-5-21-1-2-3-1003','worker.exe','shell.exe','worker.exe --read'),
                    (12,4624,900001,'dc01.example.test',null,'operator','S-1-5-21-1-2-3-1001',null,null,null)
                ) samples(id,code,recorder,computer,target,account,sid,image,parent,arguments);
                """, ct);

        var day = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-1), TimeSpan.Zero);
        await using var db = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
        var sql = new ReportQuery();
        var page = await JournalPage.ReadAsync(db, sql, $" where event.domain_id={sql.Parameter(1L)} and event.server_id={sql.Parameter(900001L)}",
            new JsonObject(), ["id", "event_id", "time_created_utc", "channel", "subject_user_name", "target_user_name"],
            new Dictionary<string, string> {
                ["time_from"] = day.AddHours(11).ToString("O", CultureInfo.InvariantCulture),
                ["time_to"] = day.AddHours(12).ToString("O", CultureInfo.InvariantCulture)
            }, new JournalOptions(true, null, 12, "all", "", "", null), 30, day.AddDays(-13), ct);
        var rows = page["items"]!.AsArray().OfType<JsonObject>().ToDictionary(row => row["id"]!.GetValue<long>());
        Assert.Equal(new long[] { 3, 4, 5, 6, 7, 8, 9, 11 }, rows.Keys.Order());
        Assert.Equal(3L, rows[3]["event_count"]!.GetValue<long>());
        Assert.All(rows.Where(row => row.Key != 3), row => Assert.Equal(1L, row.Value["event_count"]!.GetValue<long>()));
    }

    [Fact]
    public async Task Journal_search_finds_windows_with_only_counted_failed_logons()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using (var seed = await fixture.Pg.OpenAsync(ct))
            await PostCollectionPostgres.Sql(seed, """
                insert into servers(id,domain_id,hostname,fqdn,role)
                values (900001,1,'dc01','dc01.example.test','domain_controller');
                select public.create_failed_logon_partitions535(current_date-1);
                insert into public.failed_logon_counts(hour,domain_id,server_id,computer,event_kind,source,attempts,first_at,last_at,samples)
                select bucket,1,900001,'dc01.example.test',4776,'client.example.test',3,
                    bucket+interval '1 minute',bucket+interval '2 minutes','[{"name":"fixture-missing","count":3}]'
                from (select ((current_date-1)::timestamp at time zone 'UTC') + interval '10 hours' as bucket) period;
                """, ct);

        var day = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-1), TimeSpan.Zero);
        await using var db = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
        foreach (string term in new[] { "4776", "fixture-missing" })
        {
            var sql = new ReportQuery();
            var page = await JournalPage.ReadAsync(db, sql, $" where event.server_id={sql.Parameter(900001L)}",
                new JsonObject(), ["id", "event_id", "time_created_utc", "channel", "subject_user_name", "target_user_name"],
                new Dictionary<string, string>
                {
                    ["time_from"] = day.AddHours(9).ToString("O", CultureInfo.InvariantCulture),
                    ["time_to"] = day.AddHours(12).ToString("O", CultureInfo.InvariantCulture),
                    ["q"] = term,
                }, new JournalOptions(true, null, null, "all", "", "", null) { PageOnly = true, Part = JournalPart.Rows },
                30, day.AddDays(-13), ct);
            var row = Assert.Single(page["items"]!.AsArray());
            Assert.Equal(4776L, row!["event_id"]!.GetValue<long>());
            Assert.Equal(3L, row["event_count"]!.GetValue<long>());
            Assert.Equal("fixture-missing", row["journal_failed_logon_samples"]![0]!["name"]!.GetValue<string>());

            // A reader with event/time/channel access can see the count, but
            // must neither obtain the sampled identities nor match them by search.
            var limitedSql = new ReportQuery();
            var limited = await JournalPage.ReadAsync(db, limitedSql, $" where event.server_id={limitedSql.Parameter(900001L)}",
                new JsonObject(), ["id", "event_id", "time_created_utc", "channel"],
                new Dictionary<string, string>
                {
                    ["time_from"] = day.AddHours(9).ToString("O", CultureInfo.InvariantCulture),
                    ["time_to"] = day.AddHours(12).ToString("O", CultureInfo.InvariantCulture),
                    ["q"] = term,
                }, new JournalOptions(true, null, null, "all", "", "", null) { PageOnly = true, Part = JournalPart.Rows },
                30, day.AddDays(-13), ct);
            var visible = limited["items"]!.AsArray();
            if (term == "4776")
            {
                var summary = Assert.Single(visible);
                Assert.Equal(3L, summary!["event_count"]!.GetValue<long>());
                Assert.False(summary.AsObject().ContainsKey("journal_failed_logon_samples"));
            }
            else Assert.Empty(visible);
            Assert.DoesNotContain("fixture-missing", visible.ToJsonString());
        }
    }

    [Fact]
    public async Task Journal_search_backfills_schema_535_and_indexes_new_rows_with_literal_terms()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 535);
        var day = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-1), TimeSpan.Zero);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, """
            insert into servers(id,domain_id,hostname,fqdn,role)
                values (900001,1,'dc01','dc01.example.test','domain_controller');
            update domains set netbios_name='EXAMPLE' where id=1;
            select create_event_storage_partitions(current_date-1,current_date-1);
            select create_event_storage_partitions(current_date-3,current_date-3);
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,computer,method,outcome,fields)
            values (930001,(current_date-1)::timestamp at time zone 'UTC',4625,1,'S-1-5-21-100000001-200000002-300000003-1001',
                    'dc01.example.test','{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing", "$principals":{"TargetUserName":"ResolvedOnly","IpAddress":"192.0.2.47"}}','{}','{}'),
                   (930004,(current_date-3)::timestamp at time zone 'UTC',4688,1,'HistoricalOnly','dc01.example.test',
                    '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}','{}','{}');
            """, ct);
        string migration = MigrationDirectory.Read(542).Single(item => item.Version == 542).Path;
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await PostCollectionPostgres.Sql(owner, """
            select create_event_storage_partitions(current_date+60,current_date+60);
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            values (930002,(current_date+60)::timestamp at time zone 'UTC',4688,1,'fixture%_'||chr(92)||'literal',
                    '192.0.2.81','indexed-pc.example.test','{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}','{}','{}'),
                   (930003,(current_date+60)::timestamp at time zone 'UTC',4689,1,'fixture-other-literal',
                    '192.0.2.82','other-pc.example.test','{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}','{}','{}');
            """, ct);

        await using (var db = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct))
        {
            await Finds("ResolvedOnly", "", day, 930001);
            await Finds(@"EXAMPLE\ResolvedOnly", "account", day, 930001);
            await Finds("192.0.2.47", "", day, 930001);
            await Finds("192.0.2.47", "address", day, 930001);
            await Finds("indexed-pc", "", day.AddDays(61), 930002);
            await Finds("indexed-pc.example.test", "computer", day.AddDays(61), 930002);
            await Finds("192.0.2.81", "", day.AddDays(61), 930002);
            await Finds("4688", "", day.AddDays(61), 930002);
            await Finds(@"%_\", "", day.AddDays(61), 930002);
            await Finds("HistoricalOnly", "", day.AddDays(-2), 930004);

            async Task Finds(string term, string pivot, DateTimeOffset from, long id)
            {
                var sql = new ReportQuery();
                var page = await JournalPage.ReadAsync(db, sql, $" where event.server_id={sql.Parameter(900001L)}",
                    new JsonObject(), ["id", "event_id", "time_created_utc", "channel", "subject_user_name", "target_user_name"],
                    new Dictionary<string, string>
                    {
                        ["time_from"] = from.ToString("O", CultureInfo.InvariantCulture),
                        ["time_to"] = from.AddHours(1).ToString("O", CultureInfo.InvariantCulture),
                        ["q"] = term,
                    }, new JournalOptions(true, null, null, "all", "", pivot, null) { PageOnly = true, Part = JournalPart.Rows },
                    30, day.AddDays(-13), ct);
                Assert.Equal(id, Assert.Single(page["items"]!.AsArray())!["id"]!.GetValue<long>());
            }
        }

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        await using var check = new NpgsqlCommand("select count(*) from event_hot where event_id between 930001 and 930004", owner);
        Assert.Equal(4L, await check.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Counts_groups_pages_and_finds_earlier_events_in_the_granted_slice()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using (var seed = await fixture.Pg.OpenAsync(ct))
        await using (var setup = new NpgsqlCommand("""
                insert into servers(id,domain_id,hostname,fqdn,role)
                    select 900001,id,'dc01','dc01.example.test','domain_controller' from domains where fqdn='example.test';
                insert into servers(id,domain_id,hostname,fqdn,role)
                    select 900002,id,'dc02','dc02.example.test','domain_controller' from domains where fqdn='example.test';
                update domains set netbios_name='EXAMPLE' where fqdn='example.test';
                select create_event_storage_partitions(current_date-1,current_date);
                select create_event_storage_partitions(current_date-20,current_date-20);
                insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
                select n,((current_date-1)::timestamp at time zone 'UTC')+interval '10 hours'+n*interval '20 milliseconds',
                    4624,1,'EXAMPLE\test-bulk-'||(n%45),'dc01.example.test','192.0.2.1','dc01.example.test',
                    '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing","LogonType":"3"}',
                    '{}','{}'
                from generate_series(1,23000) n;
                insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
                select id,((current_date-1)::timestamp at time zone 'UTC')+interval '11 hours'+seconds*interval '1 second',
                    code,1,actor,'dc01.example.test',address,case when id in (24000,24002) then 'dc02.example.test' else 'dc01.example.test' end,
                    jsonb_build_object('$server_id',case when id in (24000,24002) then 900002 else 900001 end,'$channel','Security',
                        '$provider',case when code=1102 then 'Microsoft-Windows-Eventlog' else 'Microsoft-Windows-Security-Auditing' end,
                        '$principals',jsonb_build_object('TargetUserName',account,'TargetDomainName',
                            case when id=24001 then 'dc01.example.test' when id in (24000,24002) then 'REPORTED' when id=24020 then null else 'EXAMPLE' end,
                            'SubjectUserName',initiator,'SubjectDomainName','EXAMPLE',
                            'Workstation',case when id between 24014 and 24016 then 'WS-01' end,
                            'IpAddress',case when id between 24014 and 24016 or id=24026 then address end)),
                    jsonb_strip_nulls(jsonb_build_object('Status',status)),
                    jsonb_strip_nulls(jsonb_build_object('LogonType',logon_type,
                        'TargetLogonId',case id when 24021 then '0x42' when 24027 then '0x43' end,
                        'SubjectLogonId',case when id in (24022,24023) then '0x42' when id=24028 then '0x43' end))
                from (values
                    (24000,180,4625,'dc01.example.test','пример','operator','192.0.2.10','3','0xc000006d'),
                    (24001,181,4625,'dc01.example.test','пример','operator','192.0.2.10','3','0xc000006a'),
                    (24002,182,4625,'dc01.example.test','ПРИМЕР','operator','192.0.2.10','3','0xc000006d'),
                    (24003,183,4625,'dc01.example.test','other-user','operator','192.0.2.10','3','0xc000006d'),
                    (24004,184,4625,'dc01.example.test','пример','operator','192.0.2.11','3','0xc000006d'),
                    (24005,185,4625,'dc01.example.test','пример','operator','192.0.2.10','9','0xc000006d'),
                    (24006,186,4625,'dc01.example.test','пример','operator','192.0.2.15','3','0xc000006a'),
                    (24007,187,4625,'dc01.example.test',null,'operator','192.0.2.10','3','0xc000006d'),
                    (24008,188,4625,'dc01.example.test',null,'operator','192.0.2.10','3','0xc000006d'),
                    (24009,600,4625,'dc01.example.test','пример','operator','192.0.2.10','3','0xc000006d'),
                    (24010,190,4624,'EXAMPLE\target-user','target-user','target-user','192.0.2.10','3',null),
                    (24011,191,4624,'EXAMPLE\target-user','target-user','target-user','192.0.2.10','3',null),
                    (24012,192,4672,'EXAMPLE\privileged-user',null,'privileged-user',null,null,null),
                    (24013,193,4672,'EXAMPLE\privileged-user',null,'privileged-user',null,null,null),
                    (24014,194,4776,'EXAMPLE\credential-user','different-name',null,'192.0.2.12',null,'0xc000006a'),
                    (24015,195,4776,'EXAMPLE\credential-user','different-name',null,'192.0.2.12',null,'0xc000006a'),
                    (24016,196,4776,'EXAMPLE\credential-user','different-name',null,'192.0.2.12',null,'0x0'),
                    (24017,197,4624,'EXAMPLE\device$','device$',null,'192.0.2.13','3',null),
                    (24018,198,4728,'EXAMPLE\operator','test-group','operator',null,null,null),
                    (24019,200,1102,'EXAMPLE\operator',null,'operator',null,null,null),
                    (24020,180,4776,'пример','пример',null,'reported-station',null,'0xc000006a'),
                    (24021,211,4624,'EXAMPLE\privileged-user','privileged-user',null,'192.0.2.13','10',null),
                    (24022,211,4672,'EXAMPLE\privileged-user',null,'privileged-user',null,null,null),
                    (24023,301,4672,'EXAMPLE\privileged-user',null,'privileged-user',null,null,null),
                    (24024,212,4740,'EXAMPLE\operator','target-user','operator',null,null,null),
                    (24025,213,4776,'EXAMPLE\credential-user','credential-user',null,'192.0.2.253',null,'0xc000006a'),
                    (24026,181,4776,'пример','пример',null,'192.0.2.99',null,'0xc000006a'),
                    (24027,217,4624,'EXAMPLE\service-user','service-user',null,null,'5',null),
                    (24028,217,4672,'EXAMPLE\service-user',null,'service-user',null,null,null)
                ) v(id,seconds,code,actor,account,initiator,address,logon_type,status);
                insert into event_cold_daily(day,grouping_key,event_kind,domain_id,actor,target,source,computer,method,outcome,event_count,first_seen_utc,last_seen_utc)
                select current_date-20,sha256(('journal-totals-'||kind)::bytea),kind,1,'synthetic-daily',null,'192.0.2.10','dc01.example.test',
                    '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}','{}',
                    9223372036854775807::bigint,((current_date-20)::timestamp at time zone 'UTC')+interval '1 hour',
                    ((current_date-20)::timestamp at time zone 'UTC')+interval '2 hours'
                from (values (4624),(4720)) v(kind);
                insert into findings(id,fingerprint,rule_code,title,status,severity,evidence_count)
                values(84001,'synthetic-retired-event','semantic.synthetic','Synthetic retained problem','new','high',1);
                insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,actor,computer,method,outcome,fields,source_sha256,evidence_role)
                values(84001,84002,((now() at time zone 'UTC')::date-20)::timestamp at time zone 'UTC',4625,1,'synthetic-actor','dc01.example.test',
                    '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}',
                    '{}','{}',sha256('synthetic'::bytea),'primary');
                """, seed) { CommandTimeout = 0 })
            await setup.ExecuteNonQueryAsync(ct);

        DateTimeOffset to = new(DateTime.UtcNow.Date.AddDays(-1).AddHours(12), TimeSpan.Zero);
        DateTimeOffset from = to.AddHours(-2);
        DateTimeOffset boundary = new(DateTime.UtcNow.Date.AddDays(-14), TimeSpan.Zero);
        await using var db = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
        async Task<JsonObject> Read(JournalOptions options, int limit = 25, string? cursor = null, string? search = null,
            long domain = 1, string[]? fields = null, DateTimeOffset? start = null, DateTimeOffset? end = null, int? budgetMs = null,
            bool includePeriodMetadata = false)
        {
            var sql = new ReportQuery();
            string scope = " where event.domain_id=" + sql.Parameter(domain);
            var query = new Dictionary<string, string>
            {
                ["time_from"] = (start ?? from).ToString("O", CultureInfo.InvariantCulture),
                ["time_to"] = (end ?? to).ToString("O", CultureInfo.InvariantCulture)
            };
            if (cursor is not null) query["cursor"] = cursor;
            if (search is not null) query["q"] = search;
            if (options.View is "attention" or "tasks") query["view"] = options.View;
            var result = await JournalPage.ReadAsync(budgetMs is { } budget ? new MeasuredSession(db, output, budget) : db, sql, scope, new JsonObject(),
                fields ?? ["id", "event_id", "time_created_utc", "channel", "subject_user_name", "target_user_name"],
                query, options with { PageOnly = !includePeriodMetadata }, limit, boundary, ct);
            return result;
        }

        DateTimeOffset retiredStart = new(DateTime.UtcNow.Date.AddDays(-20), TimeSpan.Zero);
        var retiredEnd = retiredStart.AddDays(1);
        var retired = await Read(new JournalOptions(false, null, null, "all", "", "", 1)
        {
            Finding = new(84001, ["900001:Security"], retiredStart, retiredEnd)
        }, start: retiredStart, end: retiredEnd);
        var saved = Assert.Single(retired["items"]!.AsArray())!;
        Assert.Equal(84002, saved["id"]!.GetValue<long>());
        Assert.False(saved["event_link_available"]!.GetValue<bool>());

        var options = new JournalOptions(true, null, null, "all", "", "", null);
        var wrongPasswordPage = await Read(options with { Collapse = false, FailureReason = "wrong_password" },
            limit: 200, start: from.AddHours(1).AddMinutes(3), end: from.AddHours(1).AddMinutes(4), includePeriodMetadata: true);
        var wrongPasswords = wrongPasswordPage["items"]!.AsArray().OfType<JsonObject>().ToArray();
        Assert.Contains(wrongPasswords, row => row["id"]!.GetValue<long>() == 24001);
        Assert.Contains(wrongPasswords, row => row["id"]!.GetValue<long>() == 24020);
        Assert.DoesNotContain(wrongPasswords, row => row["id"]!.GetValue<long>() == 24000);
        Assert.All(wrongPasswords, row => Assert.Equal("0xc000006a", row["journal_status"]!.ToString()));
        Assert.Equal(wrongPasswords.LongLength, wrongPasswordPage["filtered_count"]!.GetValue<long>());

        var first = await Read(options, budgetMs: 2000);
        var firstCounts = (await Read(options, includePeriodMetadata: true))["journal_counts"];
        await Read(options, end: from.AddSeconds(100), budgetMs: 1000);
        var rows = first["items"]!.AsArray().OfType<JsonObject>().ToArray();
        JsonObject Row(long id) => Assert.Single(rows, row => row["id"]!.GetValue<long>() == id);
        var group = Row(24002);
        Assert.Equal(@"EXAMPLE\ПРИМЕР", group["journal_account"]!.GetValue<string>());
        Assert.Equal(@"EXAMPLE\operator", group["journal_initiator"]!.GetValue<string>());
        Assert.Equal("192.0.2.10", group["journal_address"]!.GetValue<string>());
        Assert.Equal("dc02.example.test", group["journal_computer"]!.GetValue<string>());
        Assert.Equal("3", group["logon_type"]!.GetValue<string>());
        Assert.Equal("failed_logon", group["journal_action"]!.GetValue<string>());
        Assert.Equal(2, group["event_count"]!.GetValue<long>());
        Assert.Equal(2, group["journal_source_count"]!.GetValue<long>());
        Assert.DoesNotContain(rows, row => row["id"]!.GetValue<long>() is 24020 or 24022);
        Assert.Equal("192.0.2.99", Row(24026)["journal_address"]!.GetValue<string>());
        Assert.Equal("privileged_logon", Row(24021)["journal_action"]!.GetValue<string>());
        Assert.Equal(1, Row(24021)["event_count"]!.GetValue<long>());
        Assert.Equal("192.0.2.13", Row(24021)["journal_address"]!.GetValue<string>());
        Assert.Equal("10", Row(24021)["logon_type"]!.GetValue<string>());
        Assert.Null(Row(24023)["journal_action"]);
        Assert.Null(Row(24025)["journal_address"]);
        Assert.Equal("192.0.2.253", Row(24025)["journal_workstation"]!.GetValue<string>());
        Assert.NotEqual(group["first_seen_utc"]!.ToString(), group["last_seen_utc"]!.ToString());
        Assert.Equal(@"EXAMPLE\target-user", Row(24011)["journal_initiator"]!.ToString());
        Assert.Equal(@"EXAMPLE\credential-user", Row(24015)["journal_account"]!.GetValue<string>());
        Assert.Equal("success", Row(24016)["journal_result"]!.GetValue<string>());
        Assert.Null(Row(24008)["journal_account"]);
        foreach (long id in new long[] { 24003, 24004, 24005, 24006, 24007, 24008, 24009, 24012, 24013, 24016, 24023 })
            Assert.False(Row(id)["journal_expandable"]!.GetValue<bool>());

        var paired = await Read(options with { Expand = 24002 }, budgetMs: 2000);
        var evidence = paired["items"]!.AsArray().OfType<JsonObject>().ToArray();
        Assert.Equal(new long[] { 24002, 24000 }, evidence.Select(row => row["id"]!.GetValue<long>()));
        Assert.Equal(new[] { @"REPORTED\ПРИМЕР", @"REPORTED\пример" },
            evidence.Select(row => row["journal_reported_account"]!.GetValue<string>()));
        Assert.Equal(new[] { "dc02.example.test", "dc02.example.test" },
            evidence.Select(row => row["journal_computer"]!.GetValue<string>()));
        Assert.Equal(new long[] { 24000, 24002 },
            group["_journal_members"]!.AsArray().Select(member => member![0]!.GetValue<long>()).Order());
        var filtered = await Read(options with { SourceIp = "192.0.2.10", Computer = "DC02.EXAMPLE.TEST", EventCode = 4625 }, limit: 1);
        Assert.Equal(24002, Assert.Single(filtered["items"]!.AsArray())!["id"]!.GetValue<long>());
        Assert.False(filtered["has_more"]!.GetValue<bool>());
        var privilegedEvidence = await Read(options with { Expand = 24021 }, budgetMs: 2000);
        Assert.Equal(new long[] { 24022, 24021 }, privilegedEvidence["items"]!.AsArray().Select(row => row!["id"]!.GetValue<long>()));

        foreach (long id in new long[] { 24011, 24015 })
        {
            var parent = Row(id);
            Assert.True(parent["journal_expandable"]!.GetValue<bool>());
            var expanded = options with { Expand = id };
            var page = await Read(expanded, limit: 1);
            Assert.True(page["has_more"]!.GetValue<bool>());
            Assert.Null(page["journal_counts"]);
            var next = await Read(expanded, limit: 1, cursor: page["next_cursor"]!.GetValue<string>());
            var members = page["items"]!.AsArray().Concat(next["items"]!.AsArray()).ToArray();
            Assert.Equal(new[] { id, id - 1 }, members.Select(row => row!["id"]!.GetValue<long>()));
            Assert.Equal(members.LongLength, parent["event_count"]!.GetValue<long>());
            Assert.All(members, row => Assert.False(row!["journal_expandable"]!.GetValue<bool>()));
            Assert.Empty((await Read(expanded, domain: 2))["items"]!.AsArray());
        }

        var withinWindow = await Read(options, start: from.AddHours(1).AddSeconds(182), end: from.AddHours(1).AddSeconds(183));
        Assert.False(Assert.Single(withinWindow["items"]!.AsArray())!["journal_expandable"]!.GetValue<bool>());
        var accountPivot = await Read(options with { Pivot = "account" }, search: @"EXAMPLE\Пример");
        Assert.Contains(accountPivot["items"]!.AsArray(), row => row!["id"]!.GetValue<long>() == 24002);
        var withoutCollapse = await Read(options with { Collapse = false }, limit: 25);
        Assert.Contains(withoutCollapse["items"]!.AsArray(), row => row!["id"]!.GetValue<long>() == 24001);
        var services = await CheckView("service");
        Assert.Equal(new long[] { 24027, 24017 }, services["items"]!.AsArray().Select(row => row!["id"]!.GetValue<long>()));
        Assert.Equal(2, services["items"]![0]!["journal_source_count"]!.GetValue<long>());
        Assert.DoesNotContain(rows, row => row["id"]!.GetValue<long>() is 24017 or 24027 or 24028);
        var failures = await CheckView("failures");
        Assert.All(failures["items"]!.AsArray(), row => Assert.Equal("failure", row!["journal_result"]!.GetValue<string>()));
        Assert.Contains(failures["items"]!.AsArray(), row => row!["id"]!.GetValue<long>() == 24015);
        Assert.Contains(failures["items"]!.AsArray(), row => row!["id"]!.GetValue<long>() == 24024);
        var logons = await CheckView("authentication");
        Assert.Contains(logons["items"]!.AsArray(), row => row!["id"]!.GetValue<long>() == 24013);
        Assert.DoesNotContain(logons["items"]!.AsArray(), row => row!["id"]!.GetValue<long>() == 24017);
        var smallPage = await Read(options, limit: 3);
        var second = await Read(options, limit: 3, cursor: smallPage["next_cursor"]!.GetValue<string>());
        Assert.Equal(rows.Skip(3).Take(3).Select(row => row["id"]!.GetValue<long>()),
            second["items"]!.AsArray().Select(row => row!["id"]!.GetValue<long>()));
        var lightweight = await Read(options, fields: ["id", "channel"]);
        Assert.Null(lightweight["journal_counts"]);
        Assert.All(lightweight["items"]!.AsArray(), row => {
            Assert.Null(row!["journal_account"]);
            Assert.False(row["journal_expandable"]!.GetValue<bool>());
        });
        var dailyStart = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-20), TimeSpan.Zero);
        var daily = await Read(options, start: dailyStart, end: dailyStart.AddHours(3), includePeriodMetadata: true);
        Assert.Equal(2m * long.MaxValue, daily["journal_event_count"]!.GetValue<decimal>());
        Assert.Equal(2m * long.MaxValue, daily["journal_counts"]!["all"]!.GetValue<decimal>());
        Assert.Equal((decimal)long.MaxValue, daily["journal_counts"]!["accounts"]!.GetValue<decimal>());

        var before = await Read(options with { Before = 24011 }, 5);
        Assert.Null(before["journal_counts"]);
        Assert.Contains(before["items"]!.AsArray(), row => row!["id"]!.GetValue<long>() == 24010);
        Assert.Empty((await Read(options with { Before = 24011 }, domain: 2))["items"]!.AsArray());

        await using (var seed = await fixture.Pg.OpenAsync(ct))
            await PostCollectionPostgres.Sql(seed, """
                insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
                select copy.id,date_trunc('hour',event.time_created_utc)+copy.seconds*interval '1 second',
                    event_kind,domain_id,actor,target,source,computer,method,outcome,fields
                from event_hot event cross join (values (24034,179),(24035,599),(24036,600),(24037,1019),(24038,1020)) copy(id,seconds)
                where event.event_id=24002;
                """, ct);
        var slice = options with { SourceIp = "192.0.2.10", Computer = "dc02.example.test", EventCode = 4625 };
        var start = from.AddHours(1).AddMinutes(3);
        var end = start.AddMinutes(14);
        var fragment = await Read(slice with { Computer = "c02.EX" }, start: start, end: end, limit: 1);
        var denied = await Read(slice, start: start, end: end, fields: ["id", "event_id", "time_created_utc", "channel"]);
        Assert.Empty(denied.Array("items"));
        var firstBucket = await Read(slice, start: start, end: end, limit: 1);
        Assert.Equal(firstBucket["items"]!.ToJsonString(), fragment["items"]!.ToJsonString());
        var secondBucket = await Read(slice, start: start, end: end, limit: 1, cursor: firstBucket["next_cursor"]!.GetValue<string>());
        var later = Assert.Single(firstBucket["items"]!.AsArray())!;
        var earlier = Assert.Single(secondBucket["items"]!.AsArray())!;
        Assert.False(secondBucket["has_more"]!.GetValue<bool>());
        Assert.Equal(24037, later["id"]!.GetValue<long>());
        Assert.Equal(24035, earlier["id"]!.GetValue<long>());
        Assert.Equal(2, later["journal_source_count"]!.GetValue<long>());
        Assert.Equal(3, earlier["journal_source_count"]!.GetValue<long>());
        Assert.Equal(start.AddMinutes(7), DateTimeOffset.Parse(later["first_seen_utc"]!.GetValue<string>(), CultureInfo.InvariantCulture));
        Assert.Equal(end.AddSeconds(-1), DateTimeOffset.Parse(later["last_seen_utc"]!.GetValue<string>(), CultureInfo.InvariantCulture));
        Assert.Equal(start, DateTimeOffset.Parse(earlier["first_seen_utc"]!.GetValue<string>(), CultureInfo.InvariantCulture));
        Assert.Equal(start.AddMinutes(7).AddSeconds(-1), DateTimeOffset.Parse(earlier["last_seen_utc"]!.GetValue<string>(), CultureInfo.InvariantCulture));

        long[] ids = [24037, 24036, 24035, 24002, 24000];
        var lastSources = await Read(slice with { Expand = 24037 }, start: start, end: end, limit: 100);
        var firstSources = await Read(slice with { Expand = 24035 }, start: start, end: end, limit: 100);
        var export = await Read(slice with { Collapse = false, IncludePeriodMetadata = true, SourceExport = true },
            start: start, end: end, limit: 200, includePeriodMetadata: true);
        Assert.Equal(ids, lastSources["items"]!.AsArray().Concat(firstSources["items"]!.AsArray()).Select(row => row!["id"]!.GetValue<long>()));
        Assert.Equal(ids, export["items"]!.AsArray().Select(row => row!["id"]!.GetValue<long>()));

        async Task<JsonObject> CheckView(string view)
        {
            var page = await Read(options with { View = view }, budgetMs: 2000);
            var report = await Read(options with { View = view }, includePeriodMetadata: true);
            Assert.True(JsonNode.DeepEquals(firstCounts, report["journal_counts"]));
            Assert.True(JsonNode.DeepEquals(firstCounts![view], report["journal_event_count"]));
            return page;
        }
    }

    [Fact]
    public async Task Network_event_probe_and_candidates_respect_reader_and_filter_scope()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using (var seed = await fixture.Pg.OpenAsync(ct))
            await PostCollectionPostgres.Sql(seed, """
                insert into domains(id,forest_id,fqdn,netbios_name,domain_sid)
                select 2,forest_id,'other.example.test','OTHER','S-1-5-21-100000001-200000002-300000003-2' from domains where id=1;
                insert into servers(id,domain_id,hostname,fqdn,role) values
                    (900001,1,'dc01','dc01.example.test','domain_controller'),
                    (900003,1,'dc03','dc03.example.test','domain_controller'),
                    (900002,2,'dc02','dc02.other.example.test','domain_controller');
                select create_event_storage_partitions(current_date-1,current_date);
                insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
                values (5102,((current_date-1)::timestamp at time zone 'UTC')+interval '11 hours 1 minute',
                    5156,2,null,null,null,'dc02.other.example.test',
                    '{"$server_id":900002,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}',
                    '{}','{"SourceAddress":"192.0.2.55"}');
                """, ct);

        var day = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-1), TimeSpan.Zero);
        await using var session = await new ReportDatabase(new Connections(fixture)).OpenAsync(false, ct);
        var db = new CountingSession(session);
        async Task<JsonObject> Read(Func<ReportQuery, string> scope, long? domainFilter = null, long? serverFilter = null)
        {
            var sql = new ReportQuery();
            db.Statements.Clear();
            return await JournalPage.ReadAsync(db, sql, scope(sql), new JsonObject(),
                ["id", "event_id", "time_created_utc", "channel", "subject_user_name", "target_user_name"],
                new Dictionary<string, string>
                {
                    ["time_from"] = day.AddHours(11).ToString("O", CultureInfo.InvariantCulture),
                    ["time_to"] = day.AddHours(12).ToString("O", CultureInfo.InvariantCulture),
                },
                new JournalOptions(true, null, null, "all", "", "", domainFilter)
                    { ServerId = serverFilter, SourceIp = "192.0.2.55", PageOnly = true, Part = JournalPart.Rows },
                30, day.AddDays(-13), ct);
        }

        // 5156 exists only in closed domain 2: domain 1 reader must not enable the 5156 branch.
        var closedDomain = await Read(sql => " where event.domain_id=" + sql.Parameter(1L));
        Assert.Empty(closedDomain.Array("items"));
        Assert.Equal(0L, closedDomain["filtered_count"]!.GetValue<long>());
        Assert.Equal(0L, closedDomain["journal_event_count"]!.GetValue<long>());
        Assert.Equal(0L, closedDomain["journal_counts"]!["all"]!.GetValue<long>());
        Assert.DoesNotContain(db.Statements, s => s.Sql.Contains("short_events", StringComparison.Ordinal)
            && s.Sql.Contains("h.event_kind=5156", StringComparison.Ordinal));
        Assert.DoesNotContain(db.Statements, s => s.Sql.Contains("array(select id from domains)", StringComparison.Ordinal));

        // Unrestricted reader filtering by domain 1 must also skip 5156 when only domain 2 has it.
        var filteredDomain = await Read(_ => "", domainFilter: 1L);
        Assert.Empty(filteredDomain.Array("items"));
        Assert.Equal(0L, filteredDomain["filtered_count"]!.GetValue<long>());
        Assert.DoesNotContain(db.Statements, s => s.Sql.Contains("short_events", StringComparison.Ordinal)
            && s.Sql.Contains("h.event_kind=5156", StringComparison.Ordinal));

        // Add a 5156 event on closed server 900003 in domain 1: server-900001 reader still sees no 5156.
        await using (var seed = await fixture.Pg.OpenAsync(ct))
            await PostCollectionPostgres.Sql(seed, """
                insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
                values (5103,((current_date-1)::timestamp at time zone 'UTC')+interval '11 hours 2 minutes',
                    5156,1,null,null,null,'dc03.example.test',
                    '{"$server_id":900003,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}',
                    '{}','{"SourceAddress":"192.0.2.55"}');
                """, ct);

        var closedServer = await Read(sql => " where event.server_id=" + sql.Parameter(900001L));
        Assert.Empty(closedServer.Array("items"));
        Assert.Equal(0L, closedServer["filtered_count"]!.GetValue<long>());
        Assert.Equal(0L, closedServer["journal_event_count"]!.GetValue<long>());
        Assert.DoesNotContain(db.Statements, s => s.Sql.Contains("short_events", StringComparison.Ordinal)
            && s.Sql.Contains("h.event_kind=5156", StringComparison.Ordinal));

        // Add a 5156 event on server 900001 in domain 1.
        await using (var seed = await fixture.Pg.OpenAsync(ct))
            await PostCollectionPostgres.Sql(seed, """
                insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
                values (5101,((current_date-1)::timestamp at time zone 'UTC')+interval '11 hours 3 minutes',
                    5156,1,null,null,null,'dc01.example.test',
                    '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}',
                    '{}','{"SourceAddress":"192.0.2.55"}');
                """, ct);

        // Domain 1 reader finds domain 1's 5156 events, and the candidate names only domain 1.
        var domainOne = await Read(sql => " where event.domain_id=" + sql.Parameter(1L));
        Assert.Equal(new long[] { 5101, 5103 }, domainOne.Array("items").Select(r => r!["id"]!.GetValue<long>()));
        var domainPage = db.Statements.First(s => s.Sql.Contains("short_events", StringComparison.Ordinal));
        Assert.DoesNotContain("array(select id from domains)", domainPage.Sql, StringComparison.Ordinal);
        var domainMatch = Regex.Match(domainPage.Sql, @"h\.event_kind=5156 and h\.domain_id=any\(@p(\d+)\)");
        Assert.True(domainMatch.Success);
        Assert.Equal(new long[] { 1 }, domainPage.Values[int.Parse(domainMatch.Groups[1].Value, CultureInfo.InvariantCulture)] as long[]);

        // Server 900001 reader finds only 5101, and the candidate limits both domain and server.
        var serverOne = await Read(sql => " where event.server_id=" + sql.Parameter(900001L));
        Assert.Equal(5101L, Assert.Single(serverOne.Array("items"))!["id"]!.GetValue<long>());
        var serverPage = db.Statements.First(s => s.Sql.Contains("short_events", StringComparison.Ordinal));
        var serverMatch = Regex.Match(serverPage.Sql,
            @"h\.event_kind=5156 and h\.domain_id=any\(@p(\d+)\) and \(h\.method->>'\$server_id'\)::bigint=any\(@p(\d+)\)");
        Assert.True(serverMatch.Success);
        Assert.Equal(new long[] { 1 }, serverPage.Values[int.Parse(serverMatch.Groups[1].Value, CultureInfo.InvariantCulture)] as long[]);
        Assert.Equal(new long[] { 900001 }, serverPage.Values[int.Parse(serverMatch.Groups[2].Value, CultureInfo.InvariantCulture)] as long[]);

        // Unrestricted reader finds 5156 events in both domains.
        var unrestricted = await Read(_ => "");
        Assert.Equal(new long[] { 5101, 5103, 5102 }, unrestricted.Array("items").Select(r => r!["id"]!.GetValue<long>()));
        Assert.Contains(db.Statements, s => s.Sql.Contains("short_events", StringComparison.Ordinal)
            && s.Sql.Contains("h.domain_id=any(array(select id from domains))", StringComparison.Ordinal));
    }
}
