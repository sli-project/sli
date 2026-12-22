using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Domains;
using Sli.Server.Problems;
using Sli.Server.Reporting.V2;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Xunit;

namespace Sli.Server.Tests.Reporting;

// The period limits resolved problems only: nobody has closed the others, so they are always in the queue.
public sealed partial class ProblemQueuePagingTests
{
    [Fact]
    public async Task Period1_OldOpenCriticalProblemStaysInTheListAndCounters()
    {
        await using var queue = await OldProblems.Start();
        foreach (bool fold in new[] { false, true })
        {
            foreach (string view in new[] { "open", "current" })
            {
                var page = await queue.Read(view, fold);
                Assert.Contains(150L, Ids(page));
                Assert.Equal(Ids(page).Length, page["filtered_count"]!.GetValue<long>());
                Assert.Equal(Ids(page).Length, Count(page, view));
            }
            var open = await queue.Read("open", fold);
            var trend = await queue.Trend(fold);
            Assert.Equal(Severity(open, "critical"), trend["open_by_severity"]!["critical"]!.GetValue<long>());
            Assert.Equal(1, Severity(open, "critical"));
            Assert.Equal(Severity(open, "high"), trend["open_by_severity"]!["high"]!.GetValue<long>());
        }
    }

    [Fact]
    public async Task Period2_OldProblemsInWorkDeferredAndWithExpiredRiskStayInTheQueue()
    {
        await using var queue = await OldProblems.Start();
        // 153 is stored as closed: only its expired accepted risk opens it again.
        Assert.Equal("closed", Assert.Single(await Rows(queue.Owner, "select status from findings where id=153"))["status"]!.ToString());
        async Task Check()
        {
            foreach (bool fold in new[] { false, true })
            {
                foreach (var (view, id) in new[] { ("active", 151L), ("deferred", 152L), ("open", 153L), ("current", 151L), ("current", 153L) })
                {
                    var page = await queue.Read(view, fold);
                    Assert.Contains(id, Ids(page));
                    Assert.Equal(Ids(page).Length, Count(page, view));
                }
                var all = await queue.Read("all", fold);
                foreach (long id in new[] { 150L, 151, 152, 153 }) Assert.Contains(id, Ids(all));
                Assert.DoesNotContain(153L, Ids(await queue.Read("resolved", fold)));
            }
        }
        await Check();
        await queue.ReadWithoutStoredRows();
        await Check();
    }

    [Fact]
    public async Task Period3_ResolvedProblemsStillFollowThePeriod()
    {
        await using var queue = await OldProblems.Start();
        foreach (bool fold in new[] { false, true })
            foreach (string view in new[] { "resolved", "all" })
            {
                var day = await queue.Read(view, fold);
                var month = await queue.Read(view, fold, days: 30);
                Assert.DoesNotContain(154L, Ids(day));
                Assert.Contains(154L, Ids(month));
                // 212 was closed with activity today, so both periods hold it.
                Assert.Contains(212L, Ids(day));
                Assert.Equal(Count(day, "resolved") + 1, Count(month, "resolved"));
            }
    }

    [Fact]
    public async Task Period4_ChartColumnsAndTopObjectsShowOnlyActivityOfThePeriod()
    {
        await using var queue = await OldProblems.Start();
        foreach (bool fold in new[] { false, true })
        {
            var day = await queue.Trend(fold);
            Assert.Equal(1, day["open_by_severity"]!["critical"]!.GetValue<long>());
            Assert.Equal(0, day["items"]!.AsArray().Sum(column => column!["critical"]!.GetValue<long>()));
            var objects = day["top_objects"]!.AsArray().Select(row => row!["name"]!.ToString()).ToArray();
            Assert.Contains("synthetic-object", objects);
            Assert.DoesNotContain("a-quiet-object", objects);
            var month = await queue.Trend(fold, days: 30);
            Assert.Equal(1, month["items"]!.AsArray().Sum(column => column!["critical"]!.GetValue<long>()));
            Assert.Contains("a-quiet-object", month["top_objects"]!.AsArray().Select(row => row!["name"]!.ToString()));
        }
    }

    [Fact]
    public async Task Period4_FoldedPasswordLineCountsOnlyTheAttemptsOfItsMembersActiveInThePeriod()
    {
        await using var queue = await OldProblems.Start();
        // The object of a password problem is its source address, shown to a reader of technical fields.
        queue.Fields = ["security", "identity_basic", "technical"];
        // Two guessing problems from one address are one line. 160 failed today, 161 has been quiet for weeks.
        await PostCollectionPostgres.Sql(queue.Owner, """
            update findings set status='closed' where id not in (160,161);
            update finding_event_copies337 set event_kind=4625,
                method=jsonb_set(method,'{$principals,IpAddress}','"198.51.100.8"') where finding_id in (160,161);
            update finding_event_copies337 set time_created_utc=now()-interval '20 days' where finding_id=161;
            update findings set rule_code='semantic.qw.password-brute-force',target='password-object',
                password_threshold_facts418=jsonb_build_object('version',1,'account','fixture-account-'||id,'account_count',1,
                    'attempts',case id when 160 then 21 else 400 end,'addresses',jsonb_build_array('198.51.100.8'),
                    'address_count',1,'password_success',false),
                last_seen_utc=(now()-case id when 160 then interval '1 hour' else interval '20 days' end)::text
                where id in (160,161);
            """, TestContext.Current.CancellationToken);
        var line = Assert.Single((await queue.Read("open", true))["items"]!.AsArray(), row => row!["id"]!.GetValue<long>() == 160);
        Assert.Equal(421, line!["queue_attack"]!["event_count"]!.GetValue<long>());
        foreach (bool stored in new[] { true, false })
        {
            if (!stored) await queue.ReadWithoutStoredRows();
            foreach (bool fold in new[] { false, true })
                foreach (var (days, events) in new[] { (1, 21L), (30, 421L) })
                {
                    var target = Assert.Single((await queue.Trend(fold, days))["top_objects"]!.AsArray(),
                        row => row!["name"]!.ToString() == "198.51.100.8");
                    Assert.Equal(events, target!["events"]!.GetValue<long>());
                }
        }
    }

    [Fact]
    public async Task Period5_OldProblemsOutsideRightsOrSuppressedStayHiddenAndUncounted()
    {
        await using var queue = await OldProblems.Start();
        queue.Fields = ["security", "identity_basic", "technical"];
        int[] hidden = [155, 211, 213];
        string[] kinds = ["title", "actor", "target", "source"];
        var secrets = hidden.SelectMany(id => kinds.Select(kind => $"hidden-{kind}-{id}")).ToArray();
        await PostCollectionPostgres.Sql(queue.Owner, """
            update findings set title='hidden-title-'||id,actor='hidden-actor-'||id,target='hidden-target-'||id,
                source='hidden-source-'||id where id in (155,211,213);
            """, TestContext.Current.CancellationToken);
        foreach (bool fold in new[] { false, true })
        {
            // Everything the restricted reader receives: rows with their nested fields, counters, the chart,
            // the top objects and the content of the cursor.
            var responses = new List<string>();
            foreach (string view in new[] { "all", "current", "open" })
                responses.Add((await queue.Read(view, fold)).ToJsonString());
            var first = await queue.Read("open", fold, limit: 2);
            responses.Add(first.ToJsonString());
            responses.Add(DecodeCursor(first["next_cursor"]!.ToString()));
            var trend = await queue.Trend(fold);
            Assert.NotEmpty(trend["top_objects"]!.AsArray());
            responses.Add(trend.ToJsonString());
            foreach (string response in responses)
                foreach (string secret in secrets) Assert.DoesNotContain(secret, response);
            // The same values do reach a reader who may see these problems.
            string visible = (await queue.Read("open", fold, allDomains: true, suppressed: true)).ToJsonString();
            // A row of this rule shows the actor and the target; its title comes from the rule, its source is not sent.
            foreach (int id in hidden)
            {
                Assert.Contains($"hidden-actor-{id}", visible);
                Assert.Contains($"hidden-target-{id}", visible);
            }

            var scoped = await queue.Read("open", fold);
            foreach (long id in new[] { 155L, 211, 213 }) Assert.DoesNotContain(id, Ids(scoped));
            Assert.Equal(1, Severity(scoped, "critical"));
            Assert.Equal(Ids(scoped).Length, Count(scoped, "open"));
            Assert.Equal(1, (await queue.Trend(fold))["open_by_severity"]!["critical"]!.GetValue<long>());

            // The same old rows are there for a reader who holds every domain.
            var all = await queue.Read("open", fold, allDomains: true);
            foreach (long id in new[] { 150L, 155, 211 }) Assert.Contains(id, Ids(all));
            Assert.DoesNotContain(213L, Ids(all));
            Assert.Equal(3, Severity(all, "critical"));
            Assert.Contains(213L, Ids(await queue.Read("open", fold, allDomains: true, suppressed: true)));
        }
    }

    [Fact]
    public async Task Period6_PagingOverOldAndFreshOpenProblemsKeepsOrderWithoutLossOrDoubles()
    {
        await using var queue = await OldProblems.Start();
        await PostCollectionPostgres.Sql(queue.Owner, """
            -- 153 stays open whatever its status says: its accepted risk has expired.
            update findings set status='closed' where id not in (150,153,156,157,158,159,160,161);
            update findings set last_seen_utc=(now()-interval '15 days')::text where id=153;
            update findings set severity='critical' where id=157;
            update findings set severity='medium' where id in (159,160);
            update findings set last_seen_utc=(now()-interval '20 days')::text where id=161;
            update findings set last_seen_utc=(now()-interval '10 days')::text where id in (156,159);
            update findings set last_seen_utc=(now()-interval '1 hour')::text where id in (157,158,160);
            """, TestContext.Current.CancellationToken);
        long[] expected = [157, 150, 158, 156, 153, 161, 160, 159];
        foreach (bool fold in new[] { false, true })
        {
            var loaded = new List<long>();
            string? cursor = null;
            // Eight rows by two need four pages.
            for (int page = 0; page < 5; page++)
            {
                var body = await queue.Read("open", fold, limit: 2, cursor: cursor);
                loaded.AddRange(Ids(body));
                Assert.Equal(expected.Length, body["filtered_count"]!.GetValue<long>());
                cursor = body["next_cursor"]?.ToString();
                if (cursor is null) break;
            }
            Assert.Null(cursor);
            Assert.Equal(expected, loaded);
        }
    }

    [Fact]
    public async Task Period7_StoredRowsAndFallbackReadTheSameOldProblems()
    {
        await using var queue = await OldProblems.Start();
        async Task<List<string>> Snapshot()
        {
            var result = new List<string>();
            foreach (bool fold in new[] { false, true })
            {
                foreach (string view in new[] { "all", "current", "open", "active", "deferred", "resolved" })
                {
                    var page = await queue.Read(view, fold);
                    result.Add($"{fold} {view}: {string.Join(",", Ids(page))} {page["series"]!["queue_counts"]!.ToJsonString()}");
                }
                var trend = await queue.Trend(fold);
                result.Add($"{fold} trend: {trend["open_by_severity"]!.ToJsonString()} {trend["top_objects"]!.ToJsonString()}");
            }
            var deferred = Ids(await queue.Read("deferred", true));
            var open = Ids(await queue.Read("open", true));
            Assert.Contains(152L, deferred);
            Assert.Contains(153L, open);
            return result;
        }
        var stored = await Snapshot();
        await queue.ReadWithoutStoredRows();
        Assert.Equal(stored, await Snapshot());
    }

    private static long[] Ids(JsonObject page) => page["items"]!.AsArray().Select(row => row!["id"]!.GetValue<long>()).ToArray();
    private static long Count(JsonObject page, string view) => page["series"]!["queue_counts"]![view]!.GetValue<long>();
    private static long Severity(JsonObject page, string severity) =>
        page["items"]!.AsArray().LongCount(row => row!["severity"]!.ToString() == severity);

    private static string DecodeCursor(string cursor)
    {
        string base64 = cursor.Replace('-', '+').Replace('_', '/');
        return System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(base64.PadRight((base64.Length + 3) / 4 * 4, '=')));
    }

    // The usual population of the queue with several problems whose last activity was ten days ago.
    private sealed class OldProblems : IAsyncDisposable
    {
        private readonly SqlPostgresFixture fixture;
        private readonly ProblemRepository repository;
        private long domain;
        internal NpgsqlConnection Owner { get; }
        internal string[] Fields { get; set; } = ["security", "identity_basic"];

        private OldProblems(SqlPostgresFixture fixture, NpgsqlConnection owner)
        {
            this.fixture = fixture;
            Owner = owner;
            repository = new ProblemRepository(new ReaderConnections(fixture), TimeProvider.System);
        }

        internal static async Task<OldProblems> Start()
        {
            var ct = TestContext.Current.CancellationToken;
            var fixture = new SqlPostgresFixture();
            await fixture.StartAsync(ct);
            var queue = new OldProblems(fixture, await fixture.Pg.OpenAsync(ct));
            await SeedPopulation(queue.Owner, ct);
            // 150 open critical, 151 in work, 152 deferred, 153 closed with an expired accepted risk, 154 closed,
            // 155 in another domain, 211 without a domain witness, 213 suppressed.
            await PostCollectionPostgres.Sql(queue.Owner, """
                insert into domains(forest_id,fqdn) select forest_id,'other.example.test' from domains where fqdn='example.test';
                update findings set created_at=now()-interval '11 days',first_seen_utc=(now()-interval '11 days')::text,
                    last_seen_utc=(now()-interval '10 days')::text where id in (150,151,152,153,154,155,211,213);
                update finding_event_copies337 set time_created_utc=now()-interval '10 days'
                    where finding_id in (150,151,152,153,154,155,213);
                update finding_event_copies337 set domain_id=(select id from domains where fqdn='other.example.test')
                    where finding_id=155;
                update findings set severity='critical' where id in (150,155,211,213);
                update findings set target='a-quiet-object' where id=150;
                update findings set status='active' where id=151;
                update findings set status='closed' where id in (153,154);
                insert into finding_queue_deferrals(finding_id,until_at) values (152,now()+interval '1 day');
                insert into semantic_suppressions(semantic_type,scope_kind,scope_value,kind,finding_id,reason,responsible_user_id,
                    created_at,expires_at,created_by)
                select 'synthetic-rule','finding','153','risk_acceptance',153,'Synthetic accepted risk',id,
                    now()-interval '2 days',now()-interval '1 day','synthetic-user' from auth_users where username='platform-owner';
                """, ct);
            queue.domain = Assert.Single(await Rows(queue.Owner, "select id from domains where fqdn='example.test'"))["id"]!.GetValue<long>();
            return queue;
        }

        private ProblemAccess Access(bool allDomains) => ProblemLifecycleTests.Access("security.queue",
            allDomains ? """{"kind":"all"}""" : $$"""{"kind":"domain","ids":[{{domain}}]}""", fields: Fields);

        internal Task<JsonObject> Read(string view, bool fold, int days = 1, bool allDomains = false, bool suppressed = false,
            int limit = 250, string? cursor = null)
        {
            var now = DateTimeOffset.UtcNow;
            var access = Access(allDomains);
            var parameters = new JsonObject { ["queue_view"] = view, ["fold"] = fold ? "true" : "false",
                ["time_from"] = HomeWindow.Iso(now.AddDays(-days)), ["time_to"] = HomeWindow.Iso(now) };
            if (suppressed) parameters["show_suppressed"] = "true";
            var context = Context(parameters) with { Access = access.Decision, DomainIds = allDomains ? null : [domain],
                FieldAccess = fields => access.Fields(fields.ToArray()) };
            // A cursor is bound to the parameters, so the pages of one walk must share the period.
            if (cursor is not null) context = walk! with { Paging = walk!.Paging with { Cursor = cursor } };
            else { context = context with { Paging = context.Paging with { Limit = limit } }; walk = context; }
            return new SecurityProblemsReader(repository, new NoEvidence()).QueryAsync(context, TestContext.Current.CancellationToken);
        }
        private ReportQueryContext? walk;

        internal Task<JsonObject> Trend(bool fold, int days = 1)
        {
            var now = DateTimeOffset.UtcNow;
            var window = new HomeWindow(now.AddDays(-days), now);
            return repository.TrendAsync(new HomeSummaryQuery("v5", null, "UTC", "custom", now, window, window, window, true)
                { Section = "trend", FoldTrend = fold, Language = "en" }, Access(false), TestContext.Current.CancellationToken);
        }

        // Without this view the reader takes the path that does not use the stored rows.
        internal Task ReadWithoutStoredRows() => PostCollectionPostgres.Sql(Owner,
            "alter view public.problem_queue_visible543 rename to problem_queue_visible543_hidden", TestContext.Current.CancellationToken);

        public async ValueTask DisposeAsync()
        {
            await Owner.DisposeAsync();
            await fixture.DisposeAsync();
        }
    }
}
