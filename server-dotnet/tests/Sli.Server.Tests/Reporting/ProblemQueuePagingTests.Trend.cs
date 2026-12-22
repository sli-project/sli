using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Domains;
using Sli.Server.Problems;
using Sli.Server.Reporting.V2;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Xunit;

namespace Sli.Server.Tests.Reporting;

public sealed partial class ProblemQueuePagingTests
{
    [Fact]
    public async Task ActivityBucketsMatchTheScopedQueueAndHighlightNewProblems()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await SeedPopulation(owner, ct);
        await PostCollectionPostgres.Sql(owner, """
            update finding_event_copies337 set time_created_utc='2026-11-26T00:00:00Z';
            update findings set created_at='2026-11-26T00:00:00Z',first_seen_utc='2026-11-26T00:00:00Z',last_seen_utc='2026-11-26T00:00:00Z';
            update findings set rule_code='semantic.qw.password-spray' where id=1;
            update findings set created_at='2026-11-29T01:00:00Z',last_seen_utc='2026-11-29T01:00:00Z' where id=2;
            update findings set status='confirmed',updated_at='2026-11-29T01:10:00Z' where id=3;
            update findings set last_seen_utc='2026-11-29T01:20:00Z' where id=211;
            update findings set last_seen_utc='2026-11-29T02:45:00Z' where id in (1,4);
            update finding_event_copies337 set time_created_utc='2026-11-29T02:45:00Z' where finding_id=4;
            update finding_event_copies337 set time_created_utc='2026-11-29T01:00:00Z' where finding_id in (2,208,210,212,213,214);
            select public.create_failed_logon_partitions535('2026-11-29');
            insert into public.failed_logon_counts(hour,domain_id,server_id,computer,event_kind,source,finding_id,attempts,first_at,last_at,samples)
            select hour,d.id,1,'dc01',4625,'192.0.2.28',1,100,hour+interval '10 minutes',hour+interval '45 minutes','[]'
            from domains d cross join (values ('2026-11-29T00:00:00Z'::timestamptz),('2026-11-29T02:00:00Z'::timestamptz)) h(hour)
            where d.fqdn='example.test';
            """, ct);
        await using var command = new NpgsqlCommand("select id from domains where fqdn='example.test'", owner);
        long domain = Convert.ToInt64(await command.ExecuteScalarAsync(ct));
        string scope = $$"""{"mode":"restricted","clauses":[{"collection_scope_ids":["ad-domain:{{domain}}"]}]}""";
        var access = ProblemLifecycleTests.Access("security.queue", scope, fields: ["security", "identity_basic"]);
        var repository = new ProblemRepository(new ReaderConnections(fixture), TimeProvider.System);
        var end = new DateTimeOffset(2026, 11, 30, 0, 0, 0, TimeSpan.Zero);
        HomeSummaryQuery Request(int days, bool fold = true)
        {
            var window = new HomeWindow(end.AddDays(-days), end);
            return new("v5", null, "UTC", "custom", end, window, window, window, true) { Section = "trend", FoldTrend = fold, Language = "en" };
        }

        string[] severities = ["critical", "high", "medium", "low"];
        var reader = new SecurityProblemsReader(repository, new NoEvidence());
        foreach (bool folded in new[] { false, true })
        {
            var trend = await repository.TrendAsync(Request(1, folded), access, ct);
            Assert.Equal("hour", trend["bucket"]!.ToString());
            var objects = trend["top_objects"]!.AsArray();
            Assert.Equal("synthetic-object", objects[0]!["name"]!.ToString());
            Assert.DoesNotContain(objects, row => row!["name"]!.ToString() == "object-150");
            // The folded line holds every unresolved repeat, also those quiet before the period.
            Assert.Equal(folded ? 148L : 2L, objects[0]!["events"]!.GetValue<long>());
            if (!folded) Assert.Equal(2L, objects[0]!["count"]!.GetValue<long>());
            var buckets = trend["items"]!.AsArray();
            Assert.Equal(24, buckets.Count);
            long Total(JsonNode? row) => severities.Sum(key => row![key]!.GetValue<long>());
            Assert.Equal(new long[] { 1, 1, 2, 0 }, buckets.Take(4).Select(Total));
            Assert.Equal(folded ? 0L : 1L, Total(buckets[1]!["new_by_severity"]));
            Assert.Equal(0L, Total(buckets[0]!["new_by_severity"]));
            Assert.Equal(0L, Total(buckets[2]!["new_by_severity"]));
            Assert.Equal(1L, buckets[0]!["kinds"]!.AsObject().Sum(kind => kind.Value!.GetValue<long>()));

            var filters = new JsonObject { ["queue_view"] = "open",
                ["time_from"] = HomeWindow.Iso(end.AddDays(-1)), ["time_to"] = HomeWindow.Iso(end), ["fold"] = folded ? "true" : "false" };
            var context = Context(filters) with
            { Access = access.Decision, DomainIds = [domain], FieldAccess = fields => access.Fields(fields.ToArray()) };
            var queue = await reader.QueryAsync(context, ct);
            Assert.Equal(queue["series"]!["queue_counts"]!["open"]!.GetValue<long>(), Total(trend["open_by_severity"]));

            for (int hour = 0; hour < 4; hour++)
            {
                filters["activity_from"] = HomeSummaryQuery.Iso(buckets[hour]!["at"]!.GetValue<DateTimeOffset>());
                filters["activity_to"] = HomeSummaryQuery.Iso(buckets[hour + 1]!["at"]!.GetValue<DateTimeOffset>());
                var filtered = await reader.QueryAsync(context, ct);
                Assert.Equal(Total(buckets[hour]), filtered["filtered_count"]!.GetValue<long>());
                var ids = filtered["items"]!.AsArray().Select(row => row!["id"]!.GetValue<long>()).ToArray();
                if (hour is 0 or 2) Assert.Contains(1L, ids);
                else Assert.DoesNotContain(1L, ids);
                if (hour == 1) Assert.Equal(new[] { folded ? 4L : 2L }, ids);
            }
        }
        var restricted = ProblemLifecycleTests.Access("security.queue", scope, fields: ["security"]);
        Assert.Null((await repository.TrendAsync(Request(1), restricted, ct))["top_objects"]);
        var days = await repository.TrendAsync(Request(7, fold: false), access, ct);
        Assert.Equal(5, days["top_objects"]!.AsArray().Count);
        Assert.Equal("synthetic-object", days["top_objects"]![0]!["name"]!.ToString());
        Assert.Equal("day", days["bucket"]!.ToString());
        Assert.Equal(3L, days["items"]![6]!["high"]!.GetValue<long>());
        Assert.Equal(1L, days["items"]![6]!["new_by_severity"]!["high"]!.GetValue<long>());
        var denied = await Assert.ThrowsAsync<ProblemException>(() => repository.TrendAsync(Request(7) with { Domain = domain + 1 }, access, ct));
        Assert.Equal(403, denied.Status);
    }
}
