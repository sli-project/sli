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
    public async Task TrendBucketsCountCreatedFindingsAndCountersFollowTheScopedOpenQueue()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await SeedPopulation(owner, ct);
        await PostCollectionPostgres.Sql(owner, """
            update findings set created_at='2026-10-01T00:00:00Z';
            update findings set created_at='2026-11-23T00:00:00Z'::timestamptz + ((id-1)/2)*interval '1 day' + ((id-1)%2)*interval '1 hour',
                severity=case (id-1)%4 when 0 then 'critical' when 1 then 'high' when 2 then 'medium' else 'low' end,
                rule_code=case when id<=4 then 'semantic.qw.kerberoasting' when id<=7 then 'semantic.qw.asrep-roasting'
                    when id<=9 then 'semantic.qw.security-log-cleared' when id<=11 then 'semantic.qw.audit-disabled'
                    when id<=13 then 'semantic.qw.disabled-account-logon' else 'semantic.qw.account-decoy' end
            where id between 1 and 14;
            update findings set created_at='2026-11-29T00:05:00Z' where id in (210,211,213,214);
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

        var trend = await repository.TrendAsync(Request(7), access, ct);
        Assert.Equal("day", trend["bucket"]!.ToString());
        var buckets = trend["items"]!.AsArray();
        Assert.Equal(7, buckets.Count);
        string[] severities = ["critical", "high", "medium", "low"];
        Assert.Equal(14, buckets.Sum(row => severities.Sum(key => row![key]!.GetValue<long>())));
        Assert.Equal(new long[] { 1, 1, 0, 0 }, severities.Select(key => buckets[0]![key]!.GetValue<long>()));
        Assert.Equal(new long[] { 0, 0, 1, 1 }, severities.Select(key => buckets[1]![key]!.GetValue<long>()));
        var kinds = trend["kinds"]!.AsArray();
        Assert.Equal(6, kinds.Count);
        Assert.Equal("Other", kinds[^1]!["label"]!.ToString());
        Assert.Equal(14, buckets.Sum(row => row!["kinds"]!.AsObject().Sum(kind => kind.Value!.GetValue<long>())));

        var hours = await repository.TrendAsync(Request(1, fold: false), access, ct);
        Assert.Equal("hour", hours["bucket"]!.ToString());
        Assert.Equal(24, hours["items"]!.AsArray().Count);
        Assert.Equal(1, hours["items"]![0]!["critical"]!.GetValue<long>());
        Assert.Equal(1, hours["items"]![1]!["critical"]!.GetValue<long>());
        var reader = new SecurityProblemsReader(repository, new NoEvidence());
        foreach (bool folded in new[] { true, false })
        {
            var context = Context(new() { ["queue_view"] = "open", ["fold"] = folded ? "true" : "false" }) with
            { Access = access.Decision, DomainIds = [domain], FieldAccess = fields => access.Fields(fields.ToArray()) };
            var queue = await reader.QueryAsync(context, ct);
            var actual = (folded ? trend : hours)["open_by_severity"]!.AsObject().Sum(row => row.Value!.GetValue<long>());
            Assert.Equal(queue["series"]!["queue_counts"]!["open"]!.GetValue<long>(), actual);
        }
        var denied = await Assert.ThrowsAsync<ProblemException>(() => repository.TrendAsync(Request(7) with { Domain = domain + 1 }, access, ct));
        Assert.Equal(403, denied.Status);
    }
}
