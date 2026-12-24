using System.Text.Json.Nodes;
using Sli.Server.Auth;
using Sli.Server.Problems;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Xunit;

namespace Sli.Server.Tests.Reporting;

public sealed partial class ProblemQueuePagingTests
{
    [Fact]
    public async Task CohortDecisionUpdates405FindingsAtomicallyAndRollsBackOnMixedStateOrUnauthorizedMember()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await SeedPopulation(owner, ct);

        long domain = Assert.Single(await Rows(owner, "select id from domains where fqdn='example.test'"))["id"]!.GetValue<long>();
        long user = Assert.Single(await Rows(owner, "select id from auth_users where username='platform-owner'"))["id"]!.GetValue<long>();
        var cohortIds = Enumerable.Range(10_001, 405).Select(i => (long)i).ToArray();
        await SeedFindings(owner, ct, 10001, 10405);
        await PostCollectionPostgres.Sql(owner, """
            update findings set rule_code='semantic.qw.task-changed', title='Scheduled task changed', status='new',
                   severity='medium', target='task-' || id, source='dc01.example.test'
            where id between 10001 and 10405;
            update finding_event_copies337 set event_kind=4702 where finding_id between 10001 and 10405;
            """, ct);

        var repository = new ProblemRepository(new ReaderConnections(fixture), TimeProvider.System);
        var access = ProblemLifecycleTests.Access("security.queue",
            scope: $$"""{"kind":"domain","ids":[{{domain}}]}""", fields: ["security"]);
        var principal = new Principal("session", user, "admin", "platform-owner");
        QueueDecision Parse(string json) => QueueDecision.Parse(JsonNode.Parse(json)!.AsObject(), DateTimeOffset.UtcNow);
        string memberJson = "[" + string.Join(',', cohortIds) + "]";

        // Mixed state: mark one member closed -> must fail 409 cohort_changed and change 0 rows.
        await PostCollectionPostgres.Sql(owner, "update findings set status='closed' where id=10405", ct);
        var mixed = await Assert.ThrowsAsync<ProblemException>(() => repository.QueueDecisionAsync(
            Parse($$"""{"ids":[10001],"cohort_groups":{"10001":{{memberJson}}},"state":"active"}"""), access, principal, ct));
        Assert.Equal(409, mixed.Status);
        Assert.Equal("cohort_changed", mixed.Code);
        Assert.Equal(404L, Assert.Single(await Rows(owner, "select count(*)::bigint as c from findings where id between 10001 and 10405 and status='new'"))["c"]!.GetValue<long>());

        // Unauthorized/missing member -> must fail 404 not_found and change 0 rows.
        var missing = await Assert.ThrowsAsync<ProblemException>(() => repository.QueueDecisionAsync(
            Parse("""{"ids":[10001],"cohort_groups":{"10001":[10001,999999]},"state":"active"}"""), access, principal, ct));
        Assert.Equal(404, missing.Status);
        Assert.Equal(404L, Assert.Single(await Rows(owner, "select count(*)::bigint as c from findings where id between 10001 and 10405 and status='new'"))["c"]!.GetValue<long>());

        // Homogeneous 405-member cohort -> updates all 405 atomically in one call (no identity_basic needed for state change).
        await PostCollectionPostgres.Sql(owner, "update findings set status='new' where id=10405", ct);
        var applied = await repository.QueueDecisionAsync(
            Parse($$"""{"ids":[10001],"cohort_groups":{"10001":{{memberJson}}},"state":"active"}"""), access, principal, ct);
        Assert.Equal(405, applied["changed"]!.GetValue<int>());
        Assert.Equal(405L, Assert.Single(await Rows(owner, "select count(*)::bigint as c from findings where id between 10001 and 10405 and status='active'"))["c"]!.GetValue<long>());

        // Reject duplicate representative in both maps and >MaxExpandedIds.
        Assert.Throws<ProblemException>(() => Parse("""{"ids":[1],"password_guess_groups":{"1":[1,2]},"cohort_groups":{"1":[1,2]},"state":"active"}"""));
        string tooMany = "[" + string.Join(',', Enumerable.Range(1, QueueDecision.MaxExpandedIds + 1)) + "]";
        Assert.Throws<ProblemException>(() => Parse($$"""{"ids":[1],"cohort_groups":{"1":{{tooMany}}},"state":"active"}"""));
    }

    [Fact]
    public async Task QueueDecisionEndpointRejectsMissingInvestigationsManageCapability()
    {
        var ct = TestContext.Current.CancellationToken;
        var facts = ProblemEndpointTests.Facts(allowed: false);
        await using var host = await ProblemEndpointTests.Fixture.Start(allowed: false, facts: facts);
        var (status, json) = await host.Send("POST", "/api/findings/queue-decisions",
            """{"ids":[10001],"cohort_groups":{"10001":[10001,10002]},"state":"active"}""");
        Assert.Equal(403, status);
        Assert.Equal("investigations.manage", json["required_capability"]!.ToString());
        Assert.Equal(0, host.Repo.Calls);
    }
}
