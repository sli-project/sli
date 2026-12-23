using System.Text.Json.Nodes;
using Sli.Server.Problems;
using Sli.Server.Reporting.V2;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Xunit;

namespace Sli.Server.Tests.Reporting;

public sealed partial class ProblemQueuePagingTests
{
    [Fact]
    public async Task SubjectSuppressionChecksCopiesOutsideTheReviewSample()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await SeedPopulation(owner, ct);

        var access = ProblemLifecycleTests.Access("security.queue", fields: ["security", "identity_basic"]);
        var repository = new ProblemRepository(new ReaderConnections(fixture), TimeProvider.System);
        var query = SecurityProblemsReader.Input(Context()) with { QueueList = true, QueueView = "all",
            GroupQueue = false, Population = null, Domains = null, FindingId = 213 };
        async Task<JsonArray> ReadFinding() => (await repository.FindingsAsync(query, access, ct))["items"]!.AsArray();
        Assert.Empty(await ReadFinding());

        await PostCollectionPostgres.Sql(owner, """
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,computer,
                method,outcome,fields,source_sha256,evidence_role)
            select finding_id,n,time_created_utc+interval '1 second',event_kind,domain_id,computer,
                method,outcome,fields,source_sha256,evidence_role
            from finding_event_copies337 cross join generate_series(3,23) n where finding_id=213 and event_id=2;
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,computer,
                method,outcome,fields,source_sha256,evidence_role)
            select finding_id,24,time_created_utc-interval '1 second',event_kind,domain_id,computer,
                method #- '{$principals,SubjectUserSid}',outcome,fields,source_sha256,evidence_role
            from finding_event_copies337 where finding_id=213 and event_id=2;
            """, ct);
        Assert.Equal(213, Assert.Single(await ReadFinding())!["id"]!.GetValue<long>());

        await PostCollectionPostgres.Sql(owner, """
            insert into domains(id,forest_id,fqdn) select 2,forest_id,'other.example.test' from domains where id=1;
            update finding_event_copies337 copy set domain_id=2,method=matching.method
            from finding_event_copies337 matching
            where copy.finding_id=213 and copy.event_id=24 and matching.finding_id=213 and matching.event_id=2;
            """, ct);
        Assert.Equal(213, Assert.Single(await ReadFinding())!["id"]!.GetValue<long>());
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task StoredQueueUpgrades535AndPreservesRenderedRowsAcrossWritesAndRollback()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 535);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await SeedPopulation(owner, ct);
        await PostCollectionPostgres.Sql(owner, """
            update findings set rule_code=kind.rule_code,target='stored-object-'||findings.id
            from (values (1,'semantic.qw.password-brute-force'),(2,'semantic.qw.password-spray'),
                (3,'semantic.qw.audit-disabled'),(4,'semantic.qw.security-log-cleared'),
                (5,'semantic.qw.privileged-group-addition'),(6,'semantic.qw.account-decoy'),
                (7,'semantic.qw.file-decoy'),(8,'semantic.qw.kerberoasting'),(9,'semantic.qw.asrep-roasting'),
                (10,'semantic.qw.file-ransom'),(11,'semantic.qw.agent-tamper'),(12,'semantic.security.dc_scheduled_task_created'),
                (13,'semantic.qw.workstation-local-admin')) kind(id,rule_code)
            where findings.id=kind.id;
            update findings set password_threshold_facts418=jsonb_build_object('version',1,'attempts',1000000,
                'account','synthetic-account','account_count',1,'address_count',100,'addresses',jsonb_build_array('192.0.2.1'),
                'first','2026-11-22T08:00:00Z','last','2026-11-22T08:20:00Z','password_success',false)
            where id=1;
            update finding_event_copies337 set event_kind=case finding_id when 3 then 4719 when 4 then 1102 when 5 then 4728 else 4625 end,
                method=method||'{"$principals":{"TargetUserName":"synthetic-account","IpAddress":"192.0.2.1"}}'
            where finding_id between 2 and 5;
            """, ct);

        var context = Context();
        var access = ProblemLifecycleTests.Access("security.queue", fields: ["security", "identity_basic", "technical", "raw_evidence"]);
        var repository = new ProblemRepository(new ReaderConnections(fixture), TimeProvider.System);
        var query = SecurityProblemsReader.Input(context) with { QueueList = true, QueueView = "all", Limit = 250,
            Population = null, Domains = null };
        var variants = new[] { query, query with { GroupQueue = false }, query with { QueueView = "resolved" },
            query with { Severity = "critical" }, query with { Domains = [1], Status = "new" } };

        async Task<JsonArray> ReadQueue()
        {
            var result = new JsonArray();
            foreach (var variant in variants)
            {
                var raw = await repository.FindingsAsync(variant, access, ct);
                result.Add(new JsonObject {
                    ["items"] = new JsonArray(raw["items"]!.AsArray().OfType<JsonObject>()
                        .Select(row => (JsonNode)ProblemPresentation.Finding(row, access, "en", queue: true)).ToArray()),
                    ["summary"] = new JsonArray(raw["summary"]!.AsArray().OrderBy(row => row!.ToJsonString(), StringComparer.Ordinal)
                        .Select(row => row!.DeepClone()).ToArray())
                });
            }
            return result;
        }

        var before = await ReadQueue();
        Assert.Contains(before[0]!["items"]!.AsArray(), row => row?["queue_attack"]?["event_count"]?.GetValue<long>() == 1_000_000);
        string migration = MigrationDirectory.Read(543).Single(item => item.Version == 543).Path;
        string rollback = Path.ChangeExtension(migration, ".rollback.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.True(JsonNode.DeepEquals(before, await ReadQueue()), "Queue fields changed after backfill.");

        await PostCollectionPostgres.Sql(owner, """
            begin;
            update findings set status='closed',password_threshold_facts418=password_threshold_facts418||'{"attempts":1200000}' where id=1;
            update finding_event_copies337 set event_kind=4624 where finding_id=2;
            delete from finding_event_copies337 where finding_id=5;
            update findings set severity='critical' where id=11;
            commit;
            """, ct);
        var projected = await ReadQueue();
        Assert.NotEqual(before.ToJsonString(), projected.ToJsonString());
        await fixture.Pg.ApplyFileAsync(rollback, null, ct);
        Assert.True(JsonNode.DeepEquals(projected, await ReadQueue()), "Queue fields changed after source writes.");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.True(JsonNode.DeepEquals(projected, await ReadQueue()), "Queue fields changed after reapplying the migration.");
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Audit_repeat_with_postgres_text_timestamps_is_returned_in_utc()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await SeedPopulation(owner, ct);
        await PostCollectionPostgres.Sql(owner, """
            update findings set rule_code='semantic.qw.audit-disabled',
                first_seen_utc='2026-10-10 14:00:00+07',
                last_seen_utc='2026-10-10 14:07:22.249528+07' where id=1
            """, ct);

        var access = ProblemLifecycleTests.Access("security.queue", fields: ["security", "identity_basic", "technical", "raw_evidence"]);
        var repository = new ProblemRepository(new ReaderConnections(fixture), TimeProvider.System);
        var query = SecurityProblemsReader.Input(Context()) with { QueueList = true, QueueView = "all",
            GroupQueue = false, Limit = 250, Population = null, Domains = null };
        foreach (var input in new[] { query, query with { FindingId = 1 } })
        {
            var raw = await repository.FindingsAsync(input, access, ct);
            var stored = Assert.Single(raw["items"]!.AsArray().OfType<JsonObject>(), row => row["id"]!.GetValue<long>() == 1);
            var api = ProblemPresentation.Finding(stored, access, "en", queue: true);
            Assert.Equal("2026-10-10T07:00:00+00:00", api["first_seen_utc"]?.ToString());
            Assert.Equal("2026-10-10T07:07:22.249528+00:00", api["last_seen_utc"]?.ToString());
        }
    }
}
