using Npgsql;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Server.Storage.Lifecycle;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Reporting;
using Sli.Server.Tests.Semantic;
using Sli.Server.Tests.Storage;
using Xunit;
using HomeDecisionSql = Sli.Server.Domains.HomeDecisionSql;

namespace Sli.Server.Tests.Problems;

public sealed class ProblemAutoClosePostgresTests
{
    [Fact]
    public async Task Upgrade_closes_1200_in_batches_and_refreshes_queue_and_home()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 570);
        var migration = MigrationDirectory.Read(571).Single(row => row.Version == 571).Path;
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await ProblemQueuePagingTests.SeedPopulation(db, ct);
        await PostCollectionPostgres.Sql(db, """
            update findings set last_seen_utc=(now()-interval '15 days')::text where id in (1,208,209,213,214);
            update findings set target='autoclose-object-'||id where id in (1,4,208,209);
            update findings set last_seen_utc=null,updated_at=now()-interval '15 days' where id=4;
            update findings set last_seen_utc=(now()-interval '13 days')::text,updated_at=now()-interval '16 days' where id=2;
            insert into findings(id,fingerprint,rule_code,title,status,severity,last_seen_utc)
            select n,'autoclose-fixture-'||n,'synthetic-rule','Synthetic problem','new','high',(now()-interval '15 days')::text
            from generate_series(1001,2196) n;
            insert into platform_settings(key,value,updated_by) values('security.problem_autoclose_days','off','platform-owner');
            """, ct);

        async Task<long> HomeCount()
        {
            await using var query = new NpgsqlCommand(HomeDecisionSql.Groups(true, allDomains: true), db);
            foreach (string key in new[] { "from", "to", "since" })
                query.Parameters.Add(new NpgsqlParameter(key, NpgsqlTypes.NpgsqlDbType.TimestampTz) { Value = DBNull.Value });
            await using var rows = await query.ExecuteReaderAsync(ct);
            Assert.True(await rows.ReadAsync(ct));
            return rows.GetInt64(rows.GetOrdinal("total_problems"));
        }

        long before = await HomeCount();
        var totals = new List<long>();
        await using var worker = new NpgsqlConnection(fixture.Dsn("sli_storage_lifecycle_login"));
        await worker.OpenAsync(ct);
        await PostCollectionPostgres.Sql(worker, "set role adlog_storage_lifecycle_worker", ct);
        await LifecycleRuntime.CloseInactiveProblemsAsync(worker, DateTime.UtcNow, totals.Add, ct);
        Assert.Empty(totals);
        Assert.Equal(before, await HomeCount());
        await PostCollectionPostgres.Sql(db, "delete from platform_settings where key='security.problem_autoclose_days'", ct);
        await LifecycleRuntime.CloseInactiveProblemsAsync(worker, DateTime.UtcNow, totals.Add, ct);
        Assert.Equal(new long[] { 498, 998, 1200 }, totals);
        Assert.Equal(before - 4, await HomeCount());

        Assert.Equal(1200L, await ReadAsync(db, """
            select count(*) from findings_active f
            join problem_queue_rows q using(id)
            join finding_status_history h on h.finding_id=f.id
            where f.status='closed' and q.status='closed' and h.new_status='closed' and h.changed_by='SLI'
              and h.note='problem_autoclose:14' and q.status_reason=h.note and f.status_reason=h.note
              and h.changed_at=f.closed_at::timestamptz and h.changed_at>=now()-interval '1 day'
            """, ct));
        Assert.Equal(new[] { "new", "new", "new" }, Assert.IsType<string[]>(await ReadAsync(db,
            "select array_agg(status order by id) from findings where id in (2,213,214)", ct)));
        Assert.Equal("active", await ReadAsync(db,
            "select old_status from finding_status_history where finding_id=208 and changed_by='SLI'", ct));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.Equal(570, await ReadAsync(db, "select max(version) from schema_migrations", ct));
        Assert.Equal(1201L, await ReadAsync(db, "select count(*) from findings_active where status='closed'", ct));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_new_event_reopens_the_same_problem_and_enters_notification_admission(bool brute)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var seed = await ShortEventAdmissionPostgresTests.SeedAsync(db, ct,
            occurredAt: now.AddMinutes(-10), eventKinds: [4625], nativeAccounts: ["fixture-warmup"]);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, seed, ct);
        await PostCollectionPostgres.Sql(db, """
            update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc';
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                values(gen_random_uuid(),1,1,'telegram',true);
            """, ct);

        await using var runtime = PasswordThresholdPostgresTests.Runtime(fixture);
        await using var semantic = await runtime.OpenAsync(ct);
        var scope = await PasswordThresholdPostgresTests.Scope(semantic, ct);
        var production = new SemanticProduction(runtime, new(true,true,false,true,true,true), SemanticRuntimeSettings.FindingsMode, 16);
        var agent = ShortEventAdmissionPostgresTests.Agent;
        int records = brute ? 21 : 1;
        async Task Publish(int sequence, int first, DateTimeOffset at)
        {
            var events = await ShortEventAdmissionPostgresTests.SeedAsync(db, ct, registered: (agent,agent,900001,1),
                packetId: Guid.NewGuid(), sequence: sequence, firstRecordId: first,
                eventKinds: Enumerable.Repeat(brute ? 4625 : 4768, records).ToArray(),
                nativeTimestamps: Enumerable.Range(0, records).Select(n => PasswordJson.Stamp(at.AddSeconds(n))).ToArray(),
                nativeAccounts: Enumerable.Repeat("fixture-target", records).ToArray(),
                nativeFields: brute ? null : new Dictionary<string, string> { ["Status"] = "0x0", ["PreAuthType"] = "0" });
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, events, ct);
            if (brute)
                Assert.True(await DetectionProducer.RunPasswordThreshold(semantic, scope, PasswordAttacks.Brute, at.AddSeconds(records), ct) > 0);
            else
            {
                await using var tx = await semantic.BeginTransactionAsync(ct);
                var sql = new DetectionSql(semantic, tx);
                var sources = await sql.Rows("select source from public.default_detection_sources()", ct);
                var source = Assert.Single(sources)["source"]!.AsObject();
                Assert.True(await DetectionProducer.RunIdentity(sql, source, at.AddSeconds(records), ct, kerberosLive: true) > 0);
                await tx.CommitAsync(ct);
            }
            var result = await production.ProcessRisk(semantic, ct);
            if (result.Number("failed") > 0) await fixture.AssertNoSqlErrorsAsync(ct);
            Assert.Equal(0, result.Number("failed"));
        }

        await Publish(2, 2, now.AddMinutes(-5));
        long finding = Assert.IsType<long>(await ReadAsync(db, "select id from findings", ct));
        Assert.Equal(1L, await ReadAsync(db, "select count(*) from notification_outbox", ct));
        // Keep verified copies available while simulating the passage of the inactivity window.
        await PostCollectionPostgres.Sql(db, "update findings set last_seen_utc=(now()-interval '15 days')::text", ct);
        await using var lifecycle = new NpgsqlConnection(fixture.Dsn("sli_storage_lifecycle_login"));
        await lifecycle.OpenAsync(ct);
        await PostCollectionPostgres.Sql(lifecycle, "set role adlog_storage_lifecycle_worker", ct);
        await LifecycleRuntime.CloseInactiveProblemsAsync(lifecycle, now.UtcDateTime, _ => { }, ct);
        Assert.Equal("closed", await ReadAsync(db, "select status from findings", ct));

        await Publish(3, records + 2, now.AddMinutes(-1));
        Assert.Equal(finding, await ReadAsync(db, "select id from findings", ct));
        Assert.Equal("repeated", await ReadAsync(db, "select status from findings", ct));
        Assert.Equal(1L, await ReadAsync(db, """
            select count(*) from finding_status_history where old_status='closed' and new_status='repeated'
            """, ct));
        Assert.Equal(2L, await ReadAsync(db, """
            select count(*) from notification_outbox j join semantic_finding_publications p on p.scenario_id=j.object_id
            join findings f on f.id=p.finding_id
            where j.channel='telegram' and j.state='pending' and j.delivery_reason='live'
              and f.closed_at is null and f.status_reason is null
            """, ct));
    }

    private static async Task<object?> ReadAsync(NpgsqlConnection db, string sql, CancellationToken ct)
    {
        await using var read = new NpgsqlCommand(sql, db);
        return await read.ExecuteScalarAsync(ct);
    }
}
