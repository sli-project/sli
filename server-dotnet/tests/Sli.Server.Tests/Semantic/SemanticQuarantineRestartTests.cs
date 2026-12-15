using System.Diagnostics;
using Npgsql;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

[Collection("Semantic producer environment")]
public sealed class SemanticQuarantineRestartTests(ITestOutputHelper output)
{
    private static async Task Seed(NpgsqlConnection owner, int count, CancellationToken ct, long offset = 10_000_000)
    {
        // Expired sources take the audited source_deleted path. A successful replay
        // with retained source data would leave the original job quarantined.
        await using var seed = new NpgsqlCommand("""
            insert into semantic_processing_outbox(job_id,source_event_id,job_kind,semantic_contract_version,
                processor_id,processor_version,idempotency_key,source_id,domain_id,partition_key,occurred_at_utc,
                source_identity_json,status,last_error_code,last_error_detail,attempt_count)
            select gen_random_uuid(),id,'normalize_event',1,'semantic-shadow','1.4+identity-1.0',
                sha256(convert_to('restart-'||id,'UTF8')),src,1,src||':Security',at_utc,
                jsonb_build_object('id',id,'server_id',src,'domain_id',1,'log_source_id',src,'event_id',4625,
                    'time_created_utc',at_utc,'migrated_at',at_utc,'normalized_hash',repeat('a',64),'channel','Security'),
                'quarantined','semantic_processing_failed','{"code":"semantic_processing_failed","step":"source_read","sql_state":null}',5
            from (select $2::bigint+n as id,10+n%5 as src,now()-interval '30 days' as at_utc
                  from generate_series(1,$1) n) seed
            """, owner);
        seed.Parameters.AddWithValue(count);
        seed.Parameters.AddWithValue(offset);
        await seed.ExecuteNonQueryAsync(ct);
    }

    private static readonly TimeSpan FreshDeadline = TimeSpan.FromMinutes(2);

    [Fact]
    public async Task Mixed_page_keeps_a_conflicting_source_and_restart_recognizes_all_receipts()
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var sources = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, [sources[0]], ct);
        await Seed(owner, 3, ct, sources[0].EventId - 1);
        await using var runtime = PasswordProducerRuntime.Create(
            n => n == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        SemanticProduction Start() => new(runtime, SemanticRuntimeSettings.Read(Environment.GetEnvironmentVariable),
            SemanticRuntimeSettings.FindingsMode, 128);
        var page = await Start().ReplayFixedQuarantineAsync(ct);
        Assert.Equal(2, page.Number("closed"));
        Assert.Equal(1, page.Number("failed"));
        Assert.Equal(0, page.Number("retryable_failed"));
        Assert.Equal(3, (await Start().ReplayFixedQuarantineAsync(ct)).Number("already_resolved"));
        await using var check = new NpgsqlCommand("""
            select count(*)=3 and count(*) filter (where j.source_event_id=$1 and j.status='quarantined'
                and a.details->>'reason'='source_integrity_failed')=1
            from semantic_processing_outbox j join semantic_control_audit a on a.target=j.job_id::text
            where a.action='semantic_quarantine_resolution'
            """, owner);
        check.Parameters.AddWithValue(sources[0].EventId);
        Assert.Equal(true, await check.ExecuteScalarAsync(ct));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact(Explicit = true)]
    public async Task Measure_replay_pages_against_the_fresh_deadline()
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await Seed(owner, 50_000, ct);
        await using var runtime = PasswordProducerRuntime.Create(
            n => n == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(Environment.GetEnvironmentVariable),
            SemanticRuntimeSettings.FindingsMode, 128);
        await production.AutomaticReplay.PollFixedAsync(32, true, ct); // Warm up the reader and JIT.
        foreach (int size in new[] { 32, 128, 512 })
        {
            var watch = Stopwatch.StartNew();
            var page = await production.AutomaticReplay.PollFixedAsync(size, true, ct);
            watch.Stop();
            Assert.Equal(size, page.Number("closed"));
            output.WriteLine($"{size} jobs in {watch.Elapsed.TotalSeconds:F3} s, {size / watch.Elapsed.TotalSeconds:F1} rows/s");
            Assert.True(watch.Elapsed < FreshDeadline);
        }
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public Task Fresh_security_packet_is_normalized_while_first_recovery_page_is_pending() =>
        Drain(2 * SemanticQuarantineReplay.PageSize + 1);

    [Fact(Explicit = true)]
    public Task Drain_fifty_thousand_jobs_while_fresh_security_events_arrive() => Drain(50_000);

    private async Task Drain(int backlog)
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var ingest = await AdDcImportPerformanceTests.VolumeIngest.CreateAsync(fixture, owner, environment, ct);
        await Seed(owner, backlog, ct);

        async Task<long> Count(string sql)
        {
            await using var command = new NpgsqlCommand(sql, owner);
            return (long)(await command.ExecuteScalarAsync(ct))!;
        }
        async Task CheckBacklog(int closed)
        {
            Assert.Equal(backlog, await Count("select count(distinct source_event_id) from semantic_processing_outbox where source_event_id between 10000001 and 10050000"));
            Assert.Equal(backlog - closed, await Count("select count(*) from semantic_processing_outbox where status='quarantined'"));
            Assert.Equal(closed, await Count("select count(*) from semantic_processing_outbox where status='closed'"));
            Assert.Equal(closed, await Count("""
                select count(distinct j.job_id) from semantic_processing_outbox j join semantic_control_audit a
                  on a.target=j.job_id::text where j.status='closed' and a.action='semantic_quarantine_resolution'
                  and a.details->>'reason'='source_deleted'
                """));
            Assert.Equal(closed, await Count("select count(*) from semantic_control_audit where action='semantic_quarantine_resolution'"));
        }
        await CheckBacklog(0);
        Assert.Equal(5L, await Count("select count(distinct source_id) from semantic_processing_outbox"));
        await using var runtime = PasswordProducerRuntime.Create(
            n => n == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(Environment.GetEnvironmentVariable),
            SemanticRuntimeSettings.FindingsMode, 128, independent: true, concurrency: 4);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        await using var blocker = await fixture.Pg.OpenAsync(ct);
        await using var barrier = await blocker.BeginTransactionAsync(ct);
        // Hold the first receipt until the independent pump commits the fresh event.
        await PostCollectionPostgres.Sql(blocker, "lock table semantic_control_audit in share mode", ct);
        var watch = Stopwatch.StartNew();
        const string normalized = """
            select count(distinct n.source_event_id) from normalized_events n join semantic_event_source355 e on e.id=n.source_event_id
            where e.channel='Security' and e.event_id=4625 and n.processing_status='normalized'
            """;
        int fresh = 0;
        long reported = 0;
        async Task SendFresh()
        {
            fresh++;
            // Unknown-account failures may be aggregated without an individual source row.
            await ingest.WriteAsync([new(4625, DateTimeOffset.UtcNow, $"restart-user-{fresh}", "192.0.2.8", AccountId: fresh)], "Security", ct);
            var result = await production.RunOnceAsync(worker, stop.Token, keepPump: true);
            reported += result["quarantine_replay"].Number("closed");
            Assert.Equal(1, result["producer_backfill"].Number("live_queued"));
            while (await Count(normalized) < fresh) {
                Assert.True(watch.Elapsed < FreshDeadline, $"Fresh event {fresh} stalled");
                await Task.Delay(25, ct);
            }
            output.WriteLine($"Fresh event {fresh} normalized in {watch.ElapsedMilliseconds} ms");
            Assert.True(watch.Elapsed < FreshDeadline);
        }
        try
        {
            await production.RunOnceAsync(worker, stop.Token, keepPump: true);
            while (await Count("select count(*) from pg_locks where relation='semantic_control_audit'::regclass and not granted") == 0) {
                Assert.True(watch.Elapsed < FreshDeadline, "First recovery receipt not attempted");
                await Task.Delay(25, ct);
            }
            await SendFresh();
            await CheckBacklog(0);
            await barrier.CommitAsync(ct);
            var drain = Stopwatch.StartNew();
            long receipts = 0;
            var stalled = Stopwatch.StartNew();
            // Observe several pages between packets without driving the coordinator.
            // A one-page-per-coordinator implementation stalls here.
            int interval = Math.Max(2 * SemanticQuarantineReplay.PageSize, backlog / 10);
            int next = interval;
            while (receipts < backlog)
            {
                long current = await Count("select count(*) from semantic_control_audit where action='semantic_quarantine_resolution'");
                Assert.True(stalled.Elapsed < FreshDeadline, $"Recovery stalled at {receipts} receipts");
                if (current > receipts) stalled.Restart();
                receipts = current;
                if (receipts >= next && receipts < backlog) {
                    output.WriteLine($"{receipts} receipts at {drain.Elapsed.TotalSeconds:F2} s");
                    watch.Restart();
                    await SendFresh();
                    next += interval;
                }
                if (receipts < backlog) await Task.Delay(100, ct);
            }
            drain.Stop();
            output.WriteLine($"{receipts} jobs drained in {drain.Elapsed.TotalSeconds:F3} s, {receipts / drain.Elapsed.TotalSeconds:F1} rows/s");
            Assert.True(drain.Elapsed < TimeSpan.FromMinutes(15));
            await CheckBacklog(backlog);
            while (reported < backlog) {
                Assert.True(stalled.Elapsed < FreshDeadline, $"Only {reported} closures reported");
                var result = await production.RunOnceAsync(worker, stop.Token, keepPump: true);
                reported += result["quarantine_replay"].Number("closed");
            }
            Assert.Equal(backlog, reported);
            Assert.Equal(backlog + fresh, await Count("select count(*) from semantic_processing_outbox"));
            Assert.Equal(fresh, await Count("select count(*) from semantic_event_source355"));
            Assert.Equal(fresh, await Count("select count(*) from normalized_events"));
            Assert.Equal(fresh, await Count(normalized));
            // Shutdown deliberately cancels outstanding PostgreSQL commands.
            await fixture.AssertNoSqlErrorsAsync(ct);
        }
        finally
        {
            await production.StopAsync(Task.CompletedTask, stop);
        }
    }
}
