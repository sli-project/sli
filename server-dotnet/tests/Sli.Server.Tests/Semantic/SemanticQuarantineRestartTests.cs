using System.Diagnostics;
using Npgsql;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Semantic;

[Collection("Semantic producer environment")]
public sealed class SemanticQuarantineRestartTests(ITestOutputHelper output)
{
    [Fact]
    public async Task Fresh_security_packet_is_normalized_while_first_recovery_page_is_pending()
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var ingest = await AdDcImportPerformanceTests.VolumeIngest.CreateAsync(fixture, owner, environment, ct);
        // Expired sources take the audited source_deleted path. A successful replay
        // with retained source data would leave the original job quarantined.
        await PostCollectionPostgres.Sql(owner, """
            insert into semantic_processing_outbox(job_id,source_event_id,job_kind,semantic_contract_version,
                processor_id,processor_version,idempotency_key,source_id,domain_id,partition_key,occurred_at_utc,
                source_identity_json,status,last_error_code,last_error_detail,attempt_count)
            select gen_random_uuid(),id,'normalize_event',1,'semantic-shadow','1.4+identity-1.0',
                sha256(convert_to('restart-'||id,'UTF8')),src,1,src||':Security',at_utc,
                jsonb_build_object('id',id,'server_id',src,'domain_id',1,'log_source_id',src,'event_id',4625,
                    'time_created_utc',at_utc,'migrated_at',at_utc,'normalized_hash',repeat('a',64),'channel','Security'),
                'quarantined','semantic_processing_failed','{"code":"semantic_processing_failed","step":"source_read","sql_state":null}',5
            from (select 10000000+n as id,10+n%5 as src,now()-interval '30 days' as at_utc
                  from generate_series(1,50000) n) seed
            """, ct);

        async Task<long> Count(string sql)
        {
            await using var command = new NpgsqlCommand(sql, owner);
            return (long)(await command.ExecuteScalarAsync(ct))!;
        }
        async Task CheckBacklog(int closed)
        {
            Assert.Equal(50000L, await Count("select count(distinct source_event_id) from semantic_processing_outbox where source_event_id between 10000001 and 10050000"));
            Assert.Equal(50000L - closed, await Count("select count(*) from semantic_processing_outbox where status='quarantined'"));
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
        async Task WaitFor(string sql)
        {
            while (await Count(sql) == 0)
            {
                Assert.True(watch.Elapsed < TimeSpan.FromMinutes(2), sql);
                await Task.Delay(25, ct);
            }
        }
        try
        {
            await production.RunOnceAsync(worker, stop.Token, keepPump: true);
            await WaitFor("select count(*) from pg_locks where relation='semantic_control_audit'::regclass and not granted");
            output.WriteLine($"First recovery receipt pending at {watch.ElapsedMilliseconds} ms");
            // Unknown-account failures may be aggregated without an individual source row.
            await ingest.WriteAsync([new(4625, DateTimeOffset.UtcNow, "restart-user", "192.0.2.8", AccountId: 1)], "Security", ct);
            output.WriteLine($"Security import completed at {watch.ElapsedMilliseconds} ms");
            Assert.Equal(1L, await Count("select count(*) from semantic_event_source355 where event_id=4625 and channel='Security'"));
            var fresh = await production.RunOnceAsync(worker, stop.Token, keepPump: true);
            Assert.Equal(1, fresh["producer_backfill"].Number("live_queued"));
            const string normalized = """
                select count(*) from normalized_events n join semantic_event_source355 e on e.id=n.source_event_id
                where e.channel='Security' and e.event_id=4625 and n.processing_status='normalized'
                """;
            await WaitFor(normalized);
            output.WriteLine($"Security normalization observed at {watch.ElapsedMilliseconds} ms");
            Assert.True(watch.Elapsed < TimeSpan.FromMinutes(2));
            await CheckBacklog(0);
            await barrier.CommitAsync(ct);
            long receipts = 0;
            long longestWaitMs = 0;
            var stalled = Stopwatch.StartNew();
            for (int page = 1; page <= 2; page++)
            {
                // The first page is already running. Start subsequent pages once,
                // then observe committed receipts without restarting every detector.
                if (page > 1) await production.RunOnceAsync(worker, stop.Token, keepPump: true);
                while (receipts < 32 * page)
                {
                    long current = await Count("select count(*) from semantic_control_audit where action='semantic_quarantine_resolution'");
                    longestWaitMs = Math.Max(longestWaitMs, stalled.ElapsedMilliseconds);
                    Assert.True(stalled.Elapsed < TimeSpan.FromMinutes(2), $"Recovery stalled at {receipts} receipts");
                    if (current > receipts) stalled.Restart();
                    receipts = current;
                    if (receipts < 32 * page) await Task.Delay(100, ct);
                }
                var result = await production.RunOnceAsync(worker, stop.Token, keepPump: true);
                while (result["quarantine_replay"].Number("selected") == 0)
                {
                    Assert.True(stalled.Elapsed < TimeSpan.FromMinutes(2), $"Waiting for page {page}");
                    await Task.Delay(50, ct);
                    result = await production.RunOnceAsync(worker, stop.Token, keepPump: true);
                }
                var replay = result["quarantine_replay"]!.AsObject();
                Assert.Equal(32, replay.Number("closed"));
                Assert.True(replay.Flag("has_more"));
                await CheckBacklog(32 * page);
                longestWaitMs = Math.Max(longestWaitMs, stalled.ElapsedMilliseconds);
                output.WriteLine($"Page {page} verified at {watch.ElapsedMilliseconds} ms, longest recovery wait {longestWaitMs} ms");
            }
            Assert.Equal(50001L, await Count("select count(*) from semantic_processing_outbox"));
            Assert.Equal(1L, await Count("select count(*) from semantic_event_source355"));
            Assert.Equal(1L, await Count("select count(*) from normalized_events"));
            Assert.Equal(1L, await Count(normalized));
            // Shutdown deliberately cancels outstanding PostgreSQL commands.
            await fixture.AssertNoSqlErrorsAsync(ct);
        }
        finally
        {
            await production.StopAsync(Task.CompletedTask, stop);
        }
    }
}
