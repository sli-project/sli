using System.Globalization;
using Npgsql;
using Sli.Server.Semantic;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

[Collection("Semantic producer environment")]
public sealed class BackfillRetentionPostgresTests
{
    [Theory]
    [InlineData(1, 1)]
    [InlineData(15, 2)]
    public async Task Final_context_only_page_does_not_need_an_outbox_writer_lock(int ageMinutes, int batch)
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var events = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            occurredAt: DateTimeOffset.UtcNow.AddMinutes(-ageMinutes), eventKinds: [4624]);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, events, ct);
        await using var worker = new NpgsqlConnection(fixture.Dsn("sli_semantic_login"));
        await worker.OpenAsync(ct);
        await PostCollectionPostgres.Sql(worker, "set role adlog_semantic_worker; set lock_timeout='1s'", ct);
        await using var fence = await owner.BeginTransactionAsync(ct);
        await PostCollectionPostgres.Sql(owner, "lock table public.semantic_processing_outbox in share row exclusive mode", ct);
        var result = await SemanticProducerBackfill.RunAsync(worker, SemanticRuntimeSettings.FindingsMode, batch, ct);
        Assert.Equal(1, result.Number("scanned"));
        Assert.Equal(0, result.Number("queued"));
        Assert.Equal(events[0].EventId, result.Number("cursor"));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Context_only_live_page_takes_outbox_before_coverage_when_history_can_publish(bool cancel)
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var now = DateTime.UtcNow;
        string Stamp(int minutes) => now.AddMinutes(-minutes).ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", CultureInfo.InvariantCulture);
        // The live 4624 is context only. The older 4625 needs a history job.
        var events = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            eventKinds: [4624, 4625], nativeTimestamps: [Stamp(1), Stamp(15)]);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, events, ct);
        await using var worker = new NpgsqlConnection(fixture.Dsn("sli_semantic_login"));
        await worker.OpenAsync(ct);
        await PostCollectionPostgres.Sql(worker, "set role adlog_semantic_worker", ct);
        await using var retention = new NpgsqlConnection(fixture.Dsn("sli_storage_lifecycle_delete_login"));
        await retention.OpenAsync(ct);
        await PostCollectionPostgres.Sql(retention, "set role adlog_storage_lifecycle_delete", ct);

        // Pause SemanticOutboxRetention's two-table fence at its first lock.
        // Synchronize on the actual waiter, independent of transaction speed.
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
        await using var fence = await retention.BeginTransactionAsync(ct);
        await PostCollectionPostgres.Sql(retention, "lock table public.semantic_processing_outbox in share row exclusive mode", ct);
        const string mode = SemanticRuntimeSettings.FindingsMode;
        var backfill = SemanticProducerBackfill.RunAsync(worker, mode, 2, stop.Token);
        try {
            await using var waiter = new NpgsqlCommand("""
                select exists(select 1 from pg_locks where pid=$1 and mode='RowExclusiveLock'
                    and relation='public.semantic_processing_outbox'::regclass and not granted)
                """, owner);
            waiter.Parameters.AddWithValue(worker.ProcessID);
            while (await waiter.ExecuteScalarAsync(timeout.Token) is not true) {
                if (backfill.IsCompleted) { await backfill; Assert.Fail("Expected an outbox writer"); }
                await Task.Delay(10, timeout.Token);
            }
            // If live already wrote coverage, this closes the deadlock cycle.
            await PostCollectionPostgres.Sql(retention,
                "lock table public.semantic_processing_outbox,public.semantic_producer_coverage in share row exclusive mode", timeout.Token);
            if (cancel) {
                await stop.CancelAsync();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => backfill);
                await using var empty = new NpgsqlCommand("""
                    select not exists(select from semantic_processing_outbox)
                       and not exists(select from semantic_producer_coverage)
                    """, owner);
                Assert.Equal(true, await empty.ExecuteScalarAsync(ct));
            }
        } finally {
            await fence.RollbackAsync(CancellationToken.None);
            if (!backfill.IsCanceled) await backfill;
        }

        var result = cancel ? await SemanticProducerBackfill.RunAsync(worker, mode, 2, ct) : await backfill;
        Assert.Equal(2, result.Number("scanned"));
        Assert.Equal(0, result.Number("live_queued"));
        Assert.Equal(1, result.Number("backfill_queued"));
        var replay = await SemanticProducerBackfill.RunAsync(worker, mode, 2, ct);
        Assert.Equal(0, replay.Number("scanned"));
        Assert.Equal(0, replay.Number("queued"));
        await using var check = new NpgsqlCommand("""
            select (select count(*) from semantic_processing_outbox)=1
               and exists(select from semantic_processing_outbox where source_event_id=$1 and status='queued')
               and exists(select from semantic_producer_coverage where runtime_mode=$2 and processor_version=$3
                          and decided_ids @> $1 and decided_ids @> $4)
            """, owner);
        check.Parameters.AddWithValue(events[1].EventId);
        check.Parameters.AddWithValue(mode);
        check.Parameters.AddWithValue(SemanticEvent.Version);
        check.Parameters.AddWithValue(events[0].EventId);
        Assert.Equal(true, await check.ExecuteScalarAsync(ct));
        if (!cancel) await fixture.AssertNoSqlErrorsAsync(ct);
    }
}
