using System.Diagnostics;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Semantic.Password;
using Sli.Server.Hosting;

namespace Sli.Server.Semantic;

// Successful work calibrates the conservative fixture-derived catch-up budget.
internal sealed class SemanticQueueRate
{
    private const int MeasurementBatch = 8;
    // Conservative lower bound from the fixture benchmark (10 jobs/s),
    // before runtime samples; reserve half for foreground work.
    private double rate = 5;
    private long observed;
    private double seconds;
    // Keep room for a batch even when successful work is very slow.
    internal int HighWatermark => (int)Math.Clamp(Math.Floor(Volatile.Read(ref rate) * 30), MeasurementBatch, SemanticProducer.MaxBatch);
    internal double JobsPerSecond => Volatile.Read(ref rate);
    internal void Observe(long completed, TimeSpan elapsed)
    {
        if (completed < 1 || elapsed.TotalSeconds <= 0) return;
        observed += completed; seconds += elapsed.TotalSeconds;
        if (observed < MeasurementBatch) return; // Average cold starts and individual fsync spikes.
        double sample = observed / seconds / 2; // 50% reserve for live import and detectors.
        // The latest completed segment lets capacity recover after a slow one.
        Volatile.Write(ref rate, sample);
        observed = 0; seconds = 0;
    }
}

// The production worker's session lock still owns this child. A separate login
// connection permits progress during detector timeouts; per-source/action locks
// and lease tokens are unchanged. Stop drains a bounded slice, never abandons it.
internal sealed class SemanticOutboxPump : IAsyncDisposable
{
    private readonly CancellationTokenSource stop = new();
    private readonly Task<JsonObject> work;
    private readonly Task liveWork;
    private readonly TaskCompletionSource ready = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource liveReady = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly SemanticWork? operations;
    private readonly object progress = new();
    private readonly JsonObject totals = new() { ["claimed"] = 0, ["completed"] = 0, ["failed"] = 0, ["normalized"] = 0, ["actions"] = 0 };
    private JsonObject reported = new();
    private Func<TimeSpan, Task<JsonObject?>>? replay;
    private JsonObject replayTotals = new();
    private Exception? replayError;
    internal TimeSpan FirstSlice { get; private set; }
    private static readonly string[] Counters = ["claimed", "completed", "failed", "normalized", "actions",
        "risk_claimed", "risk_completed", "risk_failed", "risk_published"];
    internal Task Ready => Task.WhenAll(ready.Task, liveReady.Task);
    internal bool Finished => work.IsCompleted || liveWork.IsFaulted || liveWork.IsCanceled;
    internal SemanticOutboxPump(PasswordProducerRuntime runtime, SemanticRuntimeSettings settings, string mode,
        int limit, string? repair, SemanticQueueRate rate, CancellationToken ct, SemanticWork? operations = null, Action<Guid>? archiveQuarantined = null)
    {
        this.operations = operations;
        if (mode == SemanticRuntimeSettings.FindingsMode && settings.Findings && repair is null) {
            liveWork = RunLive();
            operations?.Track("live_dc_catalog", liveWork);
        } else {
            liveReady.SetResult();
            liveWork = Task.CompletedTask;
        }
        work = Run();
        operations?.Track("processing_outbox", work);
        async Task RunLive()
        {
            try
            {
                await using var db = await runtime.OpenControlAsync(ct);
                await using var capability = new NpgsqlCommand(
                    "select to_regprocedure('public.read_live_dc_catalog536(text,integer)') is not null", db);
                if (await capability.ExecuteScalarAsync(ct) is not true) {
                    liveReady.TrySetResult();
                    return;
                }

                var production = new SemanticProduction(runtime, settings, mode, SemanticProduction.RiskBatchSize(limit)) { ArchiveQuarantined = archiveQuarantined };
                do {
                    try {
                        var slice = await production.ProcessLiveDcCatalog(db, ct);
                        var risk = await production.ProcessRisk(db, ct, freshDetectionsOnly: true, dcCatalogOnly: true);
                        lock (progress) {
                            foreach (string key in Counters)
                                totals[key] = totals.Number(key) + (key.StartsWith("risk_", StringComparison.Ordinal)
                                    ? risk.Number(key[5..]) : slice.Number(key));
                        }
                        liveReady.TrySetResult();
                        if (slice.Number("claimed") > 0 || risk.Number("claimed") > 0) continue;
                    }
                    catch (Exception error) when (SemanticProduction.LockWait(error)) { liveReady.TrySetResult(); }
                    await WaitForWork(1000);
                } while (!stop.IsCancellationRequested && !ct.IsCancellationRequested);
                liveReady.TrySetResult();
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { liveReady.TrySetCanceled(ct); throw; }
            catch (Exception error) {
                var failure = new WorkerFailure("live_dc_catalog", WorkerFailure.Describe(error, "cycle"), error);
                liveReady.TrySetException(failure); throw failure;
            }
        }

        async Task WaitForWork(int milliseconds)
        {
            using var delay = CancellationTokenSource.CreateLinkedTokenSource(stop.Token, ct);
            try { await Task.Delay(milliseconds, delay.Token); }
            catch (OperationCanceledException) when (stop.IsCancellationRequested && !ct.IsCancellationRequested) { }
        }

        async Task<JsonObject> Run()
        {
            try
            {
                await using var db = await runtime.OpenControlAsync(ct);
                var production = new SemanticProduction(runtime, settings, mode, limit, repair) { ArchiveQuarantined = archiveQuarantined };
                do
                {
                    var watch = Stopwatch.StartNew();
                    var slice = await production.ProcessOutbox(db, ct, prioritizeLive: true);
                    var elapsed = watch.Elapsed;
                    rate.Observe(slice.Number("completed"), elapsed);
                    if (!ready.Task.IsCompleted) FirstSlice = elapsed;
                    ready.TrySetResult();
                    Func<TimeSpan, Task<JsonObject?>>? poll;
                    lock (progress) {
                        foreach (string key in new[] { "claimed", "completed", "failed", "normalized", "actions" })
                            totals[key] = totals.Number(key) + slice.Number(key);
                        totals["jobs_per_second"] = rate.JobsPerSecond * 2;
                        totals["backfill_high_watermark"] = rate.HighWatermark;
                        poll = replayError is null ? replay : null;
                    }
                    // The independent work scheduler only starts or collects a
                    // slice here. Never wait on a replay query in the fresh lane.
                    if (poll is not null && !stop.IsCancellationRequested && !ct.IsCancellationRequested) {
                        try {
                            if (await poll(elapsed) is { } page && page.Number("selected") > 0)
                                lock (progress) {
                                    foreach (var (key, _) in page)
                                        if (key != "has_more") replayTotals[key] = replayTotals.Number(key) + page.Number(key);
                                    replayTotals["has_more"] = page.Flag("has_more");
                                }
                        }
                        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                        catch (Exception error) { lock (progress) replayError = error; }
                    }
                    if (slice.Number("claimed") == 0) await WaitForWork(100);
                    // Repair stays explicitly bounded; ordinary normalization
                    // keeps draining independently of the detection cycle.
                    if (repair is not null && totals.Number("claimed") >= limit) break;
                } while (!stop.IsCancellationRequested && !ct.IsCancellationRequested);
                return totals;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { ready.TrySetCanceled(ct); throw; }
            catch (Exception error) {
                var failure = new WorkerFailure("processing_outbox", WorkerFailure.Describe(error, "cycle"), error);
                ready.TrySetException(failure); throw failure;
            }
        }
    }
    internal JsonObject ReplayProgress(Func<TimeSpan, Task<JsonObject?>> poll)
    {
        lock (progress) {
            replay ??= poll;
            if (replayError is { } error) {
                replayError = null;
                throw new WorkerFailure("quarantine_replay", WorkerFailure.Describe(error, "cycle"), error);
            }
            var result = replayTotals;
            replayTotals = new();
            return result;
        }
    }
    internal async Task<JsonObject> StopAsync() {
        await stop.CancelAsync();
        try {
            await Task.WhenAll(work, liveWork);
            return await work;
        }
        finally {
            operations?.Forget("processing_outbox");
            operations?.Forget("live_dc_catalog");
        }
    }
    internal async Task<JsonObject> ProgressAsync()
    {
        if (work.IsCompleted) await work; // Surface a dead pump even when sources are queued.
        if (liveWork.IsCompleted) await liveWork;
        lock (progress) {
            var result = totals.DeepClone().AsObject();
            foreach (string key in Counters)
                result[key] = totals.Number(key) - reported.Number(key);
            reported = totals.DeepClone().AsObject(); return result;
        }
    }
    public async ValueTask DisposeAsync() { try { await StopAsync(); } finally { stop.Dispose(); } }
}
