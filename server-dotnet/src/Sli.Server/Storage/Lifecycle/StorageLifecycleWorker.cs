using System.Globalization;
using System.Text.Json.Nodes;
using Npgsql;

namespace Sli.Server.Storage.Lifecycle;

internal interface ILifecycleSession : IAsyncDisposable
{
    Task<(long Bytes, long? HotBytes, DateTime? OldestHot)> ReadDatabaseSizeAsync(CancellationToken ct);
    Task<JsonObject> ExpireAdSnapshotsAsync(DateTime now, int batch, CancellationToken ct, Action<JsonObject> progress);
    Task<JsonObject> ExpirePartitionsAsync(DateTime now, int batch, CancellationToken ct,
        TimeSpan? processingBudget = null, Action<JsonObject>? progress = null);
    Task PruneJournalHoursAsync(DateTime now, CancellationToken ct) => Task.CompletedTask;
    Task CloseInactiveProblemsAsync(DateTime started, Action<long> progress, CancellationToken ct) => Task.CompletedTask;
    Task PruneAccountCheckRowsAsync(Action<JsonObject, bool> progress, CancellationToken ct);
    Task<bool> TryLockAsync(string name, CancellationToken ct);
    Task EnsureLocksAsync(CancellationToken ct);
    Task ReleaseLockAsync(string name, CancellationToken ct);
    Task HeartbeatAsync(string status, string phase, int interval, JsonObject details, CancellationToken ct);
    Task<JsonObject> RetainInboxAsync(DateTime cutoff, DateTime afterReceivedAt, Guid after, int limit, CancellationToken ct);
    Task<JsonObject> RetainReceiptsAsync(DateTime cutoff, Guid after, int limit, CancellationToken ct);
    Task<long?> PruneFileAuditCheckReceiptsAsync(int limit, CancellationToken ct);
    Task<JsonObject> RetainOutboxAsync(DateTime cutoff, Guid after, int limit, CancellationToken ct);
}

internal sealed class StorageLifecycleWorker(ILifecycleSession session, LifecycleFiles files,
    Func<DateTime>? utcNow = null, Func<TimeSpan, CancellationToken, Task>? delay = null,
    Func<TimeSpan, CancellationToken, Task>? heartbeatDelay = null, Func<JsonObject?>? readVolume = null,
    Func<JsonObject>? readStorageVolumes = null, Func<CancellationToken, Task<long?>>? readDailyIngest = null,
    Func<Action<int>?, CancellationToken, Task>? refreshJournalHours = null)
{
    internal const string LockName = "ad_log_reports_runtime_storage_lifecycle_process";
    internal const int InboxIntervalSeconds = 900;
    internal const string DatabaseUsageFile = "storage-database-usage.json";
    internal const string DailyIngestFile = "storage-inbox-ingest.json";
    private static readonly TimeSpan DatabaseUsageInterval = TimeSpan.FromHours(6);
    private const string ProblemAutoCloseRun = "problem-autoclose-last.json";
    JsonObject? progress;
    JsonObject? confirmedProgress;
    // Most queued packets are held for days, and a pass reads all of them. A pass
    // that takes long rests nine times as long, so it uses at most a tenth of the time.
    const int InboxRestFactor = 9;
    // Another writer can hold a table for a moment, for example while every service
    // starts at once. Retry before the next health probe instead of a whole interval later.
    internal const int LockRetrySeconds = 15;
    DateTime nextInboxDrain = DateTime.MinValue;
    JsonObject? lastInboxDrain;
    void ReportProgress(string phase, JsonObject result, bool advanced = true)
    {
        result["active_phase"] = phase;
        progress = (JsonObject)result.DeepClone();
        if (advanced)
            Volatile.Write(ref confirmedProgress, progress);
    }
    private DateTime Now => (utcNow ?? (() => DateTime.UtcNow))();

    // Leave an intake window between write batches, including failed lock attempts.
    internal static bool YieldReceipts(JsonObject step) =>
        step["status"]?.ToString() == "retry" ||
        (step["status"]?.ToString() == "partial" && step["candidate_count"]?.GetValue<int>() > 0);
    internal static readonly TimeSpan ReceiptPause = TimeSpan.FromMilliseconds(500);

    internal async Task<JsonObject> CycleAsync(LifecycleOptions options, CancellationToken ct, Action<JsonObject>? output = null, bool inboxOnly = false,
        bool drainInbox = true)
    {
        long cycleStart = System.Diagnostics.Stopwatch.GetTimestamp();
        DateTime started = Now;
        DateTime cutoff = started.AddDays(-7);
        var state = new JsonObject { ["status"] = "partial", ["cycle_id"] = LifecycleJson.Iso(started),
            ["cutoff_utc"] = LifecycleJson.Iso(cutoff), ["inbox_only"] = inboxOnly };
        async Task Drain(string phase, string key, string cursor, Func<Guid, DateTime, Task<JsonObject>> run)
        {
            ReportProgress(phase, state, advanced: false);
            var after = Guid.Empty; long scanned = 0, deleted = 0, held = 0, cleared = 0;
            var afterReceivedAt = DateTime.SpecifyKind(DateTime.MinValue, DateTimeKind.Utc);
            var reasons = new JsonObject();
            for (;;) {
                await session.EnsureLocksAsync(ct);
                var step = await run(after, afterReceivedAt);
                string status = LifecycleJson.Text(step, "status");
                if (key == "receipt_retention" && status == "retry") {
                    state[phase] = step.DeepClone();
                    Add(state, "receipt_retention_retries", 1);
                    ReportProgress(phase, state);
                    await (delay ?? Task.Delay)(ReceiptPause, ct);
                    continue;
                }
                if (status == "blocked" && LifecycleJson.Text(step, "reason") == key + "_schema_not_ready") {
                    state[phase] = LifecycleJson.Result("skipped", key + "_schema_not_ready");
                    state["warning_reason"] = key + "_schema_not_ready";
                    ReportProgress(phase, state);
                    return;
                }
                if (status is not ("complete" or "partial")) throw new LifecycleBlocked(LifecycleJson.Text(step, "reason"));
                scanned += LifecycleJson.Number(step, "selected_count"); deleted += LifecycleJson.Number(step, "deleted_count"); held += LifecycleJson.Number(step, "held_count");
                if (step["payloads_cleared"] is not null) cleared += LifecycleJson.Number(step, "payloads_cleared");
                if (step["held_reasons"] is JsonObject holds)
                    foreach (var hold in holds) Add(reasons, hold.Key, long.Parse(hold.Value!.ToString(), CultureInfo.InvariantCulture));
                var next = Guid.Parse(LifecycleJson.Text(step, cursor));
                var nextReceivedAt = step["last_scanned_received_at"] is { } stamp
                    ? DateTime.Parse(stamp.ToString(), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal) : afterReceivedAt;
                if (status == "partial" && next == after && nextReceivedAt == afterReceivedAt)
                    throw new LifecycleBlocked(key + "_cursor_did_not_advance");
                state[phase] = step.DeepClone();
                Add(state, key + "_batches", 1);
                string lane = key.Replace("_retention", "");
                state[lane + "_rows_scanned"] = scanned; state[lane + "_rows_deleted"] = deleted;
                state[lane + "_rows_held"] = held; state[lane + "_payloads_cleared"] = cleared;
                ReportProgress(phase, state);
                if (LifecycleJson.Number(state, key + "_batches") % 10 == 0) {
                    var line = (JsonObject)state.DeepClone();
                    line["contract"] = "sli.storage-lifecycle-progress.v1"; line["phase"] = phase;
                    output?.Invoke(line);
                }
                if (status == "complete") { afterReceivedAt = nextReceivedAt; break; }
                after = next; afterReceivedAt = nextReceivedAt;
                if (key == "receipt_retention" && YieldReceipts(step))
                    await (delay ?? Task.Delay)(ReceiptPause, ct);
            }
            state[phase] = new JsonObject { ["status"] = "complete", ["selected_count"] = scanned, ["deleted_count"] = deleted, ["held_count"] = held, ["payloads_cleared"] = cleared, ["held_reasons"] = reasons, [cursor] = state[phase]?[cursor]?.DeepClone() };
            if (key == "inbox_retention") state[phase]!["last_scanned_received_at"] = LifecycleJson.Iso(afterReceivedAt);
        }
        int batch = options.BatchSize;
        // Drain the inbox at startup and independently of partition maintenance.
        if (drainInbox)
        {
            DateTime drainStarted = Now;
            await Drain("agent_inbox_retention", "inbox_retention", "last_scanned_packet_id", (a, received) => session.RetainInboxAsync(cutoff, received, a, batch, ct));
            nextInboxDrain = Now + InboxRestFactor * (Now - drainStarted);
            lastInboxDrain = (JsonObject?)state["agent_inbox_retention"]?.DeepClone();
        }
        else state["agent_inbox_retention"] = lastInboxDrain?.DeepClone();
        if (!inboxOnly) {
            var retentionTime = Now;
            ReportProgress("ad_snapshot_retention", state, advanced: false);
            await session.EnsureLocksAsync(ct);
            state["ad_snapshot_retention"] = await session.ExpireAdSnapshotsAsync(retentionTime, batch, ct, page =>
            {
                state["ad_snapshot_retention"] = page.DeepClone();
                ReportProgress("ad_snapshot_retention", state);
            });
            if (state["ad_snapshot_retention"]?["failures"]?.GetValue<int>() > 0)
                state["warning_reason"] = "ad_snapshot_expiry_failed";
            ReportProgress("ad_snapshot_retention", state);
            ReportProgress("partition_retention", state, advanced: false);
            await session.EnsureLocksAsync(ct);
            state["partitions"] = await session.ExpirePartitionsAsync(retentionTime, batch, ct,
                TimeSpan.FromSeconds(options.IntervalSeconds) - System.Diagnostics.Stopwatch.GetElapsedTime(cycleStart),
                partitions =>
                {
                    state["partitions"] = partitions.DeepClone();
                    ReportProgress("partition_retention", state);
                });
            await session.PruneJournalHoursAsync(retentionTime, ct);
            await Drain("agent_receipt_retention", "receipt_retention", "last_scanned_packet_id", (a, _) => session.RetainReceiptsAsync(cutoff, a, batch, ct));
        }
        // Completed jobs need only a short retry tail even between full passes.
        DateTime outboxCutoff = started.AddDays(-1);
        await Drain("semantic_outbox_retention", "outbox_retention", "last_scanned_job_id", (a, _) => session.RetainOutboxAsync(outboxCutoff, a, batch, ct));
        if (!inboxOnly) {
            ReportProgress("file_audit_check_receipt_retention", state, advanced: false);
            long deleted = 0;
            while (true)
            {
                await session.EnsureLocksAsync(ct);
                long? count = await session.PruneFileAuditCheckReceiptsAsync(batch, ct);
                if (count is null)
                    break;
                deleted += count.Value;
                state["file_audit_check_receipts_deleted_count"] = deleted;
                ReportProgress("file_audit_check_receipt_retention", state);
                if (count < batch)
                    break;
            }
            const string accountCheckPhase = "account_check_cleanup";
            ReportProgress(accountCheckPhase, state, advanced: false);
            await session.PruneAccountCheckRowsAsync((cleanup, writeLine) =>
            {
                state[accountCheckPhase] = cleanup.DeepClone();
                if (LifecycleJson.Text(cleanup, "status") == "complete")
                    state["partitions"]!["account_check_rows_deleted"] = cleanup["deleted"]?.DeepClone();
                ReportProgress(accountCheckPhase, state);
                if (writeLine && output is not null)
                {
                    var line = (JsonObject)state.DeepClone();
                    line["contract"] = "sli.storage-lifecycle-progress.v1";
                    line["phase"] = accountCheckPhase;
                    output(line);
                }
            }, ct);
        }
        await session.EnsureLocksAsync(ct);
        state["status"] = "ok";
        ReportProgress("completed", state, advanced: false);
        return state;
    }
    internal async Task<int> RunAsync(LifecycleOptions options, Action<JsonObject> output, CancellationToken ct)
    {
        if (!await session.TryLockAsync(LockName, ct)) { output(LifecycleJson.Result("skipped", "storage_lifecycle_lock_held")); return 9; }
        var prior = files.Read("storage-lifecycle-last.json");
        string? watermark = prior?["last_successful_watermark"]?.ToString(), updated = prior?["watermark_updated_at"]?.ToString();
        DateTime nextFullCycle = DateTime.MinValue;
        DateTime nextDatabaseMeasurement = DateTime.MinValue;
        DateTime nextIngestMeasurement = DateTime.MinValue;
        // Older workers recorded attempts, including failures. Resume only from a confirmed sweep.
        const string successfulSweep = "last_successful_started_at_utc";
        DateTime nextProblemAutoClose = DateTime.TryParse(files.Read(ProblemAutoCloseRun)?[successfulSweep]?.ToString(),
            CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal, out var lastProblemAutoClose)
            ? lastProblemAutoClose.AddHours(1) : DateTime.MinValue;
        int interval = Math.Min(InboxIntervalSeconds, options.IntervalSeconds);
        await session.HeartbeatAsync("starting", "startup", interval, prior ?? new JsonObject(), ct);
        while (!ct.IsCancellationRequested) {
            DateTime started = Now;
            bool inboxOnly = started < nextFullCycle;
            progress = null;
            Volatile.Write(ref confirmedProgress, null);
            // Publish completed batches before the pass ends, using a separate
            // connection from the one that owns the lifecycle lock.
            using var pulseStop = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var pulse = PulseAsync(interval, pulseStop.Token);
            JsonObject result;
            bool autoCloseIncomplete = false;
            try
            {
                if (refreshJournalHours is not null)
                {
                    const string journalPhase = "journal_hourly_refresh";
                    var journal = new JsonObject();
                    ReportProgress(journalPhase, journal, advanced: false);
                    await refreshJournalHours(count =>
                    {
                        journal["journal_hours_refreshed"] = count;
                        ReportProgress(journalPhase, journal);
                    }, ct);
                }
                if (started >= nextIngestMeasurement)
                {
                    nextIngestMeasurement = started.AddSeconds(InboxIntervalSeconds);
                    await CaptureIngestAsync(ct);
                }
                if (started >= nextDatabaseMeasurement)
                {
                    nextDatabaseMeasurement = started + DatabaseUsageInterval;
                    await CaptureDatabaseUsageAsync(ct);
                }
                if (started >= nextProblemAutoClose)
                {
                    autoCloseIncomplete = true;
                    var autoClose = new JsonObject { ["problems_closed"] = 0L };
                    ReportProgress("problem_autoclose", autoClose, advanced: false);
                    await session.CloseInactiveProblemsAsync(started, count =>
                    {
                        autoClose["problems_closed"] = count;
                        ReportProgress("problem_autoclose", autoClose);
                    }, ct);
                    files.Write(ProblemAutoCloseRun, new JsonObject { [successfulSweep] = LifecycleJson.Iso(started) });
                    nextProblemAutoClose = started.AddHours(1);
                    autoCloseIncomplete = false;
                }
                result = await CycleAsync(options, ct, output, inboxOnly, drainInbox: started >= nextInboxDrain);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception error) {
                result = (JsonObject?)(progress?.DeepClone()) ?? new JsonObject();
                result["status"] = "failed"; result["reason"] = LifecycleJson.Failure(error);
                result["error"] = LifecycleJson.Failure(error); result["error_type"] = error.GetType().Name;
            }
            finally { pulseStop.Cancel(); await pulse; }
            DateTime ended = Now;
            string status = LifecycleJson.Text(result, "status"), phase = status is "ok" or "disabled" ? "completed" : status;
            if (phase == "completed") {
                if (!inboxOnly) nextFullCycle = ended.AddSeconds(options.IntervalSeconds);
                if (result["cycle_id"] is { } cycle && cycle.ToString() != watermark) { watermark = cycle.ToString(); updated = LifecycleJson.Iso(ended); }
            }
            result["contract"] = "sli.storage-lifecycle-result.v1"; result["phase"] = phase;
            result["started_at_utc"] = LifecycleJson.Iso(started); result["ended_at_utc"] = LifecycleJson.Iso(ended);
            result["cutoff_utc"] ??= null; result["error"] ??= null; result["error_type"] ??= null;
            result["last_successful_watermark"] = watermark; result["watermark_updated_at"] = updated;
            result["result_digest"] = LifecycleJson.Hash(result).ToLowerInvariant();
            files.Write("storage-lifecycle-last.json", result); output((JsonObject)result.DeepClone());
            int wait = status == "partial" ? 0 : status == "blocked" ? 300
                : status == "failed" && LifecycleJson.Text(result, "reason") == "purge_lock_unavailable" ? LockRetrySeconds : interval;
            if (autoCloseIncomplete) wait = Math.Min(wait, 300);
            // Queue-only cycles must also wake for the next full cycle when it falls between polls.
            if (nextFullCycle > ended) wait = Math.Min(wait, (int)Math.Ceiling((nextFullCycle - ended).TotalSeconds));
            await TryHeartbeatAsync(status == "ok" ? result["warning_reason"] is null ? "idle" : "warning" : status,
                status == "failed" ? "error" : "sleep", wait, result, ct);
            if (options.Once) return status is "ok" or "disabled" or "partial" ? 0 : 2;
            if (wait > 0)
            {
                var nextCycle = ended.AddSeconds(wait);
                while (refreshJournalHours is not null && nextCycle - Now > TimeSpan.FromMinutes(1))
                {
                    await (delay ?? Task.Delay)(TimeSpan.FromMinutes(1), ct);
                    try { await refreshJournalHours(null, ct); }
                    catch (NpgsqlException error)
                    {
                        Console.Error.WriteLine("journal_hourly_refresh_failed:" + error.GetType().Name);
                    }
                }
                if (nextCycle > Now)
                    await (delay ?? Task.Delay)(nextCycle - Now, ct);
            }
            else await Task.Yield();
        }
        return 0;
    }
    async Task CaptureDatabaseUsageAsync(CancellationToken ct)
    {
        try
        {
            var (bytes, hotBytes, oldestHot) = await session.ReadDatabaseSizeAsync(ct);
            await session.EnsureLocksAsync(ct);
            files.Write(DatabaseUsageFile, DatabaseSizeHistory.Record(files, Now, bytes, readVolume?.Invoke(),
                hotBytes, oldestHot, readStorageVolumes?.Invoke()));
        }
        catch (Exception e) when (!ct.IsCancellationRequested
            && e is (NpgsqlException or TimeoutException or IOException or UnauthorizedAccessException or InvalidDataException or OperationCanceledException))
        {
            // Keep the last observation until it expires. A failed measurement must not stop retention.
        }
    }
    async Task CaptureIngestAsync(CancellationToken ct)
    {
        if (readDailyIngest is null) return;
        try
        {
            var observed = Now;
            if (await readDailyIngest(ct) is { } bytes)
                files.Write(DailyIngestFile, new JsonObject { ["bytes"] = bytes, ["observed_at_utc"] = LifecycleJson.Iso(observed) });
        }
        catch (Exception e) when (!ct.IsCancellationRequested
            && e is (NpgsqlException or TimeoutException or IOException or UnauthorizedAccessException or OperationCanceledException or LifecycleBlocked))
        {
            // Retention and disk measurements continue if the ingest aggregate is unavailable.
        }
    }
    // A heartbeat opens its own connection, and a failure there says nothing about the pass.
    // Retention goes on and the next tick reports again; if failures persist, the stale
    // heartbeat itself marks the service as not ready.
    internal Action<string> HeartbeatDiagnostic { get; init; } = line => Console.Error.WriteLine(line);

    static string SafeIdentifier(string? name) =>
        name is { Length: > 0 and <= 64 } && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '<' or '>' or '$') ? name : "-";

    static string SafePhase(string? phase) => phase switch {
        "processing" or "waiting_for_lock" or "sleep" or "error" or "completed" or "failed" or "partial" or "blocked"
        or "agent_inbox_retention" or "agent_receipt_retention" or "semantic_outbox_retention" or "account_check_cleanup"
        or "ad_snapshot_retention" or "partition_retention" or "journal_hourly_refresh" or "problem_autoclose" or "file_audit_check_receipt_retention" => phase,
        _ => "-"
    };

    internal static string HeartbeatMessage(Exception error, string phase, JsonObject details)
    {
        string operation = "-", effective = "-", progressPhase = "-", site = "-", line = "-";
        try {
            if (error.Data[typeof(LifecycleRuntime.HeartbeatFailure)] is LifecycleRuntime.HeartbeatFailure failure) {
                if (Enum.IsDefined(failure.Operation)) operation = failure.Operation.ToString();
                effective = SafePhase(failure.Phase);
            }
        } catch { /* Exception.Data can be unavailable. */ }
        string field = phase == "processing" ? "active_phase" : "phase";
        try {
            if (details[field] is JsonValue value && value.TryGetValue<string>(out var name))
                progressPhase = SafePhase(name);
        } catch { /* Malformed details must not interrupt retention. */ }
        try {
            var frame = new System.Diagnostics.StackTrace(error, true).GetFrame(0);
            if (frame?.GetMethod() is { } method)
                site = SafeIdentifier(method.DeclaringType?.Name) + "." + SafeIdentifier(method.Name);
            if (frame?.GetFileLineNumber() is > 0 and var number) line = number.ToString(CultureInfo.InvariantCulture);
        } catch { /* Symbols and reflection are optional. */ }
        string label = phase == "processing" ? "active_phase" : "result_phase";
        return $"storage_lifecycle_heartbeat_failed:{SafeIdentifier(error.GetType().Name)}:{SafeIdentifier(error.InnerException?.GetType().Name)}" +
            $" requested_phase={SafePhase(phase)} effective_phase={effective} {label}={progressPhase} operation={operation} site={site} line={line}";
    }

    internal async Task<bool> TryHeartbeatAsync(string status, string phase, int interval, JsonObject details, CancellationToken ct)
    {
        try { await session.HeartbeatAsync(status, phase, interval, details, ct); return true; }
        catch (Exception error) when (!ct.IsCancellationRequested)
        {
            try { HeartbeatDiagnostic(HeartbeatMessage(error, phase, details)); }
            catch { /* A failed diagnostic must not stop retention. */ }
            return false;
        }
    }
    async Task PulseAsync(int interval, CancellationToken ct)
    {
        JsonObject? published = null;
        try
        {
            while (true)
            {
                await (heartbeatDelay ?? Task.Delay)(TimeSpan.FromSeconds(30), ct);
                var current = Volatile.Read(ref confirmedProgress);
                if (current is null || JsonNode.DeepEquals(published, current)) continue;
                string status = current["warning_reason"] is null ? "running" : "warning";
                if (await TryHeartbeatAsync(status, "processing", interval, current, ct)) published = current;
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
    }
    internal static void Add(JsonObject row, string key, long n) => row[key] = (row[key] is null ? 0 : LifecycleJson.Number(row, key)) + n;
}
