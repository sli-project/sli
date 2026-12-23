using System.Globalization;
using System.Text.Json.Nodes;
using System.Threading.Channels;
using Npgsql;
using Sli.Server.Storage.Lifecycle;
using Xunit;
using Operation = Sli.Server.Storage.Lifecycle.LifecycleRuntime.HeartbeatOperation;
using Failure = Sli.Server.Storage.Lifecycle.LifecycleRuntime.HeartbeatFailure;

namespace Sli.Server.Tests.Storage;

public sealed class StorageLifecycleTests
{
    internal sealed class State : IDisposable
    {
        internal string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "sli-lifecycle-" + Guid.NewGuid().ToString("N"));
        internal LifecycleFiles Files { get; }
        internal State() { Directory.CreateDirectory(Path); Files = new(Path); }
        public void Dispose() => Directory.Delete(Path, true);
    }

    internal sealed class Session : ILifecycleSession
    {
        internal List<string> Phases = [];
        internal Queue<JsonObject> InboxResults = new(), ReceiptResults = new(), OutboxResults = new();
        internal List<(DateTime Cutoff, Guid After, int Limit)> InboxCalls = [], ReceiptCalls = [], OutboxCalls = [];
        internal List<DateTime> InboxReceived = [];
        internal Queue<long?> FileAuditPruneResults = new();
        internal List<(string Status, string Phase, int Interval, JsonObject Details)> Beats = [];
        internal bool ProcessLock = true, LostLock;
        internal Func<CancellationToken, Task<JsonObject>>? Partition;
        internal Func<CancellationToken, Task<JsonObject>>? Inbox;
        internal Func<Task<long>> DatabaseSize = () => Task.FromResult(1024L);
        internal int DatabaseSizeReads;
        internal List<DateTime> AutoCloseRuns = [];
        internal Func<Task> AutoClose = () => Task.CompletedTask;
        public Task CloseInactiveProblemsAsync(DateTime started, Action<long> progress, CancellationToken ct)
        {
            AutoCloseRuns.Add(started);
            return AutoClose();
        }
        public async Task<(long Bytes, long? HotBytes, DateTime? OldestHot)> ReadDatabaseSizeAsync(CancellationToken ct)
        {
            DatabaseSizeReads++;
            return (await DatabaseSize(), null, null);
        }
        public Task<bool> TryLockAsync(string name, CancellationToken ct) => Task.FromResult(ProcessLock);
        public Task EnsureLocksAsync(CancellationToken ct) { if (LostLock) throw new LifecycleBlocked("storage_lifecycle_lock_lost"); return Task.CompletedTask; }
        public Task ReleaseLockAsync(string name, CancellationToken ct) => Task.CompletedTask;
        internal Func<string, JsonObject, CancellationToken, Task>? Publish;
        public async Task HeartbeatAsync(string status, string phase, int interval, JsonObject details, CancellationToken ct) {
            if (Publish is not null) await Publish(phase, details, ct);
            Beats.Add((status, phase, interval, (JsonObject)details.DeepClone()));
        }
        public Task<JsonObject> ExpireAdSnapshotsAsync(DateTime now, int batch, CancellationToken ct, Action<JsonObject> progress)
        {
            ct.ThrowIfCancellationRequested();
            Phases.Add("snapshots");
            progress(new() { ["scanned"] = 1 });
            return Task.FromResult(new JsonObject { ["scanned"] = 1 });
        }
        public Task<JsonObject> ExpirePartitionsAsync(DateTime now, int batch, CancellationToken ct,
            TimeSpan? processingBudget = null, Action<JsonObject>? progress = null)
        { Phases.Add("partitions"); return Partition?.Invoke(ct) ?? Task.FromResult(new JsonObject()); }
        public Task PruneAccountCheckRowsAsync(Action<JsonObject, bool> progress, CancellationToken ct) => Task.CompletedTask;
        internal static JsonObject Page(string cursor, Guid after, string status = "complete") => new() {
            ["status"] = status, [cursor] = after.ToString(), ["selected_count"] = 1L, ["deleted_count"] = 0L,
            ["held_count"] = 1L, ["payloads_cleared"] = 0L, ["held_reasons"] = new JsonObject { ["quarantine"] = 1L }
        };
        public Task<JsonObject> RetainInboxAsync(DateTime cutoff, DateTime afterReceivedAt, Guid after, int limit, CancellationToken ct) { Phases.Add("inbox"); InboxCalls.Add((cutoff,after,limit)); InboxReceived.Add(afterReceivedAt); return Inbox?.Invoke(ct) ?? Task.FromResult(InboxResults.Count>0 ? InboxResults.Dequeue() : Page("last_scanned_packet_id",after)); }
        public Task<JsonObject> RetainReceiptsAsync(DateTime cutoff, Guid after, int limit, CancellationToken ct) { Phases.Add("receipts"); ReceiptCalls.Add((cutoff,after,limit)); return Task.FromResult(ReceiptResults.Count>0 ? ReceiptResults.Dequeue() : Page("last_scanned_packet_id",after)); }
        public Task<long?> PruneFileAuditCheckReceiptsAsync(int limit, CancellationToken ct)
        {
            Phases.Add("file-audit-check-receipts");
            return Task.FromResult(FileAuditPruneResults.TryDequeue(out var count) ? count : 0L);
        }
        public Task<JsonObject> RetainOutboxAsync(DateTime cutoff, Guid after, int limit, CancellationToken ct) { Phases.Add("outbox"); OutboxCalls.Add((cutoff,after,limit)); return Task.FromResult(OutboxResults.Count>0 ? OutboxResults.Dequeue() : Page("last_scanned_job_id",after)); }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
    static readonly DateTime Now = new(2026,11,16,0,0,0,DateTimeKind.Utc);

    [Fact]
    public async Task Busy_receipts_yield_and_retry_the_same_page_without_counting_it_twice()
    {
        using var state = new State();
        var session = new Session();
        var cursor = Guid.NewGuid();
        session.ReceiptResults.Enqueue(Session.Page("last_scanned_packet_id",cursor,"partial"));
        session.ReceiptResults.Enqueue(Session.Page("last_scanned_packet_id",cursor,"retry"));
        session.ReceiptResults.Enqueue(Session.Page("last_scanned_packet_id",Guid.NewGuid()));
        var pauses = new List<TimeSpan>();
        var worker = new StorageLifecycleWorker(session, state.Files, () => Now,
            (pause, _) => { pauses.Add(pause); return Task.CompletedTask; });
        var result = await worker.CycleAsync(new(), TestContext.Current.CancellationToken);
        Assert.True(Assert.Single(pauses) > TimeSpan.Zero);
        Assert.Equal(new[] { Guid.Empty, cursor, cursor }, session.ReceiptCalls.Select(c => c.After));
        Assert.Equal(2, LifecycleJson.Number(result,"receipt_rows_scanned"));
        Assert.Equal(2, LifecycleJson.Number(result,"receipt_rows_held"));
    }

    [Fact]
    public async Task Full_cycle_runs_hot_window_retention_and_prunes_file_audit_receipts_in_batches()
    {
        using var state = new State();
        var session = new Session();
        session.FileAuditPruneResults.Enqueue(2);
        session.FileAuditPruneResults.Enqueue(1);
        var result = await new StorageLifecycleWorker(session, state.Files, () => Now)
            .CycleAsync(new(BatchSize: 2), TestContext.Current.CancellationToken);
        Assert.Equal("ok", result["status"]?.ToString());
        Assert.Contains("snapshots", session.Phases);
        Assert.True(session.Phases.IndexOf("snapshots") < session.Phases.IndexOf("partitions"));
        Assert.Contains("partitions", session.Phases);
        Assert.Equal(Now.AddDays(-7), Assert.Single(session.InboxCalls).Cutoff);
        Assert.Equal(Now.AddDays(-7), Assert.Single(session.ReceiptCalls).Cutoff);
        Assert.Equal(Now.AddDays(-1), Assert.Single(session.OutboxCalls).Cutoff);
        Assert.Equal(3L, LifecycleJson.Number(result, "file_audit_check_receipts_deleted_count"));
        Assert.Equal(2, session.Phases.Count(phase => phase == "file-audit-check-receipts"));
    }
    [Fact]
    public async Task Short_cycle_drains_outbox_without_running_partition_or_receipt_retention()
    {
        using var state = new State(); var session = new Session();
        var worker = new StorageLifecycleWorker(session, state.Files, () => Now);
        await worker.CycleAsync(new(), TestContext.Current.CancellationToken, inboxOnly: true);
        Assert.Equal(new[] { "inbox", "outbox" }, session.Phases);
        Assert.Equal(Now.AddDays(-1), Assert.Single(session.OutboxCalls).Cutoff);
    }
    [Fact]
    public async Task Busy_table_at_startup_is_retried_at_once_and_does_not_read_the_inbox_again()
    {
        using var state = new State(); var session = new Session();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        DateTime now = Now;
        session.Inbox = _ =>
        {
            now = now.AddMinutes(10);
            return Task.FromResult(Session.Page("last_scanned_packet_id", Guid.NewGuid()));
        };
        int attempts = 0;
        session.Partition = _ => ++attempts == 1
            ? throw new Npgsql.PostgresException("synthetic", "ERROR", "ERROR", "55P03")
            : Task.FromResult(new JsonObject());
        var waits = new List<TimeSpan>();
        var worker = new StorageLifecycleWorker(session, state.Files, () => now, (wait, token) =>
        {
            waits.Add(wait);
            now += wait;
            if (attempts == 2) stop.Cancel();
            token.ThrowIfCancellationRequested();
            return Task.CompletedTask;
        }, heartbeatDelay: (_, token) => Task.Delay(Timeout.Infinite, token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => worker.RunAsync(new(), _ => { }, stop.Token));
        Assert.Equal(TimeSpan.FromSeconds(StorageLifecycleWorker.LockRetrySeconds), waits[0]);
        Assert.Equal(TimeSpan.FromSeconds(StorageLifecycleWorker.InboxIntervalSeconds), waits[1]);
        Assert.Single(session.InboxCalls);
    }

    [Theory]
    [InlineData(10, 3, 5)]
    [InlineData(0, 20, 26)]
    public async Task Long_inbox_pass_rests_while_other_queue_work_keeps_its_schedule(int passMinutes, int least, int most)
    {
        using var state = new State(); var session = new Session();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        DateTime now = Now;
        session.Inbox = _ =>
        {
            now = now.AddMinutes(passMinutes);
            return Task.FromResult(Session.Page("last_scanned_packet_id", Guid.NewGuid()));
        };
        var outputs = new List<JsonObject>();
        var worker = new StorageLifecycleWorker(session, state.Files, () => now, (wait, token) =>
        {
            now += wait;
            if (now >= Now.AddHours(5.5)) stop.Cancel();
            token.ThrowIfCancellationRequested();
            return Task.CompletedTask;
        }, heartbeatDelay: (_, token) => Task.Delay(Timeout.Infinite, token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => worker.RunAsync(new(), outputs.Add, stop.Token));
        Assert.InRange(session.InboxCalls.Count, least, most);
        Assert.InRange(session.OutboxCalls.Count, 15, 26);
        // A cycle without a pass still reports the last one.
        Assert.All(outputs.Where(o => o["status"]?.ToString() == "ok"),
            o => Assert.Equal("complete", o["agent_inbox_retention"]?["status"]?.ToString()));
    }
    [Fact]
    public async Task Queues_drain_more_than_fifty_batches_and_aggregate_holds_without_stalling_other_lanes()
    {
        using var state = new State(); var session = new Session();
        for (int n=1;n<=60;n++) session.InboxResults.Enqueue(Session.Page("last_scanned_packet_id",Guid.Parse($"00000000-0000-4000-8000-{n:000000000000}"),"partial"));
        var result = await new StorageLifecycleWorker(session,state.Files,()=>Now).CycleAsync(new(BatchSize:2),TestContext.Current.CancellationToken);
        Assert.Equal(61,session.InboxCalls.Count); Assert.All(session.InboxCalls,c=>Assert.Equal(2,c.Limit));
        Assert.Single(session.ReceiptCalls); Assert.Single(session.OutboxCalls);
        Assert.Equal(61,LifecycleJson.Number(result["agent_inbox_retention"]!["held_reasons"]!.AsObject(),"quarantine"));
    }
    [Fact]
    public async Task Long_inbox_pass_writes_progress_before_completion_and_never_sleeps_between_batches()
    {
        using var state = new State(); var session = new Session();
        for (int n = 1; n <= 21; n++) {
            var page = Session.Page("last_scanned_packet_id", Guid.Parse($"00000000-0000-4000-8000-{n:000000000000}"), "partial");
            page["selected_count"] = 3L; page["deleted_count"] = 1L; page["payloads_cleared"] = 1L;
            session.InboxResults.Enqueue(page);
        }
        var output = new List<JsonObject>();
        var worker = new StorageLifecycleWorker(session, state.Files, () => Now,
            delay: (_, _) => throw new InvalidOperationException("No sleep during a partial pass"));
        Assert.Equal(0, await worker.RunAsync(new(Once: true), r => {
            if (r["status"]?.ToString() == "partial") Assert.Empty(session.ReceiptCalls);
            output.Add((JsonObject)r.DeepClone());
        }, TestContext.Current.CancellationToken));
        var progress = output.Where(r => r["status"]?.ToString() == "partial").ToArray();
        Assert.NotEmpty(progress);
        Assert.All(progress, r => {
            long batches = LifecycleJson.Number(r, "inbox_retention_batches");
            Assert.Equal(batches * 3, LifecycleJson.Number(r, "inbox_rows_scanned"));
            Assert.Equal(batches, LifecycleJson.Number(r, "inbox_rows_deleted"));
            Assert.Equal(batches, LifecycleJson.Number(r, "inbox_payloads_cleared"));
            Assert.NotNull(r["agent_inbox_retention"]?["last_scanned_packet_id"]);
        });
        Assert.Equal("ok", output[^1]["status"]?.ToString());
    }
    [Fact]
    public async Task Inbox_forwards_the_received_cursor_with_microseconds_even_when_packet_ids_decrease()
    {
        using var state = new State(); var session = new Session();
        DateTime first = Now.AddTicks(1234560), last = first.AddTicks(10);
        var a = Guid.Parse("00000000-0000-4000-8000-000000000002");
        var b = Guid.Parse("00000000-0000-4000-8000-000000000001");
        var page = Session.Page("last_scanned_packet_id", a, "partial"); page["last_scanned_received_at"] = LifecycleJson.Iso(first);
        session.InboxResults.Enqueue(page);
        page = Session.Page("last_scanned_packet_id", b); page["last_scanned_received_at"] = LifecycleJson.Iso(last);
        session.InboxResults.Enqueue(page);
        var result = await new StorageLifecycleWorker(session, state.Files, () => Now).CycleAsync(new(), TestContext.Current.CancellationToken);
        Assert.Equal(first, session.InboxReceived[1]); Assert.Equal(a, session.InboxCalls[1].After);
        Assert.Equal(b.ToString(), result["agent_inbox_retention"]?["last_scanned_packet_id"]?.ToString());
        Assert.Equal(last, DateTime.Parse(result["agent_inbox_retention"]!["last_scanned_received_at"]!.ToString(), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal));
    }
    [Fact]
    public async Task Nonadvancing_queue_cursor_blocks_before_receipt_deletion()
    {
        using var state = new State(); var session = new Session(); session.InboxResults.Enqueue(Session.Page("last_scanned_packet_id",Guid.Empty,"partial"));
        var error=await Assert.ThrowsAsync<LifecycleBlocked>(()=>new StorageLifecycleWorker(session,state.Files).CycleAsync(new(),TestContext.Current.CancellationToken));
        Assert.Equal("inbox_retention_cursor_did_not_advance",error.Message); Assert.Empty(session.ReceiptCalls);
    }
    [Theory] [InlineData("inbox")] [InlineData("receipts")] [InlineData("outbox")]
    public async Task Missing_schema_skips_only_its_queue(string lane)
    {
        using var state = new State(); var session = new Session();
        var queue=lane=="inbox"?session.InboxResults:lane=="receipts"?session.ReceiptResults:session.OutboxResults;
        string key=lane=="receipts"?"receipt":lane;
        queue.Enqueue(LifecycleJson.Result("blocked",key+"_retention_schema_not_ready"));
        var result=await new StorageLifecycleWorker(session,state.Files).CycleAsync(new(),TestContext.Current.CancellationToken);
        Assert.Equal("ok",result["status"]?.ToString()); Assert.Single(session.InboxCalls); Assert.Single(session.ReceiptCalls); Assert.Single(session.OutboxCalls);
    }
    [Fact]
    public async Task Once_persists_watermark_digest_and_source_free_error()
    {
        using var state=new State(); var session=new Session(); JsonObject? output=null;
        Assert.Equal(0,await new StorageLifecycleWorker(session,state.Files,()=>Now).RunAsync(new(Once:true),r=>output=r,TestContext.Current.CancellationToken));
        Assert.Equal("completed",output!["phase"]?.ToString()); Assert.NotNull(output["last_successful_watermark"]);
        string digest=output["result_digest"]!.ToString(); output.Remove("result_digest"); Assert.Equal(digest,LifecycleJson.Hash(output).ToLowerInvariant());
        session.Partition=_=>throw new IOException("password=private AD");
        Assert.Equal(2,await new StorageLifecycleWorker(session,state.Files,()=>Now).RunAsync(new(Once:true),r=>output=r,TestContext.Current.CancellationToken));
        Assert.DoesNotContain("private",output!.ToJsonString()); Assert.Equal("purge_verification_or_io_failed",output["reason"]?.ToString());
        Assert.Equal("complete", output["agent_inbox_retention"]?["status"]?.ToString());
        Assert.NotNull(output["last_successful_watermark"]);
    }
    [Fact]
    public async Task Measures_database_size_at_startup_and_at_six_hour_intervals()
    {
        using var state = new State();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        DateTime clock = Now;
        var session = new Session();
        session.DatabaseSize = () => Task.FromResult(clock == Now ? 1024L : 0L);
        var worker = new StorageLifecycleWorker(session, state.Files, () => clock, delay: (wait, _) =>
        {
            clock += wait;
            if (clock > Now.AddHours(6)) stop.Cancel();
            return Task.CompletedTask;
        });
        var samples = new List<long>();
        Assert.Equal(0, await worker.RunAsync(new(), _ =>
        {
            var sample = state.Files.Read("storage-database-usage.json")!;
            samples.Add(LifecycleJson.Number(sample, "database_bytes"));
        }, stop.Token));
        Assert.Equal(2, session.DatabaseSizeReads);
        Assert.Equal(25, samples.Count);
        Assert.All(samples.Take(24), bytes => Assert.Equal(1024L, bytes));
        Assert.Equal(0L, samples[^1]);
        Assert.Equal(LifecycleJson.Iso(Now.AddHours(6)), state.Files.Read("storage-database-usage.json")!["observed_at_utc"]!.ToString());
    }

    [Fact]
    public async Task Problem_auto_close_runs_hourly_across_worker_restarts()
    {
        using var state = new State();
        state.Files.Write("problem-autoclose-last.json", new JsonObject
        {
            ["started_at_utc"] = LifecycleJson.Iso(Now.AddMinutes(-1))
        });
        var session = new Session();
        var ct = TestContext.Current.CancellationToken;
        async Task Run(DateTime now) => Assert.Equal(0, await new StorageLifecycleWorker(session, state.Files, () => now)
            .RunAsync(new(Once: true), _ => { }, ct));

        await Run(Now);
        await Run(Now.AddMinutes(15));
        await Run(Now.AddHours(1));
        Assert.Equal(new[] { Now, Now.AddHours(1) }, session.AutoCloseRuns);
    }

    [Fact]
    public async Task Failed_auto_close_is_reported_and_retried_on_the_next_cycle()
    {
        using var state = new State();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        DateTime clock = Now;
        var session = new Session();
        session.AutoClose = () => session.AutoCloseRuns.Count == 1
            ? Task.FromException(new PostgresException("fixture permission denied", "ERROR", "ERROR", "42501"))
            : Task.CompletedTask;
        var output = new List<JsonObject>();
        var worker = new StorageLifecycleWorker(session, state.Files, () => clock, delay: (wait, _) =>
        {
            clock += wait;
            if (output.Count == 2) stop.Cancel();
            return Task.CompletedTask;
        });

        Assert.Equal(0, await worker.RunAsync(new(), result =>
        {
            output.Add(result);
            if (output.Count == 1)
            {
                var failure = state.Files.Read("storage-lifecycle-last.json")!;
                Assert.Equal("failed", LifecycleJson.Text(failure, "status"));
                Assert.Equal("problem_autoclose", LifecycleJson.Text(failure, "active_phase"));
                Assert.Equal("purge_permission_denied", LifecycleJson.Text(failure, "reason"));
            }
        }, stop.Token));
        Assert.Equal(new[] { Now, Now.AddMinutes(5) }, session.AutoCloseRuns);
        Assert.Equal("ok", LifecycleJson.Text(output[1], "status"));
        Assert.Contains(session.Beats, beat => beat.Status == "failed" && beat.Phase == "error"
            && LifecycleJson.Text(beat.Details, "reason") == "purge_permission_denied");
    }

    [Fact]
    public async Task Failed_database_measurement_preserves_previous_size_and_does_not_stop_retention()
    {
        using var state = new State();
        var session = new Session { DatabaseSize = () => Task.FromException<long>(new TimeoutException()) };
        var previous = new JsonObject { ["database_bytes"] = 1024L, ["observed_at_utc"] = LifecycleJson.Iso(Now.AddHours(-3)) };
        state.Files.Write("storage-database-usage.json", previous);
        Assert.Equal(0, await new StorageLifecycleWorker(session, state.Files, () => Now)
            .RunAsync(new(Once: true), _ => { }, TestContext.Current.CancellationToken));
        Assert.Contains("partitions", session.Phases);
        Assert.Equal(1, session.DatabaseSizeReads);
        Assert.True(JsonNode.DeepEquals(previous, state.Files.Read("storage-database-usage.json")));
    }

    [Fact]
    public async Task Process_lock_conflict_does_not_touch_storage()
    {
        using var state=new State(); var session=new Session {ProcessLock=false};
        Assert.Equal(9,await new StorageLifecycleWorker(session,state.Files).RunAsync(new(Once:true),_=>{},TestContext.Current.CancellationToken));
        Assert.Equal(0, session.DatabaseSizeReads);
        Assert.Empty(session.Phases); Assert.Empty(Directory.GetFiles(state.Path));
    }
    [Fact]
    public async Task Lost_process_lock_blocks_retention()
    {
        using var state=new State(); var session=new Session {LostLock=true};
        await Assert.ThrowsAsync<LifecycleBlocked>(()=>new StorageLifecycleWorker(session,state.Files).CycleAsync(new(),TestContext.Current.CancellationToken));
        Assert.Empty(session.Phases);
    }
    [Fact]
    public async Task First_pass_heartbeats_require_new_completed_work()
    {
        using var state = new State();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        var session = new Session();
        state.Files.Write("storage-lifecycle-last.json", new JsonObject { ["status"] = "ok", ["inbox_retention_batches"] = 9 });
        var batches = Channel.CreateUnbounded<TaskCompletionSource<JsonObject>>();
        session.Inbox = ct =>
        {
            var batch = new TaskCompletionSource<JsonObject>(TaskCreationOptions.RunContinuationsAsynchronously);
            Assert.True(batches.Writer.TryWrite(batch));
            return batch.Task.WaitAsync(ct);
        };
        var ticks = Channel.CreateUnbounded<TaskCompletionSource>();
        var worker = new StorageLifecycleWorker(session, state.Files, () => Now, heartbeatDelay: (_, ct) =>
        {
            var tick = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Assert.True(ticks.Writer.TryWrite(tick));
            return tick.Task.WaitAsync(ct);
        });
        var run = worker.RunAsync(new(Once: true), _ => Assert.Fail("No finished cycle"), stop.Token);
        try
        {
            var batch = await batches.Reader.ReadAsync(stop.Token);
            var tick = await ticks.Reader.ReadAsync(stop.Token);
            async Task Pulse()
            {
                tick.SetResult();
                tick = await ticks.Reader.ReadAsync(stop.Token);
            }

            await Pulse();
            Assert.Equal("starting", Assert.Single(session.Beats).Status);

            batch.SetResult(Session.Page("last_scanned_packet_id", Guid.NewGuid(), "partial"));
            batch = await batches.Reader.ReadAsync(stop.Token);
            await Pulse();
            var beat = session.Beats[1];
            Assert.Equal("running", beat.Status);
            Assert.Equal("agent_inbox_retention", LifecycleJson.Text(beat.Details, "active_phase"));
            Assert.Equal(1L, LifecycleJson.Number(beat.Details, "inbox_retention_batches"));
            Assert.Empty(session.ReceiptCalls);

            await Pulse();
            Assert.Equal(2, session.Beats.Count);

            batch.SetResult(Session.Page("last_scanned_packet_id", Guid.NewGuid(), "partial"));
            await batches.Reader.ReadAsync(stop.Token);
            await Pulse();
            Assert.Equal(2L, LifecycleJson.Number(session.Beats[2].Details, "inbox_retention_batches"));
        }
        finally
        {
            await stop.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run);
        }
    }
    [Fact]
    public async Task Heartbeat_invalid_operation_reports_stage_and_retries()
    {
        using var state = new State();
        var ct = TestContext.Current.CancellationToken;
        var attempts = new List<JsonObject>();
        var diagnostics = new List<string>();
        var session = new Session { Publish = (phase, details, _) => {
            if (phase == "processing") {
                attempts.Add((JsonObject)details.DeepClone());
                if (attempts.Count == 1) {
                    var error = new InvalidOperationException("synthetic failure");
                    error.Data[typeof(Failure)] = new Failure(Operation.execute, phase);
                    throw error;
                }
            }
            return Task.CompletedTask;
        } };
        var batches = Channel.CreateUnbounded<TaskCompletionSource<JsonObject>>();
        session.Inbox = stop =>
        {
            var batch = new TaskCompletionSource<JsonObject>(TaskCreationOptions.RunContinuationsAsynchronously);
            Assert.True(batches.Writer.TryWrite(batch));
            return batch.Task.WaitAsync(stop);
        };
        var ticks = Channel.CreateUnbounded<TaskCompletionSource>();
        var delays = new List<TimeSpan>();
        var worker = new StorageLifecycleWorker(session, state.Files, () => Now, heartbeatDelay: (delay, stop) =>
        {
            delays.Add(delay);
            var tick = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Assert.True(ticks.Writer.TryWrite(tick));
            return tick.Task.WaitAsync(stop);
        }) { HeartbeatDiagnostic = diagnostics.Add };
        var run = worker.RunAsync(new(Once: true), _ => { }, ct);
        (await batches.Reader.ReadAsync(ct)).SetResult(Session.Page("last_scanned_packet_id", Guid.NewGuid(), "partial"));
        var last = await batches.Reader.ReadAsync(ct);
        var pulse = await ticks.Reader.ReadAsync(ct);
        pulse.SetResult();
        pulse = await ticks.Reader.ReadAsync(ct);
        Assert.Single(session.Beats);
        pulse.SetResult();
        await ticks.Reader.ReadAsync(ct);
        Assert.All(delays, delay => Assert.Equal(TimeSpan.FromSeconds(30), delay));
        Assert.True(JsonNode.DeepEquals(attempts[0], attempts[1]));
        Assert.Equal(["starting", "running"], session.Beats.Select(beat => beat.Status));
        last.SetResult(Session.Page("last_scanned_packet_id", Guid.NewGuid()));
        Assert.Equal(0, await run);
        Assert.Contains("partitions", session.Phases);
        var line = Assert.Single(diagnostics);
        Assert.StartsWith("storage_lifecycle_heartbeat_failed:InvalidOperationException:-", line);
        Assert.Contains("requested_phase=processing effective_phase=processing active_phase=agent_inbox_retention operation=execute", line);
        Assert.DoesNotContain("synthetic", line);
        Assert.Equal("completed", session.Beats.Last().Details["phase"]?.ToString());
    }

    sealed class StageFault(Operation target, Exception error)
    {
        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
        internal void Inject(Operation current)
        {
            if (current == target) throw error;
        }
    }

    [Fact]
    public async Task Heartbeat_reports_runtime_failure_stage()
    {
        var ct = TestContext.Current.CancellationToken;
        using var state = new State();
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        foreach (var stage in Enum.GetValues<Operation>()) {
            var original = new InvalidOperationException("synthetic", new IOException());
            await using var runtime = new LifecycleRuntime(
                key => key == "ADLOG_PG_DSN" ? fixture.Dsn("sli_storage_lifecycle_login") : null,
                state.Files) { HeartbeatStage = new StageFault(stage, original).Inject };
            var error = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                runtime.HeartbeatAsync("running", "processing", 30, new(), ct));
            Assert.Same(original, error);
            Assert.Equal(new Failure(stage, "processing"), error.Data[typeof(Failure)]);
            var line = StorageLifecycleWorker.HeartbeatMessage(error, "processing", new());
            Assert.Contains("InvalidOperationException:IOException", line);
            Assert.Contains($"operation={stage} ", line);
            Assert.Contains("site=StageFault.Inject ", line);
        }
    }

    [Fact]
    public async Task Heartbeat_reports_effective_lock_phase()
    {
        using var state = new State();
        await using var runtime = new LifecycleRuntime(
            key => key == "ADLOG_PG_DSN" ? "Host=example.test;Database=test;Username=test;Password=synthetic" : null,
            state.Files) { HeartbeatStage = stage => {
                if (stage == Operation.open_connection) throw new InvalidOperationException();
            } };
        runtime.WaitingForLock(true);
        var lines = new List<string>();
        var worker = new StorageLifecycleWorker(runtime, state.Files) { HeartbeatDiagnostic = lines.Add };
        Assert.False(await worker.TryHeartbeatAsync("running", "processing", 30,
            new() { ["active_phase"] = "partition_retention" }, TestContext.Current.CancellationToken));
        Assert.Contains("requested_phase=processing effective_phase=waiting_for_lock active_phase=partition_retention operation=open_connection", Assert.Single(lines));
    }

    [Fact]
    public async Task Heartbeat_redacts_untrusted_details()
    {
        const string secret = "password=synthetic\r\nSELECT private FROM packets";
        var error = new InvalidOperationException(secret, new IOException(secret, new Exception(secret)));
        error.Data[typeof(Failure)] = new Failure((Operation)999, secret);
        error.Data["sql"] = secret;
        using var state = new State();
        var lines = new List<string>();
        var session = new Session { Publish = (_, _, _) => throw error };
        var worker = new StorageLifecycleWorker(session, state.Files) { HeartbeatDiagnostic = lines.Add };
        Assert.False(await worker.TryHeartbeatAsync(secret, secret, 30, new() { ["phase"] = secret }, TestContext.Current.CancellationToken));
        var line = Assert.Single(lines);
        Assert.True(line.Length <= 512);
        Assert.DoesNotMatch(@"[\r\n]|password|synthetic|SELECT|private|packets", line);
        Assert.Contains("InvalidOperationException:IOException requested_phase=- effective_phase=- result_phase=- operation=-", line);
    }

    [Fact]
    public async Task Heartbeat_missing_symbols_and_details_are_safe()
    {
        var error = new InvalidOperationException();
        error.Data[typeof(Failure)] = "untrusted";
        Assert.EndsWith("effective_phase=- active_phase=- operation=- site=- line=-",
            StorageLifecycleWorker.HeartbeatMessage(error, "processing", new() { ["active_phase"] = new JsonObject() }));
        using var state = new State();
        var session = new Session { Publish = (phase, _, _) => phase == "sleep" ? Task.FromException(error) : Task.CompletedTask };
        var lines = new List<string>();
        var worker = new StorageLifecycleWorker(session, state.Files) { HeartbeatDiagnostic = lines.Add };
        Assert.Equal(0, await worker.RunAsync(new(Once: true), _ => { }, TestContext.Current.CancellationToken));
        Assert.Contains("result_phase=completed", Assert.Single(lines));
        Assert.Contains("partitions", session.Phases);
    }

    [Fact]
    public async Task Heartbeat_cancellation_is_propagated()
    {
        using var state = new State();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        var session = new Session { Publish = (_, _, ct) => Task.Delay(Timeout.Infinite, ct) };
        var lines = new List<string>();
        var worker = new StorageLifecycleWorker(session, state.Files) { HeartbeatDiagnostic = lines.Add };
        var task = worker.TryHeartbeatAsync("running", "processing", 30, new(), stop.Token);
        stop.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task);
        Assert.Empty(lines);
    }

    [Fact]
    public async Task Heartbeat_failure_does_not_change_purge_failure_reporting()
    {
        using var state = new State();
        var session = new Session {
            Partition = _ => throw new IOException(),
            Publish = (phase, _, _) => phase == "error" ? throw new NpgsqlException("synthetic") : Task.CompletedTask
        };
        var lines = new List<string>();
        var worker = new StorageLifecycleWorker(session, state.Files) { HeartbeatDiagnostic = lines.Add };
        Assert.Equal(2, await worker.RunAsync(new(Once: true), _ => { }, TestContext.Current.CancellationToken));
        var result = state.Files.Read("storage-lifecycle-last.json")!;
        Assert.Equal("purge_verification_or_io_failed", result["reason"]?.ToString());
        Assert.Equal("IOException", result["error_type"]?.ToString());
        Assert.Contains("result_phase=failed", Assert.Single(lines));
        Assert.DoesNotContain("purge", lines[0]);
    }
    [Fact]
    public async Task Shutdown_cancels_pending_partition_work_without_writing_success()
    {
        using var state=new State(); var session=new Session();
        using var stop=CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        session.Partition=async ct=>{ stop.Cancel(); await Task.Delay(Timeout.Infinite,ct); return new JsonObject(); };
        await Assert.ThrowsAnyAsync<OperationCanceledException>(()=>new StorageLifecycleWorker(session,state.Files).RunAsync(new(Once:true),_=>Assert.Fail("No finished cycle"),stop.Token));
        Assert.Null(state.Files.Read("storage-lifecycle-last.json"));
    }

}
