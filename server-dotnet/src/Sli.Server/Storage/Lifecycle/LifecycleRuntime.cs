using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;
using Sli.Server.Agents.SnapshotPublication;

namespace Sli.Server.Storage.Lifecycle;

internal sealed partial class LifecycleRuntime : ILifecycleSession
{
    readonly NpgsqlDataSource source;
    readonly string databaseMeasurementConnection;
    readonly Func<string, string?> get;
    readonly LifecycleFiles files;
    NpgsqlConnection? locked;
    NpgsqlDataSource? maintenance;
    readonly HashSet<string> locks = new(StringComparer.Ordinal);
    readonly string workerId = $"storage-lifecycle-{Environment.MachineName}-{Environment.ProcessId}";
    readonly DateTime started = DateTime.UtcNow;
    string? lastSuccess;
    int waitingForLock;
    internal void WaitingForLock(bool value) => Volatile.Write(ref waitingForLock,value ? 1 : 0);
    internal LifecycleRuntime(Func<string, string?> get, LifecycleFiles files)
    {
        this.get = get; this.files = files;
        if (!GpoWorkerConfiguration.TryCreateNamed(get, ReadSecret, "ADLOG_PG_DSN", "ADLOG_PG_PASSWORD", "sli_storage_lifecycle", 180, out string? dsn)) throw new LifecycleBlocked("postgres_dsn_not_configured");
        var cs = new NpgsqlConnectionStringBuilder(dsn!) { Pooling = false, Multiplexing = false,
            CommandTimeout = 0, Options = "-c role=adlog_storage_lifecycle_worker -c statement_timeout=0 -c lock_timeout=0" };
        source = NpgsqlDataSource.Create(cs.ConnectionString);
        // The native login owns CONNECT. The retention role selected on the pinned
        // connection does not. Sample under the same login on a separate read-only connection.
        cs.ApplicationName = "sli_storage_database_usage";
        cs.Timeout = 5;
        cs.CommandTimeout = 5;
        cs.Options = "-c default_transaction_read_only=on -c statement_timeout=5000";
        databaseMeasurementConnection = cs.ConnectionString;
    }
    public async Task<(long Bytes, long? HotBytes, DateTime? OldestHot)> ReadDatabaseSizeAsync(CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));
        await using var connection = new NpgsqlConnection(databaseMeasurementConnection);
        await connection.OpenAsync(deadline.Token);
        await using var command = new NpgsqlCommand("select pg_catalog.pg_database_size(pg_catalog.current_database())", connection);
        if (await command.ExecuteScalarAsync(deadline.Token) is not long bytes || bytes < 0)
            throw new InvalidDataException("database_usage_unavailable");
        try
        {
            // Retention drops whole UTC-day partitions. Use the oldest partition
            // with allocated heap pages, ignoring precreated empty partitions.
            command.CommandText = """
                select sum(pg_catalog.pg_total_relation_size(p.relid))::bigint,
                       min(case when c.relname ~ '^event_hot_d[0-9]{8}$'
                                     and pg_catalog.pg_relation_size(p.relid) > 0
                                then pg_catalog.to_date(right(c.relname, 8), 'YYYYMMDD')
                           end)::timestamp at time zone 'UTC'
                from pg_catalog.pg_partition_tree('public.event_hot') p
                join pg_catalog.pg_class c on c.oid = p.relid
                where p.isleaf
                """;
            await using var reader = await command.ExecuteReaderAsync(deadline.Token);
            if (await reader.ReadAsync(deadline.Token) && !reader.IsDBNull(0) && !reader.IsDBNull(1))
                return (bytes, reader.GetInt64(0), reader.GetDateTime(1));
        }
        catch (Exception error) when (!ct.IsCancellationRequested &&
            error is NpgsqlException or TimeoutException or OperationCanceledException)
        {
            // A missing hot-volume sample must not discard the database-size observation.
        }
        return (bytes, null, null);
    }

    internal async Task<long?> ReadDailyIngestAsync(CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        await using var connection = await Maintenance().OpenConnectionAsync(deadline.Token);
        await using var command = new NpgsqlCommand("""
            select coalesce(sum(quota_payload_bytes),0)::bigint from public.sli_agent_packet_inbox
            where received_at >= now() - interval '24 hours' and received_at <= now()
            """, connection) { CommandTimeout = 5 };
        return await command.ExecuteScalarAsync(deadline.Token) as long?;
    }

    internal static byte[] ReadSecret(string path)
    {
        using var stream = File.OpenRead(path); byte[] bytes = new byte[65537]; int n = 0, read;
        while (n < bytes.Length && (read = stream.Read(bytes, n, bytes.Length - n)) > 0) n += read;
        if (n > 65536) throw new ArgumentException("secret_too_large"); return bytes[..n];
    }
    internal static string? Secret(Func<string, string?> get, string name)
    {
        string? path = get(name + "_FILE"), value = get(name);
        if (path is null) return value;
        if (string.IsNullOrEmpty(path) || !string.IsNullOrEmpty(value)) throw new ArgumentException("secret_configuration_invalid");
        string result = new UTF8Encoding(false, true).GetString(ReadSecret(path)).TrimEnd('\r', '\n');
        if (result.Length == 0 || result.Contains('\0')) throw new ArgumentException("secret_configuration_invalid"); return result;
    }
    NpgsqlDataSource Maintenance()
    {
        if (maintenance is not null) return maintenance;
        if (!GpoWorkerConfiguration.TryCreateNamed(get, ReadSecret, "ADLOG_STORAGE_LIFECYCLE_DELETE_DSN", "ADLOG_STORAGE_LIFECYCLE_DELETE_PASSWORD", "sli_storage_lifecycle_delete", 180, out string? dsn))
            throw new LifecycleBlocked("storage_lifecycle_delete_credentials_required");
        var cs = new NpgsqlConnectionStringBuilder(dsn!) { Pooling = false, Multiplexing = false,
            CommandTimeout = 0, Options = "-c role=adlog_storage_lifecycle_delete -c statement_timeout=0 -c lock_timeout=0" };
        maintenance = NpgsqlDataSource.Create(cs.ConnectionString); return maintenance;
    }
    public async Task<bool> TryLockAsync(string name, CancellationToken ct)
    {
        if (locked is not null) await EnsureLocksAsync(ct);
        if (locks.Contains(name)) return true;
        locked ??= await source.OpenConnectionAsync(ct);
        if (!await LifecyclePostgres.Lock(locked, name, ct)) return false;
        locks.Add(name); return true;
    }
    public Task EnsureLocksAsync(CancellationToken ct) => VerifyLocksAsync(locked, locks, ct);
    internal static async Task VerifyLocksAsync(NpgsqlConnection? connection, IReadOnlyCollection<string> names, CancellationToken ct)
    {
        if (connection?.State != System.Data.ConnectionState.Open || names.Count == 0)
            throw new LifecycleBlocked("storage_lifecycle_lock_lost");
        try
        {
            // Probe the original pinned backend and its locks; never reacquire on a replacement connection.
            await using var command = new NpgsqlCommand("""
                select count(*)=@count from pg_locks
                where locktype='advisory' and pid=pg_backend_pid() and granted and objsubid=1
                  and ((classid::bigint << 32) | objid::bigint) in (select hashtext(name)::bigint from unnest(@names::text[]) name)
                """, connection) { CommandTimeout = 0 };
            command.Parameters.AddWithValue("count", names.Count);
            command.Parameters.AddWithValue("names", names.ToArray());
            if (await command.ExecuteScalarAsync(ct) is not true) throw new LifecycleBlocked("storage_lifecycle_lock_lost");
        }
        catch (Exception error) when (error is NpgsqlException or InvalidOperationException || error is OperationCanceledException && !ct.IsCancellationRequested)
        { throw new LifecycleBlocked("storage_lifecycle_lock_lost"); }
    }
    public async Task ReleaseLockAsync(string name, CancellationToken ct)
    {
        if (!locks.Remove(name)) return;
        if (locked?.State != System.Data.ConnectionState.Open) return;
        await using var cmd = new NpgsqlCommand("select pg_advisory_unlock(hashtext(@name))", locked); cmd.Parameters.AddWithValue("name", name);
        try { if (await cmd.ExecuteScalarAsync(ct) is not true) throw new LifecycleBlocked("storage_lifecycle_lock_lost"); }
        catch (NpgsqlException) { /* A disconnected backend has already released its session locks. */ }
    }
    internal enum HeartbeatOperation { build_details, open_connection, prepare_command, serialize_bind, execute, dispose_command, dispose_connection }
    internal sealed record HeartbeatFailure(HeartbeatOperation Operation, string Phase);
    internal Action<HeartbeatOperation>? HeartbeatStage { get; init; }

    public async Task HeartbeatAsync(string status, string phase, int interval, JsonObject result, CancellationToken ct)
    {
        var operation = HeartbeatOperation.build_details;
        void Enter(HeartbeatOperation stage)
        {
            operation = stage;
            HeartbeatStage?.Invoke(stage);
        }

        async ValueTask DisposeResourceAsync(IAsyncDisposable resource, HeartbeatOperation stage)
        {
            // Successful cleanup during unwinding must leave the original stage intact.
            try {
                await resource.DisposeAsync();
                HeartbeatStage?.Invoke(stage);
            }
            catch { operation = stage; throw; }
        }

        try {
            Enter(HeartbeatOperation.build_details);
            var details = HeartbeatDetails(ref phase, result);
            Enter(HeartbeatOperation.open_connection);
            var db = await source.OpenConnectionAsync(ct);
            try {
                Enter(HeartbeatOperation.prepare_command);
                var cmd = new NpgsqlCommand("""
                    insert into runtime_worker_heartbeats(worker_name,worker_id,process_pid,status,phase,expected_interval_seconds,details_json,started_at,heartbeat_at,updated_at)
                    values('storage_lifecycle',@worker,@pid,@status,@phase,@interval,@details,@started,now(),now())
                    on conflict(worker_name) do update set worker_id=excluded.worker_id,process_pid=excluded.process_pid,status=excluded.status,
                      phase=excluded.phase,expected_interval_seconds=excluded.expected_interval_seconds,details_json=excluded.details_json,
                      started_at=case when runtime_worker_heartbeats.worker_id=excluded.worker_id then runtime_worker_heartbeats.started_at else excluded.started_at end,
                      heartbeat_at=now(),updated_at=now()
                    """, db);
                try {
                    Enter(HeartbeatOperation.serialize_bind);
                    cmd.Parameters.AddWithValue("worker", workerId); cmd.Parameters.AddWithValue("pid", Environment.ProcessId); cmd.Parameters.AddWithValue("status", status); cmd.Parameters.AddWithValue("phase", phase);
                    cmd.Parameters.AddWithValue("interval", interval); cmd.Parameters.AddWithValue("details", NpgsqlDbType.Jsonb, LifecycleJson.Canonical(details)); cmd.Parameters.AddWithValue("started", started);
                    Enter(HeartbeatOperation.execute);
                    await cmd.ExecuteNonQueryAsync(ct);
                }
                finally { await DisposeResourceAsync(cmd, HeartbeatOperation.dispose_command); }
            }
            finally { await DisposeResourceAsync(db, HeartbeatOperation.dispose_connection); }
        }
        catch (Exception error) when (!ct.IsCancellationRequested) {
            try { error.Data[typeof(HeartbeatFailure)] = new HeartbeatFailure(operation, phase); }
            catch { /* Diagnostic metadata is best effort. */ }
            throw;
        }
    }

    JsonObject HeartbeatDetails(ref string phase, JsonObject result)
    {
        if (phase == "sleep" && LifecycleJson.Text(result, "status") is "ok" or "disabled") lastSuccess = result["ended_at_utc"]?.ToString();
        var details = new JsonObject {
            ["policy"] = "postgres_partitions",
            ["process_status"] = "running", ["lifecycle_phase"] = phase == "processing" ? "processing" : LifecycleJson.Text(result, "phase") == "completed" ? "not_due" : LifecycleJson.Text(result, "phase"),
            ["last_cycle_status"] = LifecycleJson.Text(result, "status") is "ok" or "disabled" ? "success" : result["status"]?.DeepClone(),
            ["last_cycle_reason"] = (result["reason"] ?? result["warning_reason"])?.DeepClone(), ["last_cycle_started_at"] = result["started_at_utc"]?.DeepClone(),
            ["last_cycle_completed_at"] = result["ended_at_utc"]?.DeepClone(), ["last_result_digest"] = result["result_digest"]?.DeepClone(), ["last_result_phase"] = result["phase"]?.DeepClone(),
            ["last_success_at"] = lastSuccess, ["last_error_type"] = result["error_type"]?.DeepClone(),
            ["last_blocked_phase"] = result["blocked_phase"]?.DeepClone(), ["last_blocked_step"] = result["blocked_step"]?.DeepClone(),
            ["last_successful_watermark"] = result["last_successful_watermark"]?.DeepClone(), ["watermark_updated_at"] = result["watermark_updated_at"]?.DeepClone(),
            ["active_phase"] = result["active_phase"]?.DeepClone(),
            ["journal_hours_refreshed"] = result["journal_hours_refreshed"]?.DeepClone(),
            ["account_check_cleanup"] = result["account_check_cleanup"]?.DeepClone(),
            ["file_audit_retention"] = result["file_audit_retention"]?.DeepClone(),
            ["file_audit_check_receipts_deleted_count"] = result["file_audit_check_receipts_deleted_count"]?.DeepClone(),
            ["file_audit_observations_selected_count"] = result["file_audit_observations_selected_count"]?.DeepClone(),
            ["file_audit_observations_copied_count"] = result["file_audit_observations_copied_count"]?.DeepClone(),
            ["file_audit_observations_deleted_count"] = result["file_audit_observations_deleted_count"]?.DeepClone(),
            ["file_audit_observations_held_count"] = result["file_audit_observations_held_count"]?.DeepClone(),

            ["agent_inbox_retention"] = result["agent_inbox_retention"]?.DeepClone(),
            ["inbox_retention_batches"] = result["inbox_retention_batches"]?.DeepClone(),
            ["inbox_rows_scanned"] = result["inbox_rows_scanned"]?.DeepClone(),
            ["inbox_rows_deleted"] = result["inbox_rows_deleted"]?.DeepClone(),
            ["inbox_rows_held"] = result["inbox_rows_held"]?.DeepClone(),
            ["inbox_payloads_cleared"] = result["inbox_payloads_cleared"]?.DeepClone(),
            ["agent_receipt_retention"] = result["agent_receipt_retention"]?.DeepClone(),
            ["receipt_retention_batches"] = result["receipt_retention_batches"]?.DeepClone(),
            ["receipt_rows_scanned"] = result["receipt_rows_scanned"]?.DeepClone(),
            ["receipt_rows_deleted"] = result["receipt_rows_deleted"]?.DeepClone(),
            ["receipt_rows_held"] = result["receipt_rows_held"]?.DeepClone(),
            ["semantic_outbox_retention"] = result["semantic_outbox_retention"]?.DeepClone(),
            ["outbox_retention_batches"] = result["outbox_retention_batches"]?.DeepClone(),
            ["outbox_rows_scanned"] = result["outbox_rows_scanned"]?.DeepClone(),
            ["outbox_rows_deleted"] = result["outbox_rows_deleted"]?.DeepClone(),
            ["outbox_rows_held"] = result["outbox_rows_held"]?.DeepClone(),
            ["retention_retained_reasons"] = result["retention_retained_reasons"]?.DeepClone(),
            ["partitions"] = result["partitions"]?.DeepClone(),
            ["capacity_evidence"] = Capacity()
        };
        if (DateTime.TryParse(result["ended_at_utc"]?.ToString(), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal, out var ended)) details["result_age_seconds"] = Math.Max(0, (long)(DateTime.UtcNow - ended).TotalSeconds);
        if (Volatile.Read(ref waitingForLock) != 0) {
            phase = "waiting_for_lock";
            details["lifecycle_phase"] = phase;
        }
        return details;
    }
    JsonObject Capacity()
    {
        try {
            var drive = new DriveInfo(Path.GetPathRoot(files.Root)!);
            return new JsonObject { ["status"] = "known", ["read_only"] = true, ["disk_free_bytes"] = drive.AvailableFreeSpace, ["free_bytes"] = drive.AvailableFreeSpace, ["total_bytes"] = drive.TotalSize, ["free_percent"] = 100.0 * drive.AvailableFreeSpace / drive.TotalSize };
        } catch { return new JsonObject { ["status"] = "unknown", ["reason"] = "capacity_evidence_unavailable" }; }
    }
    internal static async Task<int> HistoryDaysAsync(NpgsqlConnection db, NpgsqlTransaction? tx,
        Func<string, string?> get, CancellationToken ct)
    {
        var setting = await LifecyclePostgres.Rows(db, tx, "select value from public.storage_lifecycle_setting_v319", ct);
        string configured = setting.Count > 0 ? LifecycleJson.Text(setting.Single(), "value") : get("SLI_AD_SNAPSHOT_HISTORY_DAYS") ?? "365";
        if (!int.TryParse(configured, NumberStyles.None, CultureInfo.InvariantCulture, out int days) || days is < 7 or > 3650)
            throw new LifecycleBlocked("ad_snapshot_history_days_must_be_7_to_3650");
        return days;
    }

    public async Task<JsonObject> ExpirePartitionsAsync(DateTime now, int batch, CancellationToken ct,
        TimeSpan? processingBudget = null, Action<JsonObject>? progress = null)
    {
        long started = System.Diagnostics.Stopwatch.GetTimestamp();
        int Days(string name, int fallback) => LifecycleConfiguration.EventRetentionDays(get, name, fallback)
            ?? throw new LifecycleBlocked("storage_retention_days_invalid");
        var day = now.ToUniversalTime().Date;
        await using var reader = await source.OpenConnectionAsync(ct);
        int hot = await HotRetentionDaysAsync(reader, ct), cold = Days("ColdRetentionDays", 365);
        if (cold < hot) throw new LifecycleBlocked("storage_retention_days_invalid");
        int snapshots = await HistoryDaysAsync(reader, null, get, ct);
        // Keep AD history until expiry can verify the retained comparisons. Event cutoffs still apply.
        var hold = new DateTime(2, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        await using var db = await Maintenance().OpenConnectionAsync(ct);
        var hotCutoff = day.AddDays(-hot);
        await using var processingReady = new NpgsqlCommand(
            "select to_regprocedure('public.advance_hot_processing_retention548(timestamptz)') is not null", db);
        bool processHot = await processingReady.ExecuteScalarAsync(ct) is true;
        if (processHot)
            await LifecyclePostgres.Execute(db, null, "select public.advance_hot_processing_retention548(@hot)", ct, ("hot", hotCutoff));
        var rows = await LifecyclePostgres.Rows(db, null,
            "select * from public.expire_short_storage_partitions342(@hot,@cold,@snapshots)", ct,
            ("hot", hotCutoff), ("cold", day.AddDays(-cold)), ("snapshots", hold));
        var result = rows.Single();
        result["history_days"] = snapshots;
        result["snapshot_expiry"] = "proof_required";
        await using var ready = new NpgsqlCommand(
            "select to_regprocedure('public.prune_account_detection_pending455(timestamptz,integer)') is not null", db);
        if (await ready.ExecuteScalarAsync(ct) is true)
        {
            await using var prune = new NpgsqlCommand("select public.prune_account_detection_pending455(@hot,@batch)", db);
            prune.Parameters.AddWithValue("hot", hotCutoff);
            prune.Parameters.AddWithValue("batch", batch);
            long count, deleted = 0;
            do
            {
                await EnsureLocksAsync(ct);
                count = (long)(await prune.ExecuteScalarAsync(ct))!;
                deleted += count;
            } while (count == batch);
            result["account_detection_pending_deleted"] = deleted;
        }
        await using var journalReady = new NpgsqlCommand(
            "select to_regprocedure('public.prune_agent_journal_gaps763(timestamptz,integer)') is not null", db);
        if (await journalReady.ExecuteScalarAsync(ct) is true)
        {
            await using var prune = new NpgsqlCommand("select public.prune_agent_journal_gaps763(@cold,@batch)", db);
            int pageSize = Math.Clamp(batch, 1, 1000);
            prune.Parameters.AddWithValue("cold", day.AddDays(-cold));
            prune.Parameters.AddWithValue("batch", pageSize);
            long count, deleted = 0;
            do
            {
                await EnsureLocksAsync(ct);
                count = (long)(await prune.ExecuteScalarAsync(ct))!;
                deleted += count;
            } while (count == pageSize);
            result["agent_journal_gaps_deleted"] = deleted;
        }
        await using var sysmonReady = new NpgsqlCommand(
            "select to_regprocedure('public.prune_workstation_sysmon610(timestamptz,integer)') is not null", db);
        if (await sysmonReady.ExecuteScalarAsync(ct) is true)
        {
            await using var prune = new NpgsqlCommand("select public.prune_workstation_sysmon610(@cold,@batch)", db);
            int pageSize = Math.Clamp(batch, 1, 1000);
            prune.Parameters.AddWithValue("cold", day.AddDays(-cold));
            prune.Parameters.AddWithValue("batch", pageSize);
            long count, deleted = 0;
            do
            {
                await EnsureLocksAsync(ct);
                count = (long)(await prune.ExecuteScalarAsync(ct))!;
                deleted += count;
            } while (count == pageSize);
            result["workstation_sysmon_events_deleted"] = deleted;
        }
        await using var hardwareReady = new NpgsqlCommand(
            "select to_regprocedure('public.prune_workstation_hardware465(timestamptz,integer)') is not null", db);
        if (await hardwareReady.ExecuteScalarAsync(ct) is true)
        {
            await using var prune = new NpgsqlCommand("select public.prune_workstation_hardware465(@cold,@batch)", db);
            int pageSize = Math.Clamp(batch, 1, 1000);
            prune.Parameters.AddWithValue("cold", day.AddDays(-cold));
            prune.Parameters.AddWithValue("batch", pageSize);
            long count, deleted = 0;
            do
            {
                await EnsureLocksAsync(ct);
                count = (long)(await prune.ExecuteScalarAsync(ct))!;
                deleted += count;
            } while (count == pageSize);
            result["workstation_hardware_changes_deleted"] = deleted;
        }
        await using var softwareReady = new NpgsqlCommand(
            "select to_regprocedure('public.prune_workstation_software566(timestamptz,timestamptz,integer)') is not null", db);
        if (await softwareReady.ExecuteScalarAsync(ct) is true)
        {
            await using var prune = new NpgsqlCommand("select public.prune_workstation_software566(@cold,@parts,@batch)", db);
            int pageSize = Math.Clamp(batch, 1, 1000);
            prune.Parameters.AddWithValue("cold", day.AddDays(-cold));
            prune.Parameters.AddWithValue("parts", day.AddDays(-7));
            prune.Parameters.AddWithValue("batch", pageSize);
            long count, deleted = 0;
            do
            {
                await EnsureLocksAsync(ct);
                count = (long)(await prune.ExecuteScalarAsync(ct))!;
                deleted += count;
            } while (count >= pageSize);
            result["workstation_software_rows_deleted"] = deleted;
        }
        if (processHot)
            await PruneHotProcessingAsync(db, hotCutoff, result, progress,
                processingBudget - System.Diagnostics.Stopwatch.GetElapsedTime(started), ct);
        await PrunePasswordEpisodesAsync(db, hotCutoff, result,
            processingBudget - System.Diagnostics.Stopwatch.GetElapsedTime(started), ct);
        await PruneQwSignalsAsync(db, hotCutoff, result, progress,
            processingBudget - System.Diagnostics.Stopwatch.GetElapsedTime(started), ct);
        await PruneAgentUpdatePackagesAsync(db, result, ct);
        return result;
    }

    private async Task PruneHotProcessingAsync(NpgsqlConnection db, DateTime cutoff, JsonObject result,
        Action<JsonObject>? progress, TimeSpan? budget, CancellationToken ct)
    {
        long started = System.Diagnostics.Stopwatch.GetTimestamp();
        var details = new JsonObject
        {
            ["status"] = "running", ["cutoff_utc"] = LifecycleJson.Iso(cutoff), ["max_batch_ms"] = 0.0,
            ["representations_deleted"] = 0L, ["representations_kept"] = 0L
        };
        result["hot_processing_retention"] = details;
        await using var prune = new NpgsqlCommand("""
            select * from public.prune_hot_processing548(@stage,@cutoff,4000,@time,@uuid,@id)
            """, db) { CommandTimeout = 0 };
        var stage = prune.Parameters.Add("stage", NpgsqlDbType.Text);
        prune.Parameters.AddWithValue("cutoff", cutoff);
        var time = prune.Parameters.Add("time", NpgsqlDbType.TimestampTz);
        var uuid = prune.Parameters.Add("uuid", NpgsqlDbType.Uuid);
        var id = prune.Parameters.Add("id", NpgsqlDbType.Bigint);
        foreach (string table in new[]
        {
            "canonical_action_evidence", "canonical_actions", "normalized_events", "storage_v2_event_identity_allocations"
        })
        {
            stage.Value = table;
            time.Value = DateTime.SpecifyKind(DateTime.MinValue, DateTimeKind.Utc);
            uuid.Value = Guid.Empty;
            id.Value = long.MinValue;
            details["table"] = table;
            var counts = new JsonObject
            {
                ["scanned"] = 0L, ["deleted"] = 0L, ["kept"] = 0L, ["busy"] = 0L, ["batches"] = 0L,
                ["max_batch_ms"] = 0.0
            };
            details[table] = counts;
            while (true)
            {
                if (budget is { } limit && System.Diagnostics.Stopwatch.GetElapsedTime(started) >= limit)
                {
                    details["status"] = "budget_used";
                    return;
                }
                await EnsureLocksAsync(ct);
                // Each call commits its own page, including both sides of an
                // allocation and representation pair.
                long batchStart = System.Diagnostics.Stopwatch.GetTimestamp();
                await using (var reader = await prune.ExecuteReaderAsync(ct))
                {
                    await reader.ReadAsync(ct);
                    int scanned = reader.GetInt32(0);
                    if (scanned == 0) break;
                    StorageLifecycleWorker.Add(counts, "scanned", scanned);
                    StorageLifecycleWorker.Add(counts, "deleted", reader.GetInt64(1));
                    StorageLifecycleWorker.Add(counts, "kept", reader.GetInt64(2));
                    StorageLifecycleWorker.Add(counts, "busy", reader.GetInt32(3));
                    StorageLifecycleWorker.Add(counts, "batches", 1);
                    time.Value = reader.GetDateTime(4);
                    uuid.Value = reader.GetGuid(5);
                    id.Value = reader.GetInt64(6);
                    details["cursor"] = new JsonArray(LifecycleJson.Iso((DateTime)time.Value),
                        ((Guid)uuid.Value).ToString("D"), JsonValue.Create((long)id.Value));
                    if (table == "storage_v2_event_identity_allocations")
                    {
                        StorageLifecycleWorker.Add(details, "representations_deleted", reader.GetInt64(7));
                        StorageLifecycleWorker.Add(details, "representations_kept", reader.GetInt64(8));
                    }
                }
                double elapsed = System.Diagnostics.Stopwatch.GetElapsedTime(batchStart).TotalMilliseconds;
                counts["max_batch_ms"] = Math.Max(counts["max_batch_ms"]!.GetValue<double>(), elapsed);
                details["max_batch_ms"] = Math.Max(details["max_batch_ms"]!.GetValue<double>(), elapsed);
                progress?.Invoke(result);
            }
        }
        details["status"] = "complete";
        details.Remove("table");
        details.Remove("cursor");
    }

    private async Task PruneQwSignalsAsync(NpgsqlConnection db, DateTime cutoff, JsonObject result,
        Action<JsonObject>? progress, TimeSpan? budget, CancellationToken ct)
    {
        await using var ready = new NpgsqlCommand(
            "select to_regprocedure('public.prune_qw_signals583(timestamptz,integer,timestamptz,text)') is not null", db);
        if (await ready.ExecuteScalarAsync(ct) is not true)
            return;
        long started = System.Diagnostics.Stopwatch.GetTimestamp();
        var details = new JsonObject
        {
            ["status"] = "running", ["cutoff_utc"] = LifecycleJson.Iso(cutoff),
            ["scanned"] = 0L, ["deleted"] = 0L, ["kept"] = 0L, ["busy"] = 0L, ["batches"] = 0L,
            ["jobs_deleted"] = 0L, ["results_deleted"] = 0L, ["steps_deleted"] = 0L, ["contributions_deleted"] = 0L,
            ["max_batch_ms"] = 0.0
        };
        result["qw_signal_retention"] = details;
        await using var prune = new NpgsqlCommand("""
            select * from public.prune_qw_signals583(@cutoff,1000,@time,@id)
            """, db) { CommandTimeout = 0 };
        prune.Parameters.AddWithValue("cutoff", cutoff);
        var time = prune.Parameters.Add("time", NpgsqlDbType.TimestampTz);
        var id = prune.Parameters.Add("id", NpgsqlDbType.Text);
        time.Value = DateTime.SpecifyKind(DateTime.MinValue, DateTimeKind.Utc);
        id.Value = string.Empty;
        while (true)
        {
            if (budget is { } limit && System.Diagnostics.Stopwatch.GetElapsedTime(started) >= limit)
            {
                details["status"] = "budget_used";
                return;
            }
            await EnsureLocksAsync(ct);
            long batchStart = System.Diagnostics.Stopwatch.GetTimestamp();
            await using (var reader = await prune.ExecuteReaderAsync(ct))
            {
                await reader.ReadAsync(ct);
                int scanned = reader.GetInt32(0);
                if (scanned == 0) break;
                StorageLifecycleWorker.Add(details, "scanned", scanned);
                StorageLifecycleWorker.Add(details, "deleted", reader.GetInt64(1));
                StorageLifecycleWorker.Add(details, "kept", reader.GetInt64(2));
                StorageLifecycleWorker.Add(details, "busy", reader.GetInt32(3));
                StorageLifecycleWorker.Add(details, "batches", 1);
                time.Value = reader.GetDateTime(4);
                id.Value = reader.GetString(5);
                StorageLifecycleWorker.Add(details, "jobs_deleted", reader.GetInt64(6));
                StorageLifecycleWorker.Add(details, "results_deleted", reader.GetInt64(7));
                StorageLifecycleWorker.Add(details, "steps_deleted", reader.GetInt64(8));
                StorageLifecycleWorker.Add(details, "contributions_deleted", reader.GetInt64(9));
                details["cursor"] = new JsonArray(LifecycleJson.Iso((DateTime)time.Value),
                    JsonValue.Create((string)id.Value));
            }
            double elapsed = System.Diagnostics.Stopwatch.GetElapsedTime(batchStart).TotalMilliseconds;
            details["max_batch_ms"] = Math.Max(details["max_batch_ms"]!.GetValue<double>(), elapsed);
            progress?.Invoke(result);
        }
        details["status"] = "complete";
        details.Remove("cursor");
    }

    private async Task PruneAgentUpdatePackagesAsync(NpgsqlConnection db, JsonObject result, CancellationToken ct)
    {
        await using var ready = new NpgsqlCommand(
            "select to_regprocedure('public.prune_agent_update_packages583(integer)') is not null", db);
        if (await ready.ExecuteScalarAsync(ct) is not true)
            return;
        await EnsureLocksAsync(ct);
        await using var prune = new NpgsqlCommand("select waves_completed,packages_pruned from public.prune_agent_update_packages583(3)", db);
        await using var reader = await prune.ExecuteReaderAsync(ct);
        if (await reader.ReadAsync(ct))
        {
            result["agent_update_package_retention"] = new JsonObject
            {
                ["waves_completed"] = reader.GetInt64(0),
                ["packages_pruned"] = reader.GetInt64(1)
            };
        }
    }

    public async Task PruneAccountCheckRowsAsync(Action<JsonObject, bool> progress, CancellationToken ct)
    {
        await using var db = await Maintenance().OpenConnectionAsync(ct);
        await using var ready = new NpgsqlCommand(
            "select to_regprocedure('public.account_check_cleanup_status461(text,boolean)') is not null", db);
        if (await ready.ExecuteScalarAsync(ct) is not true)
            return;

        var families = new[] { (Name: "decoy", Table: "public.semantic_account_decoy_checks"),
                               (Name: "watch", Table: "public.semantic_account_watch_checks") };
        var cleanup = new JsonObject { ["status"] = "running", ["deleted"] = 0L, ["remaining"] = 0L };
        async Task<JsonObject> Status(string family, bool count) => (await LifecyclePostgres.Rows(db, null,
            "select * from public.account_check_cleanup_status461(@family,@count)", ct,
            ("family", family), ("count", count))).Single();
        foreach (var (family, _) in families)
        {
            var status = await Status(family, true);
            long remaining = LifecycleJson.Number(status, "remaining");
            cleanup[family] = new JsonObject {
                ["status"] = status["vacuumed"]!.GetValue<bool>() ? "complete"
                    : status["complete"]!.GetValue<bool>() ? "vacuum_pending" : "pruning",
                ["deleted"] = 0L, ["remaining"] = remaining
            };
            StorageLifecycleWorker.Add(cleanup, "remaining", remaining);
        }
        progress(cleanup, true);

        for (long round = 1; ; round++)
        {
            bool pending = false, changed = false;
            foreach (var (family, table) in families)
            {
                var lane = cleanup[family]!.AsObject();
                string status = LifecycleJson.Text(lane, "status");
                if (status == "complete")
                    continue;

                await EnsureLocksAsync(ct);
                if (status == "vacuum_pending")
                {
                    lane["status"] = "vacuuming";
                    progress(cleanup, true);
                    // Avoid the exclusive lock used for heap tail truncation.
                    await using var vacuum = new NpgsqlCommand($"vacuum (analyze, truncate false) {table}", db);
                    await vacuum.ExecuteNonQueryAsync(ct);
                    await EnsureLocksAsync(ct);
                    await using var mark = new NpgsqlCommand("select public.mark_account_check_vacuumed461(@family)", db);
                    mark.Parameters.AddWithValue("family", family);
                    await mark.ExecuteNonQueryAsync(ct);
                    lane["status"] = "complete";
                    changed = true;
                    continue;
                }

                pending = true;
                // Each statement commits its page, including any seed cursor update.
                var page = (await LifecyclePostgres.Rows(db, null,
                    "select * from public.prune_account_check_rows460(@family,1000)", ct, ("family", family))).Single();
                long deleted = LifecycleJson.Number(page, "deleted");
                StorageLifecycleWorker.Add(lane, "deleted", deleted);
                StorageLifecycleWorker.Add(lane, "remaining", -deleted);
                StorageLifecycleWorker.Add(cleanup, "deleted", deleted);
                StorageLifecycleWorker.Add(cleanup, "remaining", -deleted);
                string next = "pruning";
                if (!page["more"]!.GetValue<bool>())
                {
                    // Migration 460 also returns more=false for busy checkpoints
                    // and when the scan wraps to pick up skipped rows.
                    var current = await Status(family, false);
                    next = current["complete"]!.GetValue<bool>() ? "vacuum_pending" : "retrying";
                }
                lane["status"] = next;
                changed |= status != next;
            }

            if (!pending)
                break;
            progress(cleanup, changed || round % 50 == 0);
            await Task.Delay(TimeSpan.FromMilliseconds(100), ct);
        }
        cleanup["status"] = "complete";
        progress(cleanup, true);
    }
    public Task<JsonObject> RetainInboxAsync(DateTime cutoff, DateTime afterReceivedAt, Guid after, int limit, CancellationToken ct) =>
        new InboxRetention(Maintenance(), files, WaitingForLock).RunAsync(cutoff, after, limit, ct, afterReceivedAt);
    public Task<JsonObject> RetainReceiptsAsync(DateTime cutoff, Guid after, int limit, CancellationToken ct) =>
        new ReceiptRetention(Maintenance(), files, WaitingForLock).RunAsync(cutoff, after, limit, ct);
    public async Task<long?> PruneFileAuditCheckReceiptsAsync(int limit, CancellationToken ct)
    {
        await using var db = await Maintenance().OpenConnectionAsync(ct);
        await using var ready = new NpgsqlCommand("select to_regprocedure('public.prune_file_audit_check_receipts431(integer)') is not null", db);
        if (await ready.ExecuteScalarAsync(ct) is not true)
            return null;
        await using var prune = new NpgsqlCommand("select public.prune_file_audit_check_receipts431(@limit)", db);
        prune.Parameters.AddWithValue("limit", limit);
        return (long)(await prune.ExecuteScalarAsync(ct))!;
    }
    public Task<JsonObject> RetainOutboxAsync(DateTime cutoff, Guid after, int limit, CancellationToken ct) =>
        new SemanticOutboxRetention(Maintenance(), files, get("ADLOG_SEMANTIC_RUNTIME_MODE")?.Trim() is { Length: > 0 } mode ? mode : Sli.Server.Semantic.SemanticRuntimeSettings.FindingsMode, WaitingForLock).RunAsync(cutoff, after, limit, ct);
    public async ValueTask DisposeAsync()
    {
        if (locked is not null) await locked.DisposeAsync();
        await source.DisposeAsync(); if (maintenance is not null) await maintenance.DisposeAsync();
    }
}
