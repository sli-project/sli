using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using NpgsqlTypes;
using Sli.Agent.Protocol;
using Sli.Server.Agents;
using Sli.Server.Agents.Ingress;
using Sli.Server.Storage.Lifecycle;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Storage;

public sealed class InboxPayloadRetentionPostgresTests
{
    internal static async Task<JsonObject> ReadHeartbeat(NpgsqlConnection db, string status, string phase, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("""
            select status, phase, details_json::text from public.runtime_worker_heartbeats
            where worker_name='storage_lifecycle'
            """, db);
        await using var row = await cmd.ExecuteReaderAsync(ct);
        Assert.True(await row.ReadAsync(ct));
        Assert.Equal(status, row.GetString(0));
        Assert.Equal(phase, row.GetString(1));
        var details = JsonNode.Parse(row.GetString(2))!.AsObject();
        Assert.Equal("postgres_partitions", details["policy"]!.GetValue<string>());
        Assert.Equal("running", details["process_status"]!.GetValue<string>());
        Assert.NotNull(details["capacity_evidence"]!["status"]);
        return details;
    }

    internal static async Task<JsonObject> PersistPartitions(LifecycleRuntime runtime, NpgsqlConnection db,
        JsonObject partitions, CancellationToken ct)
    {
        var state = new JsonObject { ["partitions"] = partitions.DeepClone(), ["status"] = "partial",
            ["active_phase"] = "partition_retention" };
        await runtime.HeartbeatAsync("running", "processing", 900, state, ct);
        var details = await ReadHeartbeat(db, "running", "processing", ct);
        Assert.Equal("partition_retention", details["active_phase"]!.GetValue<string>());
        Assert.Equal("partial", details["last_cycle_status"]!.GetValue<string>());
        Assert.True(JsonNode.DeepEquals(partitions, details["partitions"]));
        return details["partitions"]!.AsObject();
    }

    // Advance the real pulse once at each boundary and wait for it to park again.
    sealed class PulsedSession(LifecycleRuntime runtime, NpgsqlConnection db) : ILifecycleSession
    {
        TaskCompletionSource tick = NewSignal(), parked = NewSignal();
        static TaskCompletionSource NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal Task Delay(TimeSpan _, CancellationToken ct)
        {
            var wait = tick.Task.WaitAsync(ct);
            parked.TrySetResult();
            return wait;
        }

        internal async Task Pulse(CancellationToken ct)
        {
            var release = tick;
            tick = NewSignal();
            parked = NewSignal();
            release.SetResult();
            await parked.Task.WaitAsync(ct);
        }

        internal readonly Dictionary<string, JsonObject> Rows = new();
        public async Task HeartbeatAsync(string status, string phase, int interval, JsonObject result, CancellationToken ct)
        {
            await runtime.HeartbeatAsync(status, phase, interval, result, ct);
            var details = await ReadHeartbeat(db, status, phase, ct);
            string key = phase == "processing" ? details["active_phase"]!.GetValue<string>() : phase;
            Rows[key] = details;
            Assert.Equal(phase switch { "startup" => "starting", "sleep" => "idle", _ => "running" }, status);
            foreach (string field in new[] { "last_blocked_phase", "last_blocked_step", "last_error_type",
                "last_cycle_reason", "retention_retained_reasons", "file_audit_retention",
                "file_audit_observations_selected_count", "file_audit_observations_copied_count",
                "file_audit_observations_deleted_count", "file_audit_observations_held_count" })
            {
                Assert.True(details.ContainsKey(field), field);
                Assert.Null(details[field]);
            }
            Assert.Equal(phase == "processing" ? phase : phase == "sleep" ? "not_due" : LifecycleJson.Text(result, "phase"),
                details["lifecycle_phase"]!.GetValue<string>());
            Assert.Equal(result["status"]?.ToString() == "ok" ? "success" : result["status"]?.ToString(),
                details["last_cycle_status"]?.ToString());
            foreach (var field in result)
            {
                if (field.Key is "active_phase" or "journal_hours_refreshed" or "account_check_cleanup" or "partitions"
                    or "agent_inbox_retention" or "agent_receipt_retention" or "semantic_outbox_retention"
                    or "file_audit_check_receipts_deleted_count" or "retention_retained_reasons"
                    or "inbox_retention_batches" or "inbox_rows_scanned" or "inbox_rows_deleted" or "inbox_rows_held"
                    or "inbox_payloads_cleared" or "receipt_retention_batches" or "receipt_rows_scanned"
                    or "receipt_rows_deleted" or "receipt_rows_held" or "outbox_retention_batches"
                    or "outbox_rows_scanned" or "outbox_rows_deleted" or "outbox_rows_held")
                    Assert.True(JsonNode.DeepEquals(field.Value, details[field.Key]), key + "." + field.Key);
            }
        }

        public async Task EnsureLocksAsync(CancellationToken ct)
        {
            await runtime.EnsureLocksAsync(ct);
            await Pulse(ct);
        }

        public async Task<JsonObject> ExpirePartitionsAsync(DateTime now, int batch, CancellationToken ct,
            TimeSpan? processingBudget, Action<JsonObject>? progress)
        {
            var budget = TimeSpan.FromSeconds(5);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var result = await runtime.ExpirePartitionsAsync(now, batch, ct, budget, page =>
            {
                progress!(page);
                // Hold the first committed page through the actual processing budget.
                deadline.CancelAfter(budget);
                deadline.Token.WaitHandle.WaitOne();
                ct.ThrowIfCancellationRequested();
            });
            await Pulse(ct);
            return result;
        }

        public Task<JsonObject> ExpireAdSnapshotsAsync(DateTime now, int batch, CancellationToken ct, Action<JsonObject> progress) =>
            runtime.ExpireAdSnapshotsAsync(now, batch, ct, progress);
        public Task<bool> TryLockAsync(string name, CancellationToken ct) => runtime.TryLockAsync(name, ct);
        public Task ReleaseLockAsync(string name, CancellationToken ct) => runtime.ReleaseLockAsync(name, ct);
        public Task<(long Bytes, long? HotBytes, DateTime? OldestHot)> ReadDatabaseSizeAsync(CancellationToken ct) => runtime.ReadDatabaseSizeAsync(ct);
        public Task CloseInactiveProblemsAsync(DateTime now, Action<long> progress, CancellationToken ct) =>
            runtime.CloseInactiveProblemsAsync(now, progress, ct);
        public Task PruneJournalHoursAsync(DateTime now, CancellationToken ct) => runtime.PruneJournalHoursAsync(now, ct);
        public async Task PruneAccountCheckRowsAsync(Action<JsonObject, bool> progress, CancellationToken ct)
        {
            // File-audit cleanup hands off directly, with no intervening lock check.
            await Pulse(ct);
            await runtime.PruneAccountCheckRowsAsync(progress, ct);
        }
        public Task<JsonObject> RetainInboxAsync(DateTime cutoff, DateTime received, Guid after, int limit, CancellationToken ct) =>
            runtime.RetainInboxAsync(cutoff, received, after, limit, ct);
        public Task<JsonObject> RetainReceiptsAsync(DateTime cutoff, Guid after, int limit, CancellationToken ct) =>
            runtime.RetainReceiptsAsync(cutoff, after, limit, ct);
        public Task<long?> PruneFileAuditCheckReceiptsAsync(int limit, CancellationToken ct) =>
            runtime.PruneFileAuditCheckReceiptsAsync(limit, ct);
        public Task<JsonObject> RetainOutboxAsync(DateTime cutoff, Guid after, int limit, CancellationToken ct) =>
            runtime.RetainOutboxAsync(cutoff, after, limit, ct);
        public ValueTask DisposeAsync() => runtime.DisposeAsync();
    }

    [Fact]
    public async Task Worker_persists_each_phase_and_finishes_with_a_budget_limited_cursor()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await Seed(db, 2, 10, ct);
        await AdDcImportPerformanceTests.SeedProcessingRows(db, 1, 1, 0, 0, 0, ct);
        await PostCollectionPostgres.Sql(db, """
            insert into findings(id,fingerprint,rule_code,title,status,severity,last_seen_utc)
            values(1001,'sweep-1001','synthetic-rule','Synthetic problem','new','high',(now()-interval '15 days')::text)
            """, ct);
        using var state = new StorageLifecycleTests.State();
        await using var session = new PulsedSession(new LifecycleRuntime(key => key switch {
            "ADLOG_PG_DSN" => fixture.Dsn("sli_storage_lifecycle_login"),
            "ADLOG_STORAGE_LIFECYCLE_DELETE_DSN" => fixture.Dsn("sli_storage_lifecycle_delete_login"),
            _ => null
        }, state.Files), db);
        var errors = new List<string>();
        var worker = new StorageLifecycleWorker(session, state.Files, heartbeatDelay: session.Delay,
            refreshJournalHours: async (report, token) => { report!(3); await session.Pulse(token); })
            { HeartbeatDiagnostic = errors.Add };
        var lines = new List<JsonObject>();
        int exit = await worker.RunAsync(new(Once: true), line => {
            _ = LifecycleJson.Canonical(line);
            lines.Add(line);
        }, ct);
        Assert.Empty(errors);
        var final = lines.Last();
        Assert.True(exit == 0, final["reason"]?.ToString());
        var rows = session.Rows;
        Assert.NotNull(rows["startup"]);
        Assert.Equal(3, rows["journal_hourly_refresh"]["journal_hours_refreshed"]!.GetValue<int>());
        Assert.NotNull(rows["problem_autoclose"]);
        await using var finding = new NpgsqlCommand("select status from findings where id=1001", db);
        Assert.Equal("closed", await finding.ExecuteScalarAsync(ct));
        Assert.Equal(2, rows["agent_inbox_retention"]["inbox_rows_scanned"]!.GetValue<int>());
        Assert.NotNull(rows["agent_receipt_retention"]["receipt_rows_scanned"]);
        Assert.NotNull(rows["semantic_outbox_retention"]["outbox_rows_scanned"]);
        Assert.NotNull(rows["file_audit_check_receipt_retention"]["file_audit_check_receipts_deleted_count"]);
        Assert.Equal("complete", rows["account_check_cleanup"]["account_check_cleanup"]!["status"]!.GetValue<string>());
        const string hot = "hot_processing_retention";
        var page = rows["partition_retention"]["partitions"]![hot]!;
        Assert.Equal("running", page["status"]!.GetValue<string>());
        Assert.Equal(1L, page["cursor"]![2]!.GetValue<long>());
        var sleep = rows["sleep"];
        Assert.Equal("budget_used", sleep["partitions"]![hot]!["status"]!.GetValue<string>());
        Assert.True(JsonNode.DeepEquals(page["cursor"], sleep["partitions"]![hot]!["cursor"]));
        Assert.Equal("completed", sleep["last_result_phase"]!.GetValue<string>());
        Assert.Equal(final["started_at_utc"]!.ToString(), sleep["last_cycle_started_at"]!.ToString());
        Assert.Equal(final["ended_at_utc"]!.ToString(), sleep["last_cycle_completed_at"]!.ToString());
        Assert.Equal(final["ended_at_utc"]!.ToString(), sleep["last_success_at"]!.ToString());
        Assert.NotNull(sleep["result_age_seconds"]);
        Assert.Equal(final["cycle_id"]!.ToString(), sleep["last_successful_watermark"]!.ToString());
        Assert.Equal(final["watermark_updated_at"]!.ToString(), sleep["watermark_updated_at"]!.ToString());
        Assert.True(JsonNode.DeepEquals(final, state.Files.Read("storage-lifecycle-last.json")));
        var digest = final["result_digest"]!.GetValue<string>();
        Assert.Equal(digest, sleep["last_result_digest"]!.GetValue<string>());
        final.Remove("result_digest");
        Assert.Equal(digest, LifecycleJson.Hash(final).ToLowerInvariant());
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Worker_persists_schema_warning_lock_override_and_maintenance_failure()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        using var state = new StorageLifecycleTests.State();
        bool maintenance = true;
        LifecycleRuntime Runtime() => new(key => key switch {
            "ADLOG_PG_DSN" => fixture.Dsn("sli_storage_lifecycle_login"),
            "ADLOG_STORAGE_LIFECYCLE_DELETE_DSN" when maintenance => fixture.Dsn("sli_storage_lifecycle_delete_login"),
            _ => null
        }, state.Files);
        await PostCollectionPostgres.Sql(db,
            "revoke select on public.sli_agent_packet_quarantine from adlog_storage_lifecycle_delete", ct);
        await using (var runtime = Runtime())
        {
            var worker = new StorageLifecycleWorker(runtime, state.Files);
            Assert.Equal(0, await worker.RunAsync(new(Once: true), _ => { }, ct));
            var warning = await ReadHeartbeat(db, "warning", "sleep", ct);
            Assert.Equal("skipped", warning["agent_inbox_retention"]!["status"]!.GetValue<string>());
            Assert.Equal("inbox_retention_schema_not_ready", warning["last_cycle_reason"]!.GetValue<string>());
            runtime.WaitingForLock(true);
            await runtime.HeartbeatAsync("warning", "processing", 900, state.Files.Read("storage-lifecycle-last.json")!, ct);
            var waiting = await ReadHeartbeat(db, "warning", "waiting_for_lock", ct);
            Assert.Equal("waiting_for_lock", waiting["lifecycle_phase"]!.GetValue<string>());
            Assert.True(JsonNode.DeepEquals(warning["partitions"], waiting["partitions"]));
        }
        maintenance = false;
        await using var blocked = Runtime();
        Assert.Equal(2, await new StorageLifecycleWorker(blocked, state.Files).RunAsync(new(Once: true), _ => { }, ct));
        var failed = await ReadHeartbeat(db, "failed", "error", ct);
        Assert.Equal("failed", failed["last_result_phase"]!.GetValue<string>());
        Assert.Equal(nameof(LifecycleBlocked), failed["last_error_type"]!.GetValue<string>());
        Assert.Equal("storage_lifecycle_delete_credentials_required", failed["last_cycle_reason"]!.GetValue<string>());
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    static string Packet(int n) => $"00000000-0000-4000-8000-{n:000000000000}";
    internal static NpgsqlDataSource Deletion(SqlPostgresFixture fixture) => NpgsqlDataSource.Create(
        new NpgsqlConnectionStringBuilder(fixture.Dsn("sli_storage_lifecycle_delete_login")) {
            Options = "-c role=adlog_storage_lifecycle_delete", CommandTimeout = 0 }.ConnectionString);

    internal static async Task Seed(NpgsqlConnection db, int count, int days, CancellationToken ct, string module = "sli.windows.ad-dc", bool singleStream = false)
    {
        await using var command = new NpgsqlCommand("""
            insert into sli_agents(id,host_id,key_fingerprint,status)
            select ('10000000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,
              ('10000000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,repeat('a',64),
              case n when 2 then 'disabled' when 3 then 'replaced' else 'active' end from generate_series(1,3) n;
            insert into sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt,received_at)
            select ('10000000-0000-4000-8000-'||lpad((case when not @single_stream and n in (2,3) then n else 1 end)::text,12,'0'))::uuid,
              @module,n,('00000000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,repeat('a',64),
              jsonb_build_object('agent_id','10000000-0000-4000-8000-'||lpad((case when not @single_stream and n in (2,3) then n else 1 end)::text,12,'0'),
                'module_id',@module,'policy_revision','1','channel','transport','source_instance_id','synthetic','generation','1'),
              '{"status":"committed"}',now()-make_interval(days=>@days)+n*interval '1 microsecond'
            from generate_series(1,@count) n;
            insert into sli_agent_packet_inbox(packet_id,envelope,packet,event_rows,received_at,imported_at)
            select packet_id,envelope,
              '{"contract":"sli.collection-packet.v1","header":{"channel":"Security"},"context":{"ad_dc":{"read_error":"synthetic"}}}',
              '[{"record_id":1}]',received_at,received_at from sli_agent_receipts;
            """, db) { CommandTimeout = 0 };
        command.Parameters.AddWithValue("days", days); command.Parameters.AddWithValue("count", count);
        command.Parameters.AddWithValue("module", module);
        command.Parameters.AddWithValue("single_stream", singleStream);
        await command.ExecuteNonQueryAsync(ct);
    }

    static async Task<long> Count(NpgsqlConnection db, string predicate, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("select count(*) from sli_agent_packet_inbox where " + predicate, db);
        return (long)(await command.ExecuteScalarAsync(ct))!;
    }

    [Fact]
    public async Task First_cleanup_purges_superseded_imports_and_preserves_duplicate_detection()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = new NpgsqlConnection(fixture.Pg.ConnectionString);
        await db.OpenAsync(ct);
        await Seed(db, 0, 0, ct);
        var agent = Guid.Parse("10000000-0000-4000-8000-000000000001");
        var now = DateTimeOffset.UtcNow;
        var cutoff = now.UtcDateTime.AddDays(-7);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var cert = new CertificateRequest("CN=synthetic", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        SignedPacket Packet(long sequence, string channel) => Packets.Make(new EcdsaPacketSigner(key), agent.ToString(), sequence,
            new Sample("sli.windows.ad-dc", agent.ToString(), "ad-dc", "synthetic",
                new Cursor("record_id", (sequence - 1).ToString(CultureInfo.InvariantCulture)),
                new Cursor("record_id", sequence.ToString(CultureInfo.InvariantCulture)),
                new JsonObject {
                    ["contract"] = "sli.collection-packet.v1",
                    ["header"] = new JsonObject { ["channel"] = channel }
                }), now);
        var prior = Packet(1, "Security");
        var latest = Packet(2, "Security");
        var otherChannel = Packet(3, "System");
        var pending = Packet(4, "Security");
        using var state = new StorageLifecycleTests.State();
        await using var deletion = Deletion(fixture);
        var retention = new InboxRetention(deletion, state.Files);
        await using (var tx = await db.BeginTransactionAsync(ct)) {
            var ledger = new AgentPacketLedger(db, tx);
            foreach (var packet in new[] { prior, latest, otherChannel, pending })
                await ledger.StoreAsync(packet.Envelope, packet.Payload, new JsonArray(),
                    AgentReceipt.Make(packet.Envelope, "committed", null, now), ct);
            await tx.CommitAsync(ct);
        }
        await using (var tx = await db.BeginTransactionAsync(ct)) {
            await using var mark = new NpgsqlCommand("""
                update sli_agent_packet_inbox set imported_at=now() where packet_id<>@pending
                """, db, tx);
            mark.Parameters.AddWithValue("pending", Guid.Parse(pending.Envelope.PacketId));
            Assert.Equal(3, await mark.ExecuteNonQueryAsync(ct));
            Assert.Equal(0, LifecycleJson.Number(await retention.RunAsync(cutoff, Guid.Empty, 1000, ct), "deleted_count"));
            await tx.CommitAsync(ct);
        }
        Assert.Equal(1, LifecycleJson.Number(await retention.RunAsync(cutoff, Guid.Empty, 1000, ct), "deleted_count"));
        Assert.Equal(3, await Count(db, "true", ct));
        Assert.Equal(1, await Count(db, "imported_at is null", ct));
        Assert.Equal(0, await Count(db, $"packet_id='{prior.Envelope.PacketId}'", ct));
        Assert.Equal(0, LifecycleJson.Number(await retention.RunAsync(cutoff, Guid.Empty, 1000, ct), "deleted_count"));
        var service = new AgentPacketService(TimeProvider.System, AgentInboxLimits.FromEnvironment(_ => null),
            new AgentIngressDiagnostics(state.Path, NullLogger<AgentIngressDiagnostics>.Instance, TimeProvider.System));
        var identity = new AgentIdentity(agent, agent, new string('a', 64), "active");
        await using (var tx = await db.BeginTransactionAsync(ct)) {
            var duplicate = await service.ReceiveAsync(db, tx, identity, cert, prior.ToJson(), ct);
            Assert.Equal("duplicate", duplicate["status"]?.ToString());
            await tx.CommitAsync(ct);
        }
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task One_cycle_compacts_fifteen_thousand_imports_from_one_dc_stream()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture(); await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        const int packets = 15000;
        await Seed(db, packets, 1, ct, singleStream: true);
        await PostCollectionPostgres.Sql(db, $"""
            update sli_agent_packet_inbox
               set event_rows=jsonb_build_array(jsonb_build_object('record_id',1,'synthetic',repeat('x',40000)));
            update sli_agent_packet_inbox set imported_at=now() where packet_id='{Packet(1)}';
            """, ct);

        async Task<(long Rows, long Bytes, long Quota)> Measure()
        {
            await using var command = new NpgsqlCommand("""
                select count(*),sum(octet_length(packet::text)+octet_length(event_rows::text))::bigint,
                       sum(quota_payload_bytes)::bigint
                from sli_agent_packet_inbox where imported_at is not null
                """, db);
            await using var row = await command.ExecuteReaderAsync(ct);
            Assert.True(await row.ReadAsync(ct));
            return (row.GetInt64(0), row.GetInt64(1), row.GetInt64(2));
        }

        var before = await Measure();
        using var state = new StorageLifecycleTests.State();
        await using var runtime = new LifecycleRuntime(key => key switch {
            "ADLOG_PG_DSN" => fixture.Dsn("sli_storage_lifecycle_login"),
            "ADLOG_STORAGE_LIFECYCLE_DELETE_DSN" => fixture.Dsn("sli_storage_lifecycle_delete_login"),
            _ => null
        }, state.Files);
        Assert.True(await runtime.TryLockAsync(StorageLifecycleWorker.LockName, ct));
        var worker = new StorageLifecycleWorker(runtime, state.Files);
        var cycle = await worker.CycleAsync(new(), ct, inboxOnly: true);
        var after = await Measure();
        TestContext.Current.TestOutputHelper!.WriteLine($"Imported inbox before {before}, after {after} (rows, body bytes, quota bytes)");
        Assert.Equal(packets, before.Rows);
        Assert.True(before.Bytes >= 600_000_000);
        Assert.Equal(1, after.Rows);
        Assert.InRange(after.Bytes, 1, 128);
        Assert.InRange(after.Quota, after.Bytes, 2048);
        Assert.Equal(packets - 1, LifecycleJson.Number(cycle, "inbox_rows_deleted"));
        Assert.Equal(1, LifecycleJson.Number(cycle, "inbox_payloads_cleared"));
        Assert.Equal(1, await Count(db, $"packet_id='{Packet(packets)}' and collection_channel='Security' and collection_read_error", ct));

        var repeated = await worker.CycleAsync(new(), ct, inboxOnly: true);
        Assert.Equal(0, LifecycleJson.Number(repeated, "inbox_payloads_cleared"));
        // A newer committed import supersedes a previously compacted row.
        await PostCollectionPostgres.Sql(db, $"""
            insert into sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt,received_at)
            select agent_id,module_id,sequence+1,'{Packet(packets+1)}',envelope_sha256,envelope,receipt,now()
            from sli_agent_receipts where packet_id='{Packet(packets)}';
            insert into sli_agent_packet_inbox(packet_id,envelope,packet,event_rows,received_at,imported_at)
            select packet_id,envelope,jsonb_build_object('header',jsonb_build_object('channel','Security')),'[]',received_at,received_at
            from sli_agent_receipts where packet_id='{Packet(packets+1)}';
            """, ct);
        var next = await worker.CycleAsync(new(), ct, inboxOnly: true);
        Assert.Equal(1, LifecycleJson.Number(next, "inbox_rows_deleted"));
        Assert.Equal(1, await Count(db, $"packet_id='{Packet(packets+1)}'", ct));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Upgraded_worker_drains_the_backlog_at_startup_and_purges_new_imports_on_the_next_inbox_poll()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 391);
        await using var db = await fixture.Pg.OpenAsync(ct);
        const int backlog = 2300;
        await Seed(db, backlog + 3, 10, ct);
        // Pending and recent imports survive the first pass, even with old receipt timestamps.
        await PostCollectionPostgres.Sql(db, $"""
            update sli_agent_packet_inbox set imported_at=null where packet_id='{Packet(backlog+1)}';
            update sli_agent_packet_inbox set imported_at=now() where packet_id='{Packet(backlog+2)}';
            update sli_agent_packet_inbox set imported_at=now()+interval '1 day',
                packet=jsonb_set(packet,array['header','channel'],'"System"') where packet_id='{Packet(backlog+3)}';
            """, ct);
        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/392_ad_snapshot_schedule.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);

        using var state = new StorageLifecycleTests.State();
        await using var runtime = new LifecycleRuntime(key => key switch {
            "ADLOG_PG_DSN" => fixture.Dsn("sli_storage_lifecycle_login"),
            "ADLOG_STORAGE_LIFECYCLE_DELETE_DSN" => fixture.Dsn("sli_storage_lifecycle_delete_login"),
            _ => null
        }, state.Files);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var now = DateTime.UtcNow.AddDays(7).AddMinutes(-5);
        var cycles = new List<JsonObject>();
        var startupPauses = new List<TimeSpan>();
        var worker = new StorageLifecycleWorker(runtime, state.Files, () => now, delay: async (wait, token) => {
            // Receipt batches yield to intake before the first cycle finishes.
            if (cycles.Count == 0) {
                startupPauses.Add(wait);
                now = now.Add(wait);
                return;
            }
            if (cycles.Count == 2) { stop.Cancel(); return; }
            Assert.Equal(TimeSpan.FromMinutes(15), wait);
            Assert.Equal(3, await Count(db, "true", token));
            // Commit an import from a previously pending packet near the retention cutoff.
            await PostCollectionPostgres.Sql(db, $"""
                update sli_agent_packet_inbox set imported_at=now() where packet_id='{Packet(backlog+1)}';
                """, token);
            now = now.Add(wait);
        });

        Assert.Equal(0, await worker.RunAsync(new(), line => {
            if (line["contract"]?.ToString() != "sli.storage-lifecycle-progress.v1")
                cycles.Add(line);
        }, stop.Token));
        Assert.NotEmpty(startupPauses);
        Assert.All(startupPauses, pause => Assert.Equal(StorageLifecycleWorker.ReceiptPause, pause));
        Assert.Collection(cycles, startup => {
            Assert.Equal("ok", startup["status"]?.ToString());
            Assert.Equal(backlog, LifecycleJson.Number(startup, "inbox_rows_deleted"));
            Assert.True(LifecycleJson.Number(startup, "inbox_retention_batches") > 1);
        }, scheduled => {
            Assert.Equal("ok", scheduled["status"]?.ToString());
            Assert.Equal(true, scheduled["inbox_only"]?.GetValue<bool>());
            Assert.Equal(2, LifecycleJson.Number(scheduled, "inbox_rows_deleted"));
        });
        Assert.Equal(1, await Count(db, "true", ct));
        Assert.Equal(1, await Count(db, $"packet_id='{Packet(backlog+3)}'", ct));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Inbox_and_receipts_complete_after_legacy_events_are_removed()
    {
        var ct=TestContext.Current.CancellationToken;
        await using var fixture=new SqlPostgresFixture(); await fixture.StartAsync(ct);
        await using var db=new NpgsqlConnection(fixture.Pg.ConnectionString); await db.OpenAsync(ct);
        await Seed(db,1,10,ct);
        await using(var absent=new NpgsqlCommand("select to_regclass('events_v2_core') is null and to_regclass('event_facts_v2') is null",db))
            Assert.Equal(true,await absent.ExecuteScalarAsync(ct));
        using var state=new StorageLifecycleTests.State(); await using var deletion=Deletion(fixture);
        var inbox=await new InboxRetention(deletion,state.Files).RunAsync(DateTime.UtcNow.AddDays(-7),Guid.Empty,1000,ct);
        Assert.Equal(1,LifecycleJson.Number(inbox,"deleted_count"));
        // The seed intentionally does not attest its envelope hash. Confirm it
        // before testing receipt compaction's independent legacy-free locks.
        await using(var read=new NpgsqlCommand("select jsonb_set(jsonb_set(envelope,'{packet_id}',to_jsonb(packet_id::text)),'{sequence}',to_jsonb(sequence))::text from sli_agent_receipts",db)) {
            string envelope=(string)(await read.ExecuteScalarAsync(ct))!;
            await using var update=new NpgsqlCommand("update sli_agent_receipts set envelope=cast(@envelope as jsonb),envelope_sha256=@hash",db);
            update.Parameters.AddWithValue("envelope",envelope);
            update.Parameters.AddWithValue("hash",Sli.Agent.Protocol.Packets.Digest(System.Text.Json.Nodes.JsonNode.Parse(envelope)!));
            await update.ExecuteNonQueryAsync(ct);
        }
        var receipts=await new ReceiptRetention(deletion,state.Files).RunAsync(DateTime.UtcNow.AddDays(-7),Guid.Empty,1000,ct);
        Assert.Equal("complete",receipts["status"]?.ToString());
        Assert.Equal(1,LifecycleJson.Number(receipts,"deleted_count"));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Imported_bodies_expire_before_receipts_holds_survive_and_released_holds_are_retried()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture(); await fixture.StartAsync(ct);
        await using var db = new NpgsqlConnection(fixture.Pg.ConnectionString); await db.OpenAsync(ct);
        await Seed(db, 8, 0, ct, "sli.windows-eventlog");
        await PostCollectionPostgres.Sql(db, """
            update sli_agent_packet_inbox set imported_at=null where packet_id='00000000-0000-4000-8000-000000000002';
            update sli_agents set status='active';
            insert into sli_agent_packet_quarantine(packet_id,reason_code,event_ordinal)
              values('00000000-0000-4000-8000-000000000003','source_event_allocation_hash_mismatch',0);
            insert into sli_plugin_file_audit.retention_holds(hold_id,packet_id,reason_code)
              values(gen_random_uuid(),'00000000-0000-4000-8000-000000000004','synthetic');
            update sli_agent_receipts set receipt='{}' where sequence=5;
            update sli_agent_receipts set module_id='sli.file-audit',envelope=jsonb_set(envelope,'{module_id}','"sli.file-audit"') where sequence in (6,7);
            update sli_agent_packet_inbox i set envelope=r.envelope from sli_agent_receipts r where r.packet_id=i.packet_id and r.sequence in (6,7);
            insert into sli_plugin_file_audit.payload_expirations(packet_id,events,expired_at)
              values('00000000-0000-4000-8000-000000000007','[]',now());
            """, ct);
        using var state = new StorageLifecycleTests.State(); await using var deletion = Deletion(fixture);
        var retention = new InboxRetention(deletion, state.Files);
        var result = await retention.RunAsync(DateTime.UtcNow.AddDays(-7), Guid.Empty, 1000, ct);
        Assert.Equal("complete", result["status"]?.ToString());
        Assert.Equal(2, LifecycleJson.Number(result, "payloads_cleared"));
        Assert.Equal(0, LifecycleJson.Number(result, "deleted_count"));
        Assert.Equal(6, await Count(db, "packet is not null and event_rows is not null", ct));
        Assert.Equal(8, await Count(db, "true", ct));
        Assert.Equal(0, await Count(db, "quota_payload_bytes is null or quota_payload_bytes<1024", ct));
        Assert.Equal(2, LifecycleJson.Number(result["held_reasons"]!.AsObject(), "file_payload_pending"));
        Assert.Equal(0, LifecycleJson.Number(await retention.RunAsync(DateTime.UtcNow.AddDays(-7), Guid.Empty, 1000, ct), "payloads_cleared"));

        // The inbox's generated fields change with NULL packet. Readers must use
        // the original durable stream metadata, including header-only channels.
        await using (var metadata = new NpgsqlCommand("select collection_channel,collection_read_error from sli_agent_stream_receipts where packet_id=@packet", db)) {
            metadata.Parameters.AddWithValue("packet", Guid.Parse(Packet(1)));
            await using var reader = await metadata.ExecuteReaderAsync(ct);
            Assert.True(await reader.ReadAsync(ct)); Assert.Equal("Security", reader.GetString(0)); Assert.True(reader.GetBoolean(1));
        }
        string query = await File.ReadAllTextAsync(Path.Combine(PostCollectionPostgres.Repository(), "server-dotnet/src/Sli.Server/Workspace/streams.sql"), ct);
        await using (var latest = new NpgsqlCommand(query, db)) {
            latest.Parameters.AddWithValue("requested", NpgsqlDbType.Jsonb,
                """[{"agent_id":"10000000-0000-4000-8000-000000000001","module_id":"sli.windows-eventlog","revision":"1","channel":"Security","snapshot":false}]""");
            await using var reader = await latest.ExecuteReaderAsync(ct);
            Assert.True(await reader.ReadAsync(ct)); Assert.False(reader.IsDBNull(reader.GetOrdinal("last_packet_at")));
            Assert.True(reader.GetBoolean(reader.GetOrdinal("read_error")));
        }
        await PostCollectionPostgres.Sql(db, "delete from sli_plugin_file_audit.retention_holds", ct);
        Assert.Equal(1, LifecycleJson.Number(await retention.RunAsync(DateTime.UtcNow.AddDays(-7), Guid.Empty, 1000, ct), "payloads_cleared"));
        await PostCollectionPostgres.Sql(db, "update sli_agent_packet_inbox set received_at=now()-interval '10 days',imported_at=case when imported_at is not null then now()-interval '10 days' end", ct);
        Assert.Equal(3, LifecycleJson.Number(await retention.RunAsync(DateTime.UtcNow.AddDays(-7), Guid.Empty, 1000, ct), "deleted_count"));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Backlog_drains_in_committed_batches_skips_busy_rows_and_preserves_unimported_retired_agents()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture(); await fixture.StartAsync(ct);
        await using var db = new NpgsqlConnection(fixture.Pg.ConnectionString); await db.OpenAsync(ct);
        await Seed(db, 6000, 10, ct);
        await PostCollectionPostgres.Sql(db, """
            update sli_agent_packet_inbox set imported_at=null where packet_id in (
              '00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000002','00000000-0000-4000-8000-000000000003');
            update sli_agent_packet_inbox set module_disabled_at=now()-interval '9 days'
              where packet_id='00000000-0000-4000-8000-000000000001';
            insert into sli_plugin_file_audit.payload_expirations(packet_id,events,expired_at)
              values('00000000-0000-4000-8000-000000000001','[]',now());
            insert into sli_agent_packet_quarantine(packet_id,reason_code,event_ordinal)
              values('00000000-0000-4000-8000-000000000004','source_event_allocation_hash_mismatch',0);
            """, ct);
        await using var busy = new NpgsqlConnection(fixture.Pg.ConnectionString); await busy.OpenAsync(ct);
        await using var tx = await busy.BeginTransactionAsync(ct);
        await PostCollectionPostgres.Sql(busy, "select packet_id from sli_agent_packet_inbox where packet_id='00000000-0000-4000-8000-000000000005' for update", ct);
        using var state = new StorageLifecycleTests.State(); await using var deletion = Deletion(fixture);
        bool checkedWriter = false;
        var retention = new InboxRetention(deletion, state.Files, waiting => {
            if (waiting || checkedWriter) return;
            checkedWriter = true;
            // Runs while the first batch's locks are held. An unrelated import
            // must complete without waiting for that transaction to commit.
            using var writer = new NpgsqlCommand("update sli_agent_packet_inbox set imported_at=imported_at where packet_id='00000000-0000-4000-8000-000000006000'", db);
            Assert.Equal(1, writer.ExecuteNonQuery());
        });
        Guid after = Guid.Empty; DateTime? afterReceived = null; long deleted = 0; int batches = 0;
        for (;;) {
            var page = await retention.RunAsync(DateTime.UtcNow.AddDays(-7), after, 127, ct, afterReceived);
            Assert.InRange(LifecycleJson.Number(page, "selected_count"), 0, 127);
            deleted += LifecycleJson.Number(page, "deleted_count"); batches++;
            var next = Guid.Parse(page["last_scanned_packet_id"]!.ToString());
            if (page["status"]!.ToString() == "complete") break;
            Assert.NotEqual(after, next); after = next;
            afterReceived = DateTime.Parse(page["last_scanned_received_at"]!.ToString(), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal);
        }
        Assert.True(checkedWriter); Assert.True(batches>1); Assert.Equal(5995, deleted);
        Assert.Equal(3, await Count(db, "imported_at is null and packet is not null and event_rows is not null", ct));
        Assert.Equal(5, await Count(db, "true", ct));
        await tx.RollbackAsync(ct);
        Assert.Equal(1, LifecycleJson.Number(await retention.RunAsync(DateTime.UtcNow.AddDays(-7), Guid.Empty, 127, ct), "deleted_count"));
        Assert.Equal(4, await Count(db, "true", ct));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Cursor_follows_received_order_and_breaks_timestamp_ties_without_revisiting_held_rows()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture(); await fixture.StartAsync(ct);
        await using var db = new NpgsqlConnection(fixture.Pg.ConnectionString); await db.OpenAsync(ct);
        await Seed(db, 4, 10, ct);
        await PostCollectionPostgres.Sql(db, """
            update sli_agent_packet_inbox i set received_at='2026-10-01T00:00:00.123456Z'::timestamptz+
              (case r.sequence when 4 then 0 when 2 then 2 else 1 end)*interval '1 microsecond'
            from sli_agent_receipts r where r.packet_id=i.packet_id;
            insert into sli_plugin_file_audit.retention_holds(hold_id,packet_id,reason_code)
              values(gen_random_uuid(),'00000000-0000-4000-8000-000000000004','synthetic');
            """, ct);
        using var state = new StorageLifecycleTests.State(); await using var deletion = Deletion(fixture);
        var retention = new InboxRetention(deletion, state.Files);
        Guid after = Guid.Empty; DateTime? received = null;
        foreach (int expected in new[] { 4, 1, 3, 2 }) {
            var page = await retention.RunAsync(DateTime.UtcNow.AddDays(-7), after, 1, ct, received);
            Assert.Equal(Packet(expected), page["last_scanned_packet_id"]?.ToString());
            Assert.Equal(1, LifecycleJson.Number(page, "selected_count"));
            Assert.Equal(expected == 4 ? 0 : 1, LifecycleJson.Number(page, "deleted_count"));
            after = Guid.Parse(page["last_scanned_packet_id"]!.ToString());
            received = DateTime.Parse(page["last_scanned_received_at"]!.ToString(), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal);
        }
        Assert.Equal("complete", (await retention.RunAsync(DateTime.UtcNow.AddDays(-7), after, 1, ct, received))["status"]?.ToString());
        Assert.Equal(1, await Count(db, "true", ct));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Batch_sizes_measure_the_same_backlog_and_use_the_received_index()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture(); await fixture.StartAsync(ct);
        await using var db = new NpgsqlConnection(fixture.Pg.ConnectionString); await db.OpenAsync(ct);
        await Seed(db, 4096, 10, ct);
        string packet, eventRows;
        await using (var body = new NpgsqlCommand("select packet::text,event_rows::text from sli_agent_packet_inbox limit 1", db))
        await using (var row = await body.ExecuteReaderAsync(ct)) {
            Assert.True(await row.ReadAsync(ct)); packet = row.GetString(0); eventRows = row.GetString(1);
        }
        using var state = new StorageLifecycleTests.State(); await using var deletion = Deletion(fixture);
        var retention = new InboxRetention(deletion, state.Files);
        foreach (int size in new[] { 128, 256, 1000 }) {
            if (size != 128) {
                await using var refill = new NpgsqlCommand("""
                insert into sli_agent_packet_inbox(packet_id,envelope,packet,event_rows,received_at,imported_at)
                select packet_id,envelope,@packet,@rows,received_at,received_at from sli_agent_receipts;
                """, db) { CommandTimeout = 0 };
                refill.Parameters.AddWithValue("packet", NpgsqlDbType.Jsonb, packet);
                refill.Parameters.AddWithValue("rows", NpgsqlDbType.Jsonb, eventRows);
                await refill.ExecuteNonQueryAsync(ct);
            }
            await PostCollectionPostgres.Sql(db, "analyze sli_agent_packet_inbox", ct);
            Guid after = Guid.Empty; DateTime? received = null; long deleted = 0; int batches = 0;
            var watch = Stopwatch.StartNew(); double maxBatch = 0;
            for (;;) {
                var batchWatch = Stopwatch.StartNew();
                var page = await retention.RunAsync(DateTime.UtcNow.AddDays(-7), after, size, ct, received);
                maxBatch = Math.Max(maxBatch, batchWatch.Elapsed.TotalMilliseconds);
                deleted += LifecycleJson.Number(page, "deleted_count"); batches++;
                if (page["status"]?.ToString() == "complete") break;
                after = Guid.Parse(page["last_scanned_packet_id"]!.ToString());
                received = DateTime.Parse(page["last_scanned_received_at"]!.ToString(), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal);
            }
            watch.Stop(); Assert.Equal(4096, deleted); Assert.Equal(0, await Count(db, "true", ct));
            TestContext.Current.TestOutputHelper!.WriteLine($"batch={size} rows={deleted} batches={batches} total_ms={watch.Elapsed.TotalMilliseconds:F2} max_batch_ms={maxBatch:F2}");
        }
        await using (var flush = await deletion.OpenConnectionAsync(ct))
            await PostCollectionPostgres.Sql(flush, "select pg_stat_force_next_flush()", ct);
        await PostCollectionPostgres.Sql(db, "select pg_stat_clear_snapshot()", ct);
        await using (var used = new NpgsqlCommand("select bool_or(idx_scan>0) from pg_stat_user_indexes where indexrelname in ('sli_agent_inbox_received351','inbox_cursor719')", db))
            Assert.Equal(true, await used.ExecuteScalarAsync(ct));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Migration_upgrades_previous_schema_rolls_back_and_latest_lookup_uses_received_index()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture(); await fixture.StartAsync(ct, throughVersion: 349);
        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/351_inbox_payload_retention.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        // The rollback above tests 351; the runtime below requires the current schema.
        foreach(var next in MigrationDirectory.Read(352)) await fixture.Pg.ApplyFileAsync(next.Path,null,ct);
        await using var db = new NpgsqlConnection(fixture.Pg.ConnectionString); await db.OpenAsync(ct);
        await Seed(db, 5000, 10, ct);
        await PostCollectionPostgres.Sql(db, "analyze sli_agent_packet_inbox", ct);
        await using (var latest = new NpgsqlCommand("select max(received_at)=(select received_at from sli_agent_packet_inbox where packet_id=@last) from sli_agent_packet_inbox", db)) {
            latest.Parameters.AddWithValue("last", Guid.Parse(Packet(5000)));
            Assert.Equal(true, await latest.ExecuteScalarAsync(ct));
        }
        // Check the actual index-use counter rather than pinning an EXPLAIN tree.
        await PostCollectionPostgres.Sql(db, "select pg_stat_force_next_flush()", ct);
        await PostCollectionPostgres.Sql(db, "select pg_stat_clear_snapshot()", ct);
        await using (var used = new NpgsqlCommand("select bool_or(idx_scan>0) from pg_stat_user_indexes where indexrelname in ('sli_agent_inbox_received351','inbox_cursor719')", db))
            Assert.Equal(true, await used.ExecuteScalarAsync(ct));
        await PostCollectionPostgres.Sql(db, "update sli_agent_packet_inbox set imported_at=null where packet_id in ('00000000-0000-4000-8000-000000000002','00000000-0000-4000-8000-000000000003')", ct);
        using var state = new StorageLifecycleTests.State(); await using var deletion = Deletion(fixture);
        // Imported old packets no longer wait for a legacy copy cursor.
        Assert.Equal(18, LifecycleJson.Number(await new InboxRetention(deletion, state.Files)
            .RunAsync(DateTime.UtcNow.AddDays(-7), Guid.Empty, 20, ct), "deleted_count"));
        Assert.Equal(2, await Count(db, "imported_at is null and packet is not null and event_rows is not null", ct));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }
    [Theory]
    [InlineData("delete")]
    [InlineData("clear")]
    [InlineData("metadata")]
    public async Task MutationMismatchRollsBackBatch(string operation)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await Seed(db, 3, 10, ct);
        await PostCollectionPostgres.Sql(db, $@"
            update sli_agent_receipts set module_id='sli.windows-eventlog',
              envelope=jsonb_set(envelope,'{{module_id}}',to_jsonb('sli.windows-eventlog'::text)) where sequence=2;
            update sli_agent_packet_inbox i set envelope=r.envelope,imported_at=now()
              from sli_agent_receipts r where i.packet_id=r.packet_id and sequence>1;
            create function suppress_change() returns trigger language plpgsql as $$
            begin
              if tg_op='DELETE' then
                if '{operation}'='delete' then return null; end if;
                return old;
              end if;
              if ('{operation}'='clear' and new.packet is null)
                or ('{operation}'='metadata' and new.packet is not null) then return null; end if;
              return new;
            end $$;
            create trigger suppress before update or delete on sli_agent_packet_inbox
              for each row execute function suppress_change();", ct);
        using var state = new StorageLifecycleTests.State();
        await using var deletion = Deletion(fixture);
        var retention = new InboxRetention(deletion, state.Files);
        Task<JsonObject> Run() => retention.RunAsync(DateTime.UtcNow.AddDays(-7), Guid.Empty, 1000, ct);
        await Assert.ThrowsAsync<LifecycleBlocked>(Run);
        Assert.Equal(3, await Count(db, "packet ? 'contract' and jsonb_array_length(event_rows)=1", ct));
        await PostCollectionPostgres.Sql(db, "drop trigger suppress on sli_agent_packet_inbox", ct);
        var retry = await Run();
        Assert.Equal(1, LifecycleJson.Number(retry, "deleted_count"));
        Assert.Equal(2, LifecycleJson.Number(retry, "payloads_cleared"));
    }

    [Fact(Explicit = true)]
    public async Task FileInboxMigrationUpgradesRollsBackAndReapplies()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion:716);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await Seed(db, 0, 10, ct);
        for (int first = 1; first <= 138316; first += 5000) {
            await using var seed = new NpgsqlCommand("""
            insert into sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt,received_at)
            select id,'sli.windows.ad-dc',n,gen_random_uuid(),repeat('a',64),
              jsonb_build_object('agent_id',id,'module_id','sli.windows.ad-dc','policy_revision','1'),
              '{"status":"committed"}',now()-interval '10 days'+n*interval '1 microsecond'
            from sli_agents cross join generate_series(@start,@end) n where status='active';
            insert into sli_agent_packet_inbox(packet_id,envelope,packet,event_rows,received_at)
            select packet_id,envelope,'{"contract":"sli.collection-packet.v1"}','[]',received_at from sli_agent_receipts
            where agent_id='10000000-0000-4000-8000-000000000001' and module_id='sli.windows.ad-dc'
              and sequence between @start and @end;
            """, db);
            seed.Parameters.AddWithValue("start", first);
            seed.Parameters.AddWithValue("end", Math.Min(138316, first+4999));
            await seed.ExecuteNonQueryAsync(ct);
        }
        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/719_file_inbox_purge.sql");
        var watch = Stopwatch.StartNew();
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        TestContext.Current.TestOutputHelper!.WriteLine($"719 with 138316 inbox rows: {watch.ElapsedMilliseconds} ms");
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(138316, await Count(db, "packet is not null", ct));
    }
    [Fact(Explicit = true)]
    public async Task BoundedMixedInboxPlans()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion:402);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await Seed(db, 3000, 10, ct, singleStream:true);
        await PostCollectionPostgres.Sql(db, """
            update sli_agent_receipts set module_id='sli.windows-eventlog',
                envelope=jsonb_set(envelope,'{module_id}','"sli.windows-eventlog"') where sequence%5=0;
            update sli_agent_packet_inbox i set envelope=r.envelope,
              imported_at=case when sequence%7=0 then null when sequence<=1000 then i.received_at else now() end
            from sli_agent_receipts r where i.packet_id=r.packet_id;
            update sli_agent_packet_inbox set packet=null,event_rows=null
              where envelope->>'module_id'='sli.windows-eventlog' and imported_at is not null;
            """, ct);
        var file = await FileAuditConsumerDatabaseTests.ImportHistoricalAction(fixture, db, ct);
        await fixture.Pg.ApplyMigrationsAsync(MigrationDirectory.Read(403).Select(m => m.Path), ct);
        await PostCollectionPostgres.Sql(db, """
            update sli_agent_packet_inbox set received_at=now()-interval '14 days',imported_at=now()-interval '12 days'
            where envelope->>'module_id'='sli.file-audit' and imported_at is not null;
            insert into sli_plugin_file_audit.observations
            select repeat('b',64),agent_id,envelope->>'source_instance_id','scope','Security',
              'Microsoft-Windows-Security-Auditing',envelope->>'generation',10,4663,1,now(),1,'ref',repeat('a',64)
            from sli_agent_receipts where module_id='sli.file-audit';
            """, ct);
        using var state = new StorageLifecycleTests.State();
        await using var deletion = Deletion(fixture);
        await using var role = await deletion.OpenConnectionAsync(ct);
        var cutoff = DateTime.UtcNow.AddDays(-7);
        var results = new Dictionary<int, string>();
        foreach (var history in new[] { 3000, 30000 }) {
            await using var grow = new NpgsqlCommand("""
                insert into sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt,received_at)
                select id,'sli.windows-eventlog',3000+n,gen_random_uuid(),repeat('a',64),
                  jsonb_build_object('agent_id',id,'module_id','sli.windows-eventlog'), '{"status":"committed"}',now()
                from sli_agents cross join generate_series(@first,@last) n where id='10000000-0000-4000-8000-000000000001';
                insert into sli_agent_packet_inbox(packet_id,envelope,packet,event_rows,received_at)
                select packet_id,envelope,'{"contract":"sli.collection-packet.v1"}','[]',received_at
                from sli_agent_receipts where sequence between 3000+@first and 3000+@last;
                insert into sli_plugin_file_audit.observations
                select md5(n::text)||md5(n::text),id,'other','scope','Security','Microsoft-Windows-Security-Auditing',
                  '1',n,4663,1,now(),1,'ref',repeat('a',64)
                from sli_agents cross join generate_series(@first,@last) n where id='10000000-0000-4000-8000-000000000001';
                insert into sli_plugin_file_audit.actions
                  (action_id,contract_version,agent_id,source_instance_id,collection_scope_id,observed_at,operation,projection_version)
                select evidence_key,1,agent_id,source_instance_id,collection_scope_id,observed_at,'write',1
                from sli_plugin_file_audit.observations where record_id between @first and @last;
                insert into sli_plugin_file_audit.action_evidence(action_id,core_evidence_ref,evidence_key,role)
                select evidence_key,core_evidence_ref,evidence_key,'primary' from sli_plugin_file_audit.observations
                where record_id between @first and @last;
                analyze sli_plugin_file_audit.action_evidence;
                analyze sli_agent_packet_inbox;
                analyze sli_agent_receipts;
                analyze sli_agent_stream_receipts;
                analyze sli_plugin_file_audit.observations;
                """, db) { CommandTimeout = 0 };
            grow.Parameters.AddWithValue("first", history == 3000 ? 1 : 3001);
            grow.Parameters.AddWithValue("last", history);
            await grow.ExecuteNonQueryAsync(ct);
            for (int start = 1; start <= 2001; start += 1000) {
                await using var explain = new NpgsqlCommand("explain (analyze,buffers,format json) " + InboxRetention.ShortPacketSql, role);
                explain.Parameters.AddWithValue("page", Enumerable.Range(start, 999).Select(n => Guid.Parse(Packet(n))).Append(file.Id).ToArray());
                explain.Parameters.AddWithValue("verified", new[] { file.Id });
                explain.Parameters.AddWithValue("hashes", new[] { file.Digest });
                explain.Parameters.AddWithValue("cutoff", cutoff);
                var plan = JsonNode.Parse((string)(await explain.ExecuteScalarAsync(ct))!)![0]!;
                var indexes = new HashSet<string>();
                void Visit(JsonNode node)
                {
                    if (node["Index Name"] is {} index) indexes.Add(index.ToString());
                    if (node["Node Type"]?.ToString()=="Seq Scan" && node["Relation Name"]?.ToString() is
                        "sli_agent_packet_inbox" or "sli_agent_receipts" or "sli_agent_stream_receipts" or "observations" or "action_evidence")
                        Assert.Equal("0", node["Actual Loops"]!.ToString());
                    if (node["Plans"] is JsonArray children) foreach (var child in children) Visit(child!);
                }
                Visit(plan["Plan"]!);
                TestContext.Current.TestOutputHelper!.WriteLine($"history={history} start={start} ms={plan["Execution Time"]} hits={plan["Plan"]!["Shared Hit Blocks"]} indexes={string.Join(',', indexes)}");
                explain.CommandText = InboxRetention.ShortPacketSql;
                await using var rows = await explain.ExecuteReaderAsync(ct);
                var classifications = new List<string>();
                while (await rows.ReadAsync(ct)) classifications.Add(rows.GetString(4));
                Assert.Equal(1000, classifications.Count);
                // The old file branch waited for a marker here. For the remaining
                // rows, the latest imported AD receipt is 2999. Every seventh
                // packet is pending and every fifth belongs to event log.
                Assert.Equal("eligible", classifications[0]);
                for (int n = start; n < start + 999; n++) {
                    string expected = n % 7 == 0 ? "not_imported" : n <= 1000 ? "eligible"
                        : n % 5 == 0 ? "payload_only" : n == 2999 ? "stream_metadata" : "eligible";
                    Assert.Equal(expected, classifications[n - start + 1]);
                }
                var summary = string.Join(',', classifications);
                if (history == 3000) results.Add(start, summary);
                else Assert.Equal(results[start], summary);
            }
        }
        var retention = new InboxRetention(deletion, state.Files);
        Guid after = Guid.Empty;
        DateTime? time = null;
        for (int position = 0; position < 3; position++) {
            var watch = Stopwatch.StartNew();
            var batch = await retention.RunAsync(cutoff, after, 1000, ct, time);
            TestContext.Current.TestOutputHelper!.WriteLine($"position={position} committed_ms={watch.Elapsed.TotalMilliseconds:F2}");
            Assert.Equal(1000, LifecycleJson.Number(batch, "selected_count"));
            after = Guid.Parse(batch["last_scanned_packet_id"]!.ToString());
            time = DateTime.Parse(batch["last_scanned_received_at"]!.ToString(), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal);
        }
        Assert.Equal(0, await Count(db, "envelope->>'module_id'='sli.file-audit'", ct));
    }
    [Fact]
    public async Task EqualReceiptTimesRespectNullChannelsRevisionsAndInvalidSuccessors()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await Seed(db, 48, 1, ct, singleStream:true);
        await PostCollectionPostgres.Sql(db, """
            update sli_agent_receipts set received_at=now()-interval '1 day',
              envelope=case sequence when 4 then (envelope-'channel') else envelope-'channel'-'policy_revision' end;
            update sli_agent_packet_inbox i set envelope=r.envelope,
              packet=case r.sequence when 3 then jsonb_set(packet,'{header,channel}','""') else packet#-'{header,channel}' end,
              imported_at=case when r.sequence>6 then null else i.imported_at end
              from sli_agent_receipts r where r.packet_id=i.packet_id;
            insert into sli_agent_packet_quarantine(packet_id,reason_code,event_ordinal)
              select packet_id,'source_event_allocation_hash_mismatch',0 from sli_agent_receipts where sequence=5;
            update sli_agent_receipts set envelope='{}' where sequence=6;
            """, ct);
        using var state = new StorageLifecycleTests.State();
        await using var deletion = Deletion(fixture);
        var retention = new InboxRetention(deletion, state.Files);
        var cutoff = DateTime.UtcNow.AddDays(-7);
        var result = await retention.RunAsync(cutoff, Guid.Empty, 1000, ct);
        Assert.Equal(1, LifecycleJson.Number(result, "deleted_count"));
        Assert.Equal(0, await Count(db, $"packet_id='{Packet(1)}'", ct));
        Assert.Equal(3, await Count(db, "event_rows='[]' and collection_read_error", ct));
        Assert.Equal(44, await Count(db, "event_rows<>'[]' and packet ? 'contract'", ct));
        Assert.Equal(0, LifecycleJson.Number(await retention.RunAsync(cutoff, Guid.Empty, 1000, ct), "deleted_count"));
    }
}
