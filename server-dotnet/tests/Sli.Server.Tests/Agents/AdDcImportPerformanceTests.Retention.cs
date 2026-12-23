using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Storage.Direct;
using Sli.Server.Storage.Lifecycle;
using Sli.Server.Tests.Semantic;
using static Sli.Server.Tests.Storage.InboxPayloadRetentionPostgresTests;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed partial class AdDcImportPerformanceTests
{
    private static readonly DateTime ProcessingCycle = new(2026, 11, 1, 0, 0, 0, DateTimeKind.Utc);

    private const int Fragments = 512;

    [Fact(Explicit = true)]
    public Task Receipt_retention_sustains_parallel_dc_delivery() => CompareReceiptRetention(volume: true);

    [Fact]
    public Task Receipt_retention_keeps_references_and_signed_delivery_contiguous() => CompareReceiptRetention(volume: false);

    private async Task CompareReceiptRetention(bool volume)
    {
        int history = volume ? 670_000 : 3000;
        int packets = volume ? 120 : 12;
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var ingest = await VolumeIngest.CreateAsync(fixture, owner, environment, ct, powerShell: true);
        await ingest.SeedReceiptHistory(owner, history, ct);
        await using var deletion = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(
            fixture.Dsn("sli_storage_lifecycle_delete_login")) { Options = "-c role=adlog_storage_lifecycle_delete" }.ConnectionString);
        var retention = new ReceiptRetention(deletion, new LifecycleFiles(fixture.Pg.Root));
        var cutoff = DateTime.UtcNow.AddDays(-7);
        await ingest.DeliverSeries(12, ct); // Warm the signed POST path before sampling.
        var baseline = await Measure("off");
        var current = await Measure("fixed");
        if (volume)
        {
            var legacy = await Measure("legacy");
            output.WriteLine($"Fixed throughput {current.Rate / baseline.Rate:P1} of baseline");
            Assert.True(current.Rate >= baseline.Rate * 0.90);
            Assert.True(current.P95 < legacy.P95 && current.P95 < baseline.P95 * 2);
        }

        async Task<(double P95, double Rate)> Measure(string mode)
        {
            var after = Guid.Empty;
            long deleted = 0;
            int retries = 0;
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
            async Task Maintain()
            {
                // Finish the small CI scan even if delivery completes during a retry.
                while (!stop.IsCancellationRequested || !volume)
                {
                    var step = mode == "legacy"
                        ? await LegacyReceiptPage(deletion, cutoff, after, ct)
                        : await retention.RunAsync(cutoff, after, 1000, ct);
                    if (step["status"]!.ToString() == "retry")
                    {
                        Assert.Equal(after.ToString(), step["last_scanned_packet_id"]!.ToString());
                        retries++;
                    }
                    else
                    {
                        deleted += LifecycleJson.Number(step, "deleted_count");
                        if (step["status"]!.ToString() == "complete") break;
                        after = Guid.Parse(step["last_scanned_packet_id"]!.ToString());
                    }
                    if (!stop.IsCancellationRequested && StorageLifecycleWorker.YieldReceipts(step))
                        await Task.Delay(StorageLifecycleWorker.ReceiptPause, ct);
                }
            }

            var maintenance = mode == "off" ? Task.CompletedTask : Maintain();
            (double P95, double Rate) stats;
            try { stats = await ingest.DeliverSeries(packets, ct); }
            finally { stop.Cancel(); await maintenance; }
            output.WriteLine($"{mode} p95 {stats.P95:F2} ms, {stats.Rate:F0} events/min, compacted {deleted}, retries {retries}");
            if (mode != "off") Assert.True(deleted > 0);
            if (mode == "fixed" && !volume)
                Assert.Equal((history + Fragments) / 20 - (history + Fragments) / 2000, deleted);
            await ingest.VerifyReceiptHistory(owner, history, ct);
            return stats;
        }
    }

    // Reproduce the former full-page lock scope and correlated range lookup
    // only in the isolated benchmark. Use the same digest, merge and delete checks.
    private static async Task<JsonObject> LegacyReceiptPage(NpgsqlDataSource deletion, DateTime cutoff, Guid after, CancellationToken ct)
    {
        await using var db = await deletion.OpenConnectionAsync(ct);
        await using var tx = await db.BeginTransactionAsync(ct);
        var page = await LifecyclePostgres.Rows(db, tx, """
            select packet_id,agent_id from public.sli_agent_receipts where packet_id>@after order by packet_id limit 1000
            """, ct, ("after", after));
        var ids = page.Select(r => Guid.Parse(r["packet_id"]!.ToString())).ToArray();
        var agents = page.Select(r => Guid.Parse(r["agent_id"]!.ToString())).Distinct().ToArray();
        await LifecyclePostgres.Execute(db, tx, """
            select id from public.sli_agents where id=any(@agents) order by id for no key update;
            lock table public.sli_agent_packet_inbox in share mode;
            lock table public.sli_agent_receipts in share row exclusive mode
            """, ct, ("agents", agents));
        var rows = await LifecyclePostgres.Rows(db, tx, """
            select r.*,greatest(coalesce((select sequence from public.sli_agent_receipts p
                where p.agent_id=r.agent_id and p.module_id=r.module_id and p.sequence<r.sequence order by sequence desc limit 1),0),
              coalesce((select max(least((span->>1)::bigint,r.sequence-1)) from public.sli_agents a,
                lateral jsonb_array_elements(coalesce(a.receipt_summary->r.module_id->'ranges','[]'::jsonb)) span
                where a.id=r.agent_id and (span->>0)::bigint<r.sequence),0)) as previous_sequence,case
              when r.received_at>=@cutoff then 'within_seven_days'
              when exists(select 1 from public.sli_agent_packet_inbox i where i.packet_id=r.packet_id) then 'inbox_present'
              when exists(select 1 from public.sli_agent_snapshot_chunks s where s.packet_id=r.packet_id) then 'snapshot_reference'
              when exists(select 1 from sli_plugin_file_audit.payload_expirations x where x.packet_id=r.packet_id) then 'file_payload_reference'
              else 'eligible' end as classification
            from public.sli_agent_receipts r where packet_id=any(@ids) order by packet_id
            """, ct, ("ids", ids), ("cutoff", cutoff));
        var result = new JsonObject { ["held_reasons"] = new JsonObject(), ["status"] = ids.Length < 1000 ? "complete" : "partial",
            ["last_scanned_packet_id"] = ids.Length == 0 ? after.ToString() : ids[^1].ToString() };
        await ReceiptRetention.MergeAndDeleteAsync(db, tx, rows, result, ct);
        await tx.CommitAsync(ct);
        return result;
    }

    internal sealed partial class VolumeIngest
    {
        private const string PowerShellLog = "Microsoft-Windows-PowerShell/Operational";
        private int delivered;

        internal async Task SeedReceiptHistory(NpgsqlConnection db, int history, CancellationToken ct)
        {
            sequence = history + Fragments;
            await using var seed = new NpgsqlCommand("""
                update sli_agents set receipt_summary=jsonb_build_object('sli.windows.ad-dc',jsonb_build_object(
                        'contract','sli.agent-receipt-summary.v1','receipt_count',@fragments,
                        'ranges',(select jsonb_agg(jsonb_build_array(n,n) order by n) from generate_series(1,2*@fragments,2) n),
                        'gap_ranges','[]'::jsonb,'missing_ranges','[]'::jsonb)) where id=@agent;
                insert into sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt,received_at)
                select @agent,'sli.windows.ad-dc',n,id,encode(sha256(convert_to(body,'UTF8')),'hex'),body::jsonb,
                       '{"status":"committed"}',now()-case when n%20=0 then interval '9 days' else interval '1 day' end
                from generate_series(1,@last) n
                cross join lateral (select md5('history-'||n)::uuid id) p
                cross join lateral (select format(
                    '{"agent_id":"%s","channel":"ad-dc","cursor_after":{"strategy":"bookmark","token":""},"generation":"%s","module_id":"sli.windows.ad-dc","packet_id":"%s","sequence":%s,"source_instance_id":"%s"}',
                    @agent,@host,id,n,@host) body) e
                where n>2*@fragments or n%2=0;
                insert into sli_agent_packet_inbox(packet_id,envelope,packet,event_rows,imported_at)
                select packet_id,envelope,'{"contract":"sli.collection-packet.v1"}','[]',now()
                from sli_agent_receipts where sequence%2000=0;
                analyze sli_agent_receipts
                """, db) { CommandTimeout = 0 };
            seed.Parameters.AddWithValue("agent", Agent);
            seed.Parameters.AddWithValue("host", Host);
            seed.Parameters.AddWithValue("last", sequence);
            seed.Parameters.AddWithValue("fragments", Fragments);
            await seed.ExecuteNonQueryAsync(ct);
        }

        internal async Task<(double P95, double Rate)> DeliverSeries(int count, CancellationToken ct)
        {
            var samples = new List<double>();
            int events = 0;
            var clock = Stopwatch.StartNew();
            for (int i = 0; i < count; i++)
            {
                bool filtered = i % 6 == 5;
                string channel = filtered ? PowerShellLog : "Security";
                var now = DateTimeOffset.UtcNow;
                int size = filtered ? 32 : 23 + i % 3;
                var native = Enumerable.Range(1, size).Select(index =>
                {
                    long record = positions.GetValueOrDefault(channel) + index;
                    string xml = filtered ? $"""
                        <Event xmlns='{EventXml.Namespace}'><System><Provider Name='Microsoft-Windows-PowerShell'/>
                        <EventID>9999</EventID><EventRecordID>{record}</EventRecordID><TimeCreated SystemTime='{now.AddSeconds(-1):O}'/>
                        <Channel>{channel}</Channel><Computer>{Source}</Computer></System></Event>
                        """ : new VolumeEvent(index % 2 == 0 ? 4776 : 4625, now.AddSeconds(-1), "synthetic", "192.0.2.5").Xml(record);
                    return new EventRow(xml, $"<Bookmark Channel='{channel}' RecordId='{record}' IsCurrent='true'/>");
                }).ToArray();
                var module = new AdDcModule(Host.ToString("D"), config, new VolumeLog(native), catalog);
                var sample = Assert.IsType<Sample>(module.Collect(captured, now, channel).Sample);
                Assert.Equal(filtered ? 0 : size, sample.Payload["records"]!.AsArray().Count);
                Assert.Equal(filtered ? size : 0, sample.FilteredCount);
                var packet = Packets.Make(new EcdsaPacketSigner(key), Agent.ToString("D"), ++sequence, sample, now);
                long start = Stopwatch.GetTimestamp();
                var receipt = await AgentPacketReportPostgresTests.PostAsync(client!, packet, ct);
                samples.Add(Stopwatch.GetElapsedTime(start).TotalMilliseconds);
                Assert.True(receipt["status"]?.ToString() == "committed", $"{channel} packet {i}: {receipt["error_code"]}");
                if (i == 0)
                {
                    var replay = await AgentPacketReportPostgresTests.PostAsync(client!, packet, ct);
                    receipt["status"] = "duplicate";
                    Assert.True(JsonNode.DeepEquals(receipt, replay));
                }
                captured = new(sample.Generation, sample.CursorAfter);
                positions[channel] = positions.GetValueOrDefault(channel) + size;
                if (!filtered) events += size;
            }
            clock.Stop();
            delivered += events;
            samples.Sort();
            return (samples[(int)Math.Ceiling(count * 0.95) - 1], events / clock.Elapsed.TotalMinutes);
        }

        internal async Task VerifyReceiptHistory(NpgsqlConnection db, int history, CancellationToken ct)
        {
            await using var check = new NpgsqlCommand("""
                select (select count(*) from sli_agent_receipts r join sli_agent_packet_inbox i using(packet_id)
                        where r.sequence<=@tip and r.sequence%2000=0)=@tip/2000,
                       (select count(*)=(@last-@tip) and min(sequence)=@tip+1 and max(sequence)=@last
                            and sum(jsonb_array_length(event_rows))=@events
                        from sli_agent_receipts r join sli_agent_packet_inbox i using(packet_id) where r.sequence>@tip),
                       (select receipt_summary->'sli.windows.ad-dc'->'missing_ranges'='[]'::jsonb from sli_agents where id=@agent)
                """, db) { CommandTimeout = 0 };
            check.Parameters.AddWithValue("tip", history + Fragments);
            check.Parameters.AddWithValue("last", sequence);
            check.Parameters.AddWithValue("agent", Agent);
            check.Parameters.AddWithValue("events", delivered);
            await using var rows = await check.ExecuteReaderAsync(ct);
            Assert.True(await rows.ReadAsync(ct));
            Assert.True(rows.GetBoolean(0));
            Assert.True(rows.GetBoolean(1));
            Assert.True(rows.GetBoolean(2));
        }
    }

    [Fact]
    public async Task SevenDaySettingPrunesBothEventPartitionsAndHotProcessingOnNextCycle()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 557);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var previous = new NpgsqlCommand("select max(version) from schema_migrations", owner);
        Assert.Equal(557, await previous.ExecuteScalarAsync(ct));
        var migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/558_event_retention_setting.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await SeedProcessingRows(owner, 2, 1, 2, 2, 2, ct);
        await PostCollectionPostgres.Sql(owner, """
            select create_event_storage_partitions('2026-10-07','2026-10-19');
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            values(101,'2026-10-07 10:00 UTC',4720,1,'dc.example.test','{}','{}','{}'),
                  (102,'2026-10-18 10:00 UTC',4720,1,'dc.example.test','{}','{}','{}');
            """, ct);
        await using var lifecycle = ProcessingLifecycle(fixture);
        Assert.True(await lifecycle.TryLockAsync(StorageLifecycleWorker.LockName, ct));
        var cycle = new DateTime(2026, 10, 20, 0, 0, 0, DateTimeKind.Utc);
        await lifecycle.ExpirePartitionsAsync(cycle, 1000, ct);
        await using var hot = new NpgsqlCommand("select array_agg(event_id order by event_id) from event_hot", owner);
        Assert.Equal(new long[] { 101, 102 }, (long[])(await hot.ExecuteScalarAsync(ct))!);

        await PostCollectionPostgres.Sql(owner, """
            insert into platform_settings(key,value,updated_by) values('storage.event_retention_days','7','fixture');
            """, ct);
        await lifecycle.ExpirePartitionsAsync(cycle, 1000, ct);
        Assert.Equal(new long[] { 102 }, (long[])(await hot.ExecuteScalarAsync(ct))!);
        await using var processing = new NpgsqlCommand("select array_agg(source_event_id order by source_event_id) from normalized_events", owner);
        Assert.Equal(new long[] { 2 }, (long[])(await processing.ExecuteScalarAsync(ct))!);
        await using var cutoff = new NpgsqlCommand("select cutoff from hot_processing_watermark548 where singleton", owner);
        Assert.Equal(cycle.AddDays(-7), await cutoff.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Processing_retention_keeps_referenced_and_current_rows_and_is_repeatable()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 544);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await SeedProcessingRows(owner, 6, 5, 6, 6, 6, ct);
        await PostCollectionPostgres.Sql(owner, """
            insert into semantic_security_scenarios(scenario_id,scenario_kind,result_class,identity_key,scenario_key,partition_key,
                strict_keys_json,merge_window_seconds,title,explanation,first_seen_utc,last_seen_utc,risk_class)
            values(md5('scenario')::uuid,'synthetic','security_incident',sha256('x'::bytea),sha256('x'::bytea),'synthetic',
                '{}',60,'Synthetic','Synthetic','2026-10-07 UTC','2026-10-07 UTC','medium');
            insert into semantic_scenario_steps(step_id,scenario_id,step_key,source_kind,canonical_action_id,occurred_at_utc,
                title,explanation,confidence,confidence_score,confidence_factors_json)
            values(md5('step')::uuid,md5('scenario')::uuid,sha256('step'::bytea),'canonical_action',md5('a2')::uuid,
                '2026-10-07 UTC','Synthetic','Synthetic','medium',50,'{}');
            insert into semantic_risk_contributions(contribution_id,scenario_id,contribution_key,source_kind,canonical_action_id,
                policy_id,policy_version,policy_sha256,risk_class,raw_score,display_points,rationale)
            values(md5('risk')::uuid,md5('scenario')::uuid,sha256('risk'::bytea),'canonical_action',md5('a3')::uuid,
                'synthetic',1,sha256('x'::bytea),'medium',50,50,'Synthetic');
            insert into semantic_scenario_evidence(scenario_id,normalized_event_id,evidence_order)
            values(md5('scenario')::uuid,md5('n4')::uuid,0);
            insert into storage_v2_entity_type(value) values('ad_user') on conflict do nothing;
            insert into entities_v2(id,entity_type_id,natural_key,display_name,source_core_sha256)
                select 41,id,'synthetic-state-user','Synthetic',sha256('synthetic'::bytea) from storage_v2_entity_type where value='ad_user';
            insert into entity_state_current(entity_id,state_type,status,observed_at,source_event_db_id,rule_id,rule_version)
            values(41,'account.access','locked','2026-10-07 UTC',5,'synthetic','1');
            """, ct);
        string migration = ProcessingMigration();
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await using var lifecycle = ProcessingLifecycle(fixture);
        Assert.True(await lifecycle.TryLockAsync(StorageLifecycleWorker.LockName, ct));

        const string hot = "hot_processing_retention";
        var pages = new List<JsonObject>();
        var complete = await lifecycle.ExpirePartitionsAsync(ProcessingCycle, 1000, ct,
            progress: page => pages.Add((JsonObject)page.DeepClone()));
        var first = pages.First();
        const string stamp = "2026-10-07T00:00:05.000000+00:00";
        await using var expected = new NpgsqlCommand("select md5('a5')::uuid::text", owner);
        var uuid = (string)(await expected.ExecuteScalarAsync(ct))!;
        // Exercise the UUID independently even if the preceding timestamp cannot serialize.
        var normalized = (JsonObject)first.DeepClone();
        normalized[hot]!["cursor"]![0] = stamp;
        var timestampError = await Record.ExceptionAsync(() => PersistPartitions(lifecycle, owner, first, ct));
        var uuidError = await Record.ExceptionAsync(() => PersistPartitions(lifecycle, owner, normalized, ct));
        Assert.Multiple(() => Assert.Null(timestampError), () => Assert.Null(uuidError));
        Assert.Equal(stamp, first[hot]!["cursor"]![0]!.GetValue<string>());
        Assert.Equal(uuid, first[hot]!["cursor"]![1]!.GetValue<string>());
        Assert.Equal(0L, first[hot]!["cursor"]![2]!.GetValue<long>());
        foreach (var page in pages.Skip(1))
            await PersistPartitions(lifecycle, owner, page, ct);
        var result = (await PersistPartitions(lifecycle, owner, complete, ct))[hot]!;
        Assert.False(result.AsObject().ContainsKey("cursor"));
        Assert.Equal(3, result["canonical_action_evidence"]!["deleted"]!.GetValue<long>());
        Assert.Equal(2, result["canonical_actions"]!["kept"]!.GetValue<long>());
        Assert.Equal(3, result["normalized_events"]!["kept"]!.GetValue<long>());
        Assert.Equal(4, result["storage_v2_event_identity_allocations"]!["kept"]!.GetValue<long>());
        Assert.Equal(1, result["representations_deleted"]!.GetValue<long>());
        Assert.Equal(4, result["representations_kept"]!.GetValue<long>());
        await using var check = new NpgsqlCommand("""
            select (select array_agg(id order by id) from storage_v2_event_identity_allocations)=array[2,3,4,5,6]::bigint[]
               and (select array_agg(event_id order by event_id) from event_source_representations_v2)=array[2,3,4,5,6]::bigint[]
               and (select array_agg(source_event_id order by source_event_id) from normalized_events)=array[2,3,4,6]::bigint[]
               and (select count(*) from canonical_actions)=3
               and (select count(*) from canonical_action_evidence)=3
               and not has_function_privilege('adlog_user','public.prune_hot_processing548(text,timestamptz,integer,timestamptz,uuid,bigint)','EXECUTE')
            """, owner);
        Assert.Equal(true, await check.ExecuteScalarAsync(ct));
        var second = (await lifecycle.ExpirePartitionsAsync(ProcessingCycle, 1000, ct))["hot_processing_retention"]!;
        foreach (string table in new[] { "canonical_action_evidence", "canonical_actions", "normalized_events", "storage_v2_event_identity_allocations" })
            Assert.Equal(0, second[table]!["deleted"]!.GetValue<long>());
        Assert.Equal(0, second["representations_deleted"]!.GetValue<long>());

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        var rejected = await Assert.ThrowsAsync<PostgresException>(() => SeedProcessingRows(owner, 1, 1, 0, 0, 0, ct));
        Assert.Equal(PostgresErrorCodes.CheckViolation, rejected.SqlState);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        var reapplied = (await lifecycle.ExpirePartitionsAsync(ProcessingCycle, 1000, ct))["hot_processing_retention"]!;
        Assert.Equal(4, reapplied["storage_v2_event_identity_allocations"]!["kept"]!.GetValue<long>());
    }

    [Fact]
    public async Task Processing_retention_batches_commit_without_locking_event_hot()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await SeedProcessingRows(owner, 25_000, 25_000, 0, 25_000, 0, ct);
        await using var maintenance = new NpgsqlConnection(new NpgsqlConnectionStringBuilder(fixture.Dsn("sli_storage_lifecycle_delete_login"))
        {
            Options = "-c role=adlog_storage_lifecycle_delete"
        }.ConnectionString);
        await maintenance.OpenAsync(ct);
        await using var cutoff = new NpgsqlCommand("select public.advance_hot_processing_retention548(@cutoff)", maintenance);
        cutoff.Parameters.AddWithValue("cutoff", ProcessingCycle.AddDays(-14));
        await cutoff.ExecuteNonQueryAsync(ct);
        await using var hotLock = await owner.BeginTransactionAsync(ct);
        await PostCollectionPostgres.Sql(owner, "lock table only public.event_hot in access exclusive mode", ct);

        await using var prune = new NpgsqlCommand("""
            select deleted,next_time,next_uuid from public.prune_hot_processing548(
                'normalized_events',@cutoff,10000,@time,@uuid,0)
            """, maintenance);
        prune.Parameters.AddWithValue("cutoff", ProcessingCycle.AddDays(-14));
        prune.Parameters.AddWithValue("time", DateTime.SpecifyKind(DateTime.MinValue, DateTimeKind.Utc));
        prune.Parameters.AddWithValue("uuid", Guid.Empty);
        foreach (long expected in new[] { 10_000L, 10_000L, 5_000L, 0L })
        {
            await using var reader = await prune.ExecuteReaderAsync(ct);
            Assert.True(await reader.ReadAsync(ct));
            Assert.Equal(expected, reader.GetInt64(0));
            if (expected > 0)
            {
                prune.Parameters["time"].Value = reader.GetDateTime(1);
                prune.Parameters["uuid"].Value = reader.GetGuid(2);
            }
        }
        await hotLock.CommitAsync(ct);
    }

    [Fact(Explicit = true)]
    public async Task Stand_processing_retention_volume_gate()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 544);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, "alter system set max_wal_size='8GB'", ct);
        await PostCollectionPostgres.Sql(owner, "select pg_reload_conf(); set synchronous_commit=off", ct);
        await SeedProcessingRows(owner, 8_500_000, 200_000, 8_400_000, 3_800_000, 3_700_000, ct);
        await PostCollectionPostgres.Sql(owner, "alter system reset max_wal_size", ct);
        await PostCollectionPostgres.Sql(owner, "select pg_reload_conf(); reset synchronous_commit", ct);
        await using (var checkpoint = new NpgsqlCommand("checkpoint", owner) { CommandTimeout = 0 })
            await checkpoint.ExecuteNonQueryAsync(ct);
        var clock = Stopwatch.StartNew();
        await fixture.Pg.ApplyFileAsync(ProcessingMigration(), null, ct);
        VolumeProgress(FormattableString.Invariant($"Migration 548 including index builds: {clock.Elapsed.TotalSeconds:F2} s"));
        await using var lifecycle = ProcessingLifecycle(fixture);
        Assert.True(await lifecycle.TryLockAsync(StorageLifecycleWorker.LockName, ct));
        clock.Restart();
        var result = (await lifecycle.ExpirePartitionsAsync(ProcessingCycle, 1000, ct))["hot_processing_retention"]!;
        VolumeProgress(FormattableString.Invariant($"Retention: {clock.Elapsed.TotalSeconds:F2} s. {result.ToJsonString()}"));
        foreach (string table in new[] { "canonical_action_evidence", "canonical_actions", "normalized_events", "storage_v2_event_identity_allocations" })
            Assert.Equal(200_000, result[table]!["deleted"]!.GetValue<long>());
        Assert.Equal(200_000, result["representations_deleted"]!.GetValue<long>());
        Assert.InRange(result["max_batch_ms"]!.GetValue<double>(), 0, 1999.999);
    }

    private static string ProcessingMigration() => Path.Combine(PostCollectionPostgres.Repository(),
        "config/postgres_migrations/548_hot_processing_retention.sql");

    private static LifecycleRuntime ProcessingLifecycle(SqlPostgresFixture fixture) => new(name => name switch
    {
        "ADLOG_PG_DSN" => fixture.Dsn("sli_storage_lifecycle_login"),
        "ADLOG_STORAGE_LIFECYCLE_DELETE_DSN" => fixture.Dsn("sli_storage_lifecycle_delete_login"),
        _ => null
    }, new LifecycleFiles(fixture.Pg.Root));

    internal static async Task SeedProcessingRows(NpgsqlConnection owner, int allocations, int old, int representations,
        int normalized, int actions, CancellationToken ct)
    {
        await PostCollectionPostgres.Sql(owner, "insert into storage_v2_channel(value) values('Security') on conflict do nothing", ct);
        await Seed("""
            insert into storage_v2_event_identity_allocations(id,server_id,channel_id,event_record_id,time_created_utc,normalized_hash)
            select n,900001,(select id from storage_v2_channel where value='Security'),n,
                case when n<=@old then timestamptz '2026-10-07 UTC' else timestamptz '2026-10-18 UTC' end
                    + (n%86400)*interval '1 second',sha256(n::text::bytea)
            from generate_series(@first,@last) n
            """, allocations);
        await Seed("""
            insert into event_source_representations_v2(event_id,normalized_hash,identity_version,canonical_hash,representation,representation_sha256)
            select id,normalized_hash,2,normalized_hash,jsonb_build_object('record',id,'provider','Synthetic',
                'fields',repeat(encode(normalized_hash,'hex'),10)),normalized_hash
            from storage_v2_event_identity_allocations where id between @first and @last
            """, representations);
        await Seed("""
            insert into normalized_events(normalized_event_id,source_event_id,semantic_contract_version,normalizer_id,normalizer_version,
                processing_status,source_event_sha256,semantic_sha256,semantic_type,occurred_at_utc,source_ingested_at,source_identity_json,facts_json)
            select md5('n'||id)::uuid,id,1,'synthetic','1','normalized',normalized_hash,normalized_hash,'synthetic',
                time_created_utc,time_created_utc,jsonb_build_object('id',id,'server_id',900001,'domain_id',1,'log_source_id',1,
                    'event_id',4624,'time_created_utc',time_created_utc,'migrated_at',time_created_utc,'normalized_hash',encode(normalized_hash,'hex'),'channel','Security'),
                jsonb_build_object('synthetic',repeat(encode(normalized_hash,'hex'),5))
            from storage_v2_event_identity_allocations where id between @first and @last
            """, normalized);
        await Seed("""
            insert into canonical_actions(canonical_action_id,action_kind,action_status,semantic_contract_version,assembler_id,assembler_version,
                occurred_at_utc,contribution_key,canonical_deduplication_key,action_sha256,attributes_json)
            select md5('a'||id)::uuid,'synthetic','observed',1,'synthetic','1',time_created_utc,
                normalized_hash,normalized_hash,normalized_hash,jsonb_build_object('synthetic',repeat(encode(normalized_hash,'hex'),4))
            from storage_v2_event_identity_allocations where id between @first and @last
            """, actions);
        await Seed("""
            insert into canonical_action_evidence(canonical_action_id,normalized_event_id,evidence_role,evidence_order)
            select md5('a'||n)::uuid,md5('n'||n)::uuid,'primary',0 from generate_series(@first,@last) n
            """, actions);
        await PostCollectionPostgres.Sql(owner, """
            analyze storage_v2_event_identity_allocations; analyze event_source_representations_v2;
            analyze canonical_actions; analyze canonical_action_evidence; analyze normalized_events
            """, ct);

        async Task Seed(string sql, int count)
        {
            await using var command = new NpgsqlCommand(sql, owner) { CommandTimeout = 0 };
            var first = command.Parameters.AddWithValue("first", 1);
            var last = command.Parameters.AddWithValue("last", 1);
            command.Parameters.AddWithValue("old", old);
            for (int offset = 0; offset < count; offset += 100_000)
            {
                first.Value = offset + 1;
                last.Value = Math.Min(offset + 100_000, count);
                await command.ExecuteNonQueryAsync(ct);
            }
        }
    }

    [Fact]
    public async Task Processing_retention_removes_the_identity_and_refuses_its_reimport()
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var cert = new CertificateRequest("CN=synthetic", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        await SeedAsync(owner, fixture.Pg.Root, cert, ct);
        await using var storage = NpgsqlDataSource.Create(fixture.Dsn("sli_storage_login"));
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        string catalog = Path.Combine(PostCollectionPostgres.Repository(), "config/event_catalog.json");

        await Import(Sample(1));
        long id = await Count("select event_id from public.event_hot where event_kind=4624");
        await using var lifecycle = new LifecycleRuntime(name => name switch
        {
            "ADLOG_PG_DSN" => fixture.Dsn("sli_storage_lifecycle_login"),
            "ADLOG_STORAGE_LIFECYCLE_DELETE_DSN" => fixture.Dsn("sli_storage_lifecycle_delete_login"),
            _ => null
        }, new LifecycleFiles(fixture.Pg.Root));
        Assert.True(await lifecycle.TryLockAsync(StorageLifecycleWorker.LockName, ct));
        await lifecycle.ExpirePartitionsAsync(new DateTime(2026, 11, 1, 0, 0, 0, DateTimeKind.Utc), 1000, ct);
        Assert.Equal(0, await Count("select count(*) from public.event_source_representations_v2 where event_id=@id", id));
        Assert.Equal(0, await Count("select count(*) from public.storage_v2_event_identity_allocations where id=@id", id));

        var replay = Sample(1);
        replay.Envelope["sequence"] = 2L;
        var rejected = await Assert.ThrowsAsync<PostgresException>(() => Import(replay));
        Assert.Equal(PostgresErrorCodes.CheckViolation, rejected.SqlState);
        Assert.Equal("short_event_outside_hot_retention", Sli.Server.Agents.Consumer.AdDcProjectionFailure.PermanentReason(rejected));
        Assert.Equal(0, await Count("select count(*) from public.storage_v2_event_identity_allocations"));
        Assert.Equal(0, await Count("select count(*) from public.event_hot where event_kind=4624"));
        Assert.Equal(1, await Count("select coalesce(sum(event_count),0)::bigint from public.event_cold_daily where event_kind=4624"));

        async Task Import(Packet packet)
        {
            await ReceiptAsync(owner, packet, ct);
            await using var tx = await app.BeginTransactionAsync(ct);
            await ImportAsync(app, tx, storage, packet, catalog, ct);
            await tx.CommitAsync(ct);
        }

        async Task<long> Count(string sql, long? eventId = null)
        {
            await using var command = new NpgsqlCommand(sql, owner);
            if (eventId is { } value) command.Parameters.AddWithValue("id", value);
            return Assert.IsType<long>(await command.ExecuteScalarAsync(ct));
        }
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public async Task Short_event_retirement_upgrades_rolls_back_and_reapplies_without_application_grants(
        bool expireBeforeRollback, bool expireWhileRolledBack)
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 523);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        string source = Path.Combine(PostCollectionPostgres.Repository(),
            "config/postgres_migrations/524_short_event_retirement.sql");
        string catalog = Path.Combine(PostCollectionPostgres.Repository(), "config/event_catalog.json");
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var cert = new CertificateRequest("CN=synthetic", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        await SeedAsync(owner, fixture.Pg.Root, cert, ct);
        await using var worker = NpgsqlDataSource.Create(fixture.Dsn("sli_storage_login"));
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        await Import(Sample(1));
        await using var readId = new NpgsqlCommand("select event_id from public.event_hot where event_kind=4624", owner);
        long eventId = Assert.IsType<long>(await readId.ExecuteScalarAsync(ct));
        await using var definitions = new NpgsqlCommand("""
            select pg_get_functiondef('public.write_short_events349(jsonb)'::regprocedure)
                 || chr(10) || pg_get_functiondef('public.write_workstation_journal412(uuid,jsonb)'::regprocedure)
                 || chr(10) || pg_get_functiondef('public.expire_short_storage_partitions342(timestamptz,timestamptz,timestamptz)'::regprocedure)
                 || chr(10) || pg_get_functiondef('public.create_event_storage_partitions(date,date)'::regprocedure)
            """, owner);
        string previousWriters = Assert.IsType<string>(await definitions.ExecuteScalarAsync(ct));

        await fixture.Pg.ApplyFileAsync(source, null, ct);
        await VerifyInstalled();
        if (expireBeforeRollback) await Expire();

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(source, ".rollback.sql"), null, ct);
        Assert.Equal(previousWriters, await definitions.ExecuteScalarAsync(ct));
        await using (var query = new NpgsqlCommand("""
            select to_regclass('public.short_event_retirement524') is null
               and to_regclass('public.short_event_generation524') is null
                   and (select max(version) from schema_migrations)=523
                   and not has_table_privilege('adlog_user','public.short_event_retirement_rollback524','SELECT')
                   and not has_table_privilege('adlog_storage_worker','public.short_event_retirement_rollback524','SELECT')
            """, owner))
        {
            Assert.Equal(true, await query.ExecuteScalarAsync(ct));
        }

        if (expireWhileRolledBack)
        {
            await Expire();
            // The old binary can reopen the same UTC day without assigning a generation.
            await using var reopen = new NpgsqlCommand("""
                select public.create_event_storage_partitions(date '2026-10-07',date '2026-10-07')
                """, owner);
            await reopen.ExecuteNonQueryAsync(ct);
        }
        await fixture.Pg.ApplyFileAsync(source, null, ct);
        await VerifyInstalled();
        var repeated = Sample(1);
        repeated.Envelope["sequence"] = 2L;
        await Import(repeated);
        await using (var query = new NpgsqlCommand("""
            select (not exists(select 1 from public.event_hot where event_kind=4624))=@expired
                   and (select sum(event_count) from public.event_cold_daily where event_kind=4624)=1
                   and (select count(*) from public.sli_agent_packet_inbox where imported_at is not null)=2
            """, owner))
        {
            query.Parameters.AddWithValue("expired", expireBeforeRollback || expireWhileRolledBack);
            Assert.Equal(true, await query.ExecuteScalarAsync(ct));
        }

        async Task Expire()
        {
            await using var lifecycle = new LifecycleRuntime(name => name switch
            {
                "ADLOG_PG_DSN" => fixture.Dsn("sli_storage_lifecycle_login"),
                "ADLOG_STORAGE_LIFECYCLE_DELETE_DSN" => fixture.Dsn("sli_storage_lifecycle_delete_login"),
                _ => null
            }, new LifecycleFiles(fixture.Pg.Root));
            Assert.True(await lifecycle.TryLockAsync(StorageLifecycleWorker.LockName, ct));
            await lifecycle.ExpirePartitionsAsync(new DateTime(2026, 11, 1, 0, 0, 0, DateTimeKind.Utc), 1000, ct);
        }

        async Task Import(Packet packet)
        {
            await ReceiptAsync(owner, packet, ct);
            await using var tx = await app.BeginTransactionAsync(ct);
            await ImportAsync(app, tx, worker, packet, catalog, ct);
            await tx.CommitAsync(ct);
        }

        async Task VerifyInstalled()
        {
            await using var query = new NpgsqlCommand("""
                select (select max(version) from schema_migrations)=524
                   and has_table_privilege('adlog_storage_worker','public.short_event_retirement524','SELECT')
                   and not has_table_privilege('adlog_storage_worker','public.short_event_retirement524','INSERT')
                   and not has_table_privilege('adlog_storage_worker','public.short_event_retirement524','UPDATE')
                   and not has_table_privilege('adlog_user','public.short_event_retirement524','SELECT')
                   and has_table_privilege('adlog_storage_worker','public.short_event_generation524','SELECT')
                   and not has_table_privilege('adlog_storage_worker','public.short_event_generation524','UPDATE')
                   and not has_table_privilege('adlog_user','public.short_event_generation524','SELECT')
                   and not has_function_privilege('adlog_user','public.verify_short_event_retirement524(jsonb,boolean)','EXECUTE')
                   and exists(select 1 from public.short_event_retirement524 published
                              where published.event_ids @> cast(@event as bigint))
                """, owner);
            query.Parameters.AddWithValue("event", eventId);
            Assert.Equal(true, await query.ExecuteScalarAsync(ct));
        }
    }

    [Fact]
    public async Task Native_replay_after_retirement_preserves_counts_and_keeps_unseen_late_events()
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var fixture = new SqlPostgresFixture();
        await fixture.InstallAsync(ct, throughVersion: 524);
        await using var admin = await fixture.Pg.OpenAsync(ct);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var cert = new CertificateRequest("CN=synthetic", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        await SeedAsync(admin, fixture.Pg.Root, cert, ct);

        await using var worker = NpgsqlDataSource.Create(fixture.Dsn("sli_storage_login"));
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        string catalog = Path.Combine(PostCollectionPostgres.Repository(), "config/event_catalog.json");
        await using var lifecycle = new LifecycleRuntime(name => name switch
        {
            "ADLOG_PG_DSN" => fixture.Dsn("sli_storage_lifecycle_login"),
            "ADLOG_STORAGE_LIFECYCLE_DELETE_DSN" => fixture.Dsn("sli_storage_lifecycle_delete_login"),
            _ => null
        }, new LifecycleFiles(fixture.Pg.Root));
        Assert.True(await lifecycle.TryLockAsync(StorageLifecycleWorker.LockName, ct));

        await Import(Sample(1));
        Assert.Equal((1L, 1L, 1L), await Counts());
        await using (var publication = new NpgsqlCommand("""
            select exists(select 1 from public.event_hot h join public.short_event_retirement524 published
                            on published.event_ids @> h.event_id
                          join public.short_event_generation524 g using(generation)
                          where h.event_kind=4624 and not g.retired
                            and g.day=(h.time_created_utc at time zone 'UTC')::date)
            """, admin))
        {
            Assert.Equal(true, await publication.ExecuteScalarAsync(ct));
        }
        await using (var writer = await fixture.Pg.OpenAsync(ct))
        await using (var writing = await writer.BeginTransactionAsync(ct))
        {
            await using var guard = new NpgsqlCommand("lock table only public.event_hot in row exclusive mode", writer, writing);
            await guard.ExecuteNonQueryAsync(ct);
            var boundedExpiry = new NpgsqlConnectionStringBuilder(fixture.Dsn("sli_storage_lifecycle_delete_login"))
            {
                Options = "-c role=adlog_storage_lifecycle_delete -c lock_timeout=500ms"
            };
            await using var expiry = new NpgsqlConnection(boundedExpiry.ConnectionString);
            await expiry.OpenAsync(ct);
            await using var expire = new NpgsqlCommand("""
                select * from public.expire_short_storage_partitions342(@hot,@cold,@cold)
                """, expiry);
            expire.Parameters.AddWithValue("hot", DateTime.UtcNow.Date.AddDays(-14));
            expire.Parameters.AddWithValue("cold", DateTime.UtcNow.Date.AddDays(-365));
            var blocked = await Assert.ThrowsAsync<PostgresException>(() => expire.ExecuteNonQueryAsync(ct));
            Assert.Equal(PostgresErrorCodes.LockNotAvailable, blocked.SqlState);
            await writing.RollbackAsync(ct);
        }
        Assert.Equal((1L, 1L, 1L), await Counts());
        await lifecycle.ExpirePartitionsAsync(DateTime.UtcNow.Date, 1000, ct);
        Assert.Equal((0L, 1L, 1L), await Counts());
        await using (var retirement = new NpgsqlCommand("""
            select coalesce(bool_and(g.retired),false)
            from public.short_event_retirement524 published
            join public.short_event_generation524 g using(generation)
            """, admin))
        {
            Assert.Equal(true, await retirement.ExecuteScalarAsync(ct));
        }

        var repeated = Sample(1);
        repeated.Envelope["sequence"] = 2L;
        await Import(repeated);
        Assert.Equal((0L, 1L, 2L), await Counts());

        await Import(Sample(3));
        Assert.Equal((1L, 2L, 3L), await Counts());
        await lifecycle.ExpirePartitionsAsync(DateTime.UtcNow.Date, 1000, ct);

        // A later expiry of the same day must retain the earlier completed IDs too.
        repeated = Sample(1);
        repeated.Envelope["sequence"] = 4L;
        await Import(repeated);
        repeated = Sample(3);
        repeated.Envelope["sequence"] = 5L;
        await Import(repeated);
        Assert.Equal((0L, 2L, 5L), await Counts());

        var conflicting = Sample(1, eventKind: 4720);
        conflicting.Envelope["sequence"] = 6L;
        var conflict = await Assert.ThrowsAsync<DirectSourceConflict>(() => Import(conflicting));
        Assert.True(conflict.Published);
        Assert.Equal((0L, 2L, 5L), await Counts());

        var expireCold = new NpgsqlConnectionStringBuilder(fixture.Dsn("sli_storage_lifecycle_delete_login"))
        {
            Options = "-c role=adlog_storage_lifecycle_delete"
        };
        await using (var expiry = new NpgsqlConnection(expireCold.ConnectionString))
        {
            await expiry.OpenAsync(ct);
            await using var expire = new NpgsqlCommand("select * from public.expire_short_storage_partitions342(@cutoff,@cutoff,@cutoff)", expiry);
            expire.Parameters.AddWithValue("cutoff", new DateTime(2026, 11, 1, 0, 0, 0, DateTimeKind.Utc));
            await expire.ExecuteNonQueryAsync(ct);
        }
        Assert.Equal((0L, 0L, 5L), await Counts());

        repeated = Sample(1);
        repeated.Envelope["sequence"] = 7L;
        await Import(repeated);
        Assert.Equal((0L, 0L, 6L), await Counts());

        await Import(Sample(8));
        Assert.Equal((1L, 1L, 7L), await Counts());

        async Task Import(Packet packet)
        {
            await ReceiptAsync(admin, packet, ct);
            await using var tx = await app.BeginTransactionAsync(ct);
            await ImportAsync(app, tx, worker, packet, catalog, ct);
            await tx.CommitAsync(ct);
        }

        async Task<(long Hot, long Cold, long Imported)> Counts()
        {
            await using var query = new NpgsqlCommand("""
                select (select count(*) from public.event_hot where event_kind=4624),
                       (select coalesce(sum(event_count),0)::bigint from public.event_cold_daily where event_kind=4624),
                       (select count(*) from public.sli_agent_packet_inbox where imported_at is not null)
                """, admin);
            await using var result = await query.ExecuteReaderAsync(ct);
            Assert.True(await result.ReadAsync(ct));
            return (result.GetInt64(0), result.GetInt64(1), result.GetInt64(2));
        }
    }
}
