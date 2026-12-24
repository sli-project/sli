using System.Diagnostics;
using System.Security.Cryptography;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Storage.Lifecycle;
using Sli.Server.Tests.Semantic;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed partial class AdDcImportPerformanceTests
{
    private const int RollingDays = 20;
    private const int RollingCounted = 35_000;
    private const int RollingFull = 10_000;
    private const int RollingWorkstations = 5_000;
    private const int RollingDailyInput = RollingCounted + RollingFull + RollingWorkstations;

    [Fact(Explicit = true)]
    public Task Workstation_process_volume_creates_no_local_admin_work() => WorkstationVolume(fullImport: true);

    [Fact(Explicit = true)]
    public Task Workstation_trigger_volume_ignores_processes_and_discovers_one_addition() => WorkstationVolume(fullImport: false);

    private async Task WorkstationVolume(bool fullImport)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        using var environment = new SemanticProducerPostgresTests.Admission();
        environment.Set("Sli__Storage__ShortEventReads", "true");
        await using var ingest = await VolumeIngest.CreateAsync(fixture, owner, environment, ct);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var station = await ingest.EnrollVolumeWorkstationAsync(fixture, owner, key, ct);
        using var certificate = station.Certificate;
        using var client = station.Client;
        var start = DateTimeOffset.UtcNow;
        var clock = Stopwatch.StartNew();
        if (fullImport)
        {
            for (int chunk = 0; chunk < 30; chunk++)
            {
                var day = start.AddHours(-8).AddMilliseconds(chunk * 10);
                Assert.Equal(10_000, await ingest.WriteVolumeWorkstationDayAsync(station, key, day, 10_000, ct, dense: true));
                VolumeProgress($"Workstation 4688 accepted {(chunk + 1) * 10_000} in {clock.Elapsed}.");
            }
        }
        else
        {
            Assert.Equal(1, await ingest.WriteVolumeWorkstationDayAsync(station, key, start.AddHours(-8), 1, ct, dense: true));
            // Replay only the statement trigger on a private table. Never write
            // the repeated test rows into the journal or disable admission.
            await PostCollectionPostgres.Sql(owner, """
                create temporary table sample724 as select * from public.event_hot where event_kind=4688 limit 1;
                create temporary table measured724 as select * from sample724 with no data;
                do $$ begin
                    execute (select replace(prior,'public.catalog_detection_hot_stmt570()', 'pg_temp.previous570()')
                        from public.workstation_restore724 where signature='public.catalog_detection_hot_stmt570()'::regprocedure);
                end $$;
                create trigger before724 after insert on measured724 referencing new table as new_rows
                    for each statement execute function pg_temp.previous570();
                """, ct);
            await MeasureTrigger("before724");
            await PostCollectionPostgres.Sql(owner, """
                truncate measured724;
                drop trigger before724 on measured724;
                create trigger after724 after insert on measured724 referencing new table as new_rows
                    for each statement execute function public.catalog_detection_hot_stmt570();
                """, ct);
            await MeasureTrigger("after724");

            async Task MeasureTrigger(string name)
            {
                await using var cmd = new NpgsqlCommand("""
                    explain (analyze, buffers, format json)
                    insert into measured724 select s.* from sample724 s cross join generate_series(1,300000)
                    """, owner) { CommandTimeout = 0 };
                var plan = System.Text.Json.Nodes.JsonNode.Parse((string)(await cmd.ExecuteScalarAsync(ct))!)![0]!;
                Assert.Equal(300_000, plan["Plan"]!["Plans"]![0]!["Actual Rows"]!.GetValue<double>());
                var trigger = Assert.Single(plan["Triggers"]!.AsArray())!;
                Assert.Equal(name, trigger["Trigger Name"]!.ToString());
                output.WriteLine($"{name} trigger {trigger["Time"]} ms for 300,000 rows");
            }
        }
        await using var runtime = PasswordThresholdPostgresTests.Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var discovery = Stopwatch.StartNew();
        await using var sources = new NpgsqlCommand("""
            select count(*) from public.default_detection_sources()
            where source#>>'{scope,plugin_id}'='sli.workstations'
            """, worker);
        Assert.Equal(0L, await sources.ExecuteScalarAsync(ct));
        output.WriteLine($"Discovery after 300,000 workstation events took {discovery.Elapsed}.");
        await using var empty = new NpgsqlCommand("""
            select not exists(select from workstation_pending724)
               and not exists(select from workstation_scopes724)
               and not exists(select from finding_evidence_source_bindings where plugin_id='sli.workstations' and storage_kind='core_event')
               and not exists(select from semantic_risk_policies where definition_json->>'scenario_kind'='qw.workstation-local-admin')
            """, owner);
        Assert.Equal(true, await empty.ExecuteScalarAsync(ct));
        Assert.Equal(1, await ingest.WriteVolumeWorkstationDayAsync(station, key, DateTimeOffset.UtcNow.AddHours(-8),
            1, ct, dense: true, localAdmin: true));
        Assert.Equal(1L, await sources.ExecuteScalarAsync(ct));
        await using var count = new NpgsqlCommand("select count(*) from workstation_pending724", owner);
        Assert.Equal(1L, await count.ExecuteScalarAsync(ct));
    }

    [Fact(Explicit = true)]
    public async Task Rolling_storage_plateau_stor12()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        using var environment = new SemanticProducerPostgresTests.Admission();
        environment.Set("Sli__Storage__ShortEventReads", "true");
        await using var ingest = await VolumeIngest.CreateAsync(fixture, owner, environment, ct);
        await EnableRollingPasswordDetectionAsync(owner, ct);
        using var workstationKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var workstation = await ingest.EnrollVolumeWorkstationAsync(fixture, owner, workstationKey, ct);
        using var workstationCertificate = workstation.Certificate;
        using var workstationClient = workstation.Client;

        using var state = new StorageLifecycleTests.State();
        await using var lifecycle = RollingLifecycle(fixture, state);
        Assert.True(await lifecycle.TryLockAsync(StorageLifecycleWorker.LockName, ct));
        await using var runtime = PasswordThresholdPostgresTests.Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(Environment.GetEnvironmentVariable),
            SemanticRuntimeSettings.FindingsMode, new SemanticProductionOptions().Limit);

        var end = new DateTimeOffset(DateTime.UtcNow.Date);
        var first = end.AddDays(-RollingDays);
        var baseline = await RelationSizesAsync(owner, ct);
        Dictionary<string, long>? day15 = null;
        long finding = 0;
        System.Text.Json.Nodes.JsonObject? evidence = null;
        long accepted = 0;
        for (int day = 1; day <= RollingDays; day++)
        {
            var date = first.AddDays(day - 1);
            VolumeProgress($"stor12 day {day:D2} ingest started ({date:yyyy-MM-dd} UTC)");
            var clock = Stopwatch.StartNew();
            DateTime wallStart;
            await using (var stamp = new NpgsqlCommand("select clock_timestamp()", owner))
                wallStart = Assert.IsType<DateTime>(await stamp.ExecuteScalarAsync(ct));

            var findingSeeds = day == 1 ? RollingFindingEvents(date.AddMinutes(1)).ToArray() : [];
            if (findingSeeds.Length > 0)
            {
                await ingest.WriteAsync(findingSeeds, "Security", ct);
                finding = await PublishRollingFindingAsync(fixture, owner, date.AddMinutes(2), ct);
                evidence = await RollingFindingDetailsAsync(fixture, finding, ct);
                VolumeProgress($"stor12 day 01 published finding {finding}; evidence entries: {evidence["evidence"]!.AsArray().Count}");
            }
            await ingest.WriteAsync(RollingDcDay(date, findingSeeds.Length), "Security", ct);
            Assert.Equal(RollingWorkstations,
                await ingest.WriteVolumeWorkstationDayAsync(workstation, workstationKey, date, RollingWorkstations, ct));
            accepted += await AssertRollingAcceptedAsync(owner, date, ct);
            var ingestion = clock.Elapsed;

            var scope = await PasswordThresholdPostgresTests.Scope(worker, ct);
            foreach (string rule in PasswordAttacks.Rules)
                await PasswordThresholdPostgresTests.Pass(runtime, worker, scope, rule, date.AddDays(1), ct);
            await DrainRollingSemanticAsync(production, worker, ct);
            var semantic = clock.Elapsed - ingestion;
            await AgeRollingTransportAsync(owner, wallStart, date.AddHours(23), ct);
            await RunRollingCycleAsync(lifecycle, state, date.AddDays(1), ct);
            var expired = await CountEligibleRollingExpiredAsync(owner, date.AddDays(1 - 14), ct);
            var sizes = await RelationSizesAsync(owner, ct);
            VolumeProgress(FormattableString.Invariant(
                $"stor12 day {day:D2} accepted={accepted} bytes={sizes["database"]} bytes/input={(sizes["database"] - baseline["database"]) / (double)accepted:F2} eligible_expired={expired} ingest_s={ingestion.TotalSeconds:F1} semantic_s={semantic.TotalSeconds:F1} lifecycle_s={(clock.Elapsed - ingestion - semantic).TotalSeconds:F1}"));
            Assert.Equal(0L, expired);
            if (day == 15)
            {
                day15 = sizes;
                ReportRollingSizes(day, sizes, baseline, accepted);
            }
            if (day == RollingDays)
            {
                ReportRollingSizes(day, sizes, baseline, accepted);
                var checkpoint = Assert.IsType<Dictionary<string, long>>(day15);
                long at15 = checkpoint["database"], at20 = sizes["database"];
                var ratio = at20 / (double)at15;
                var after = await RollingFindingDetailsAsync(fixture, finding, ct);
                VolumeProgress(FormattableString.Invariant(
                    $"stor12 day 15={at15} bytes, day 20={at20} bytes, ratio={ratio:F6}; finding {finding} readable with {after["evidence"]!.AsArray().Count} evidence entries"));
                Assert.True(System.Text.Json.Nodes.JsonNode.DeepEquals(evidence, after));
                Assert.Equal((long)RollingDailyInput * RollingDays, accepted);
                Assert.InRange(ratio, 0.90, 1.10);
            }
        }
    }

    private static VolumeEvent[] RollingDcDay(DateTimeOffset day, int findingEvents)
    {
        var events = new List<VolumeEvent>(RollingCounted + RollingFull);
        int full = RollingFull - findingEvents;
        for (int i = 0; i < RollingCounted; i++)
            events.Add(new(i % 2 == 0 ? 4625 : 4776, day.AddMinutes(5).AddSeconds(i),
                $"rolling-missing-{i % 64:D2}", "192.0.2.17", "rolling-client"));
        for (int i = 0; i < full; i++)
            events.Add(new(i % 2 == 0 ? 4688 : 4624, day.AddHours(12).AddSeconds(i), VolumeAccount(i % 128 + 1),
                "198.51.100.2", AccountId: i % 128 + 1));
        return events.ToArray();
    }

    private static async Task<long> AssertRollingAcceptedAsync(NpgsqlConnection owner, DateTimeOffset date, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select
              (select count(*) from storage_v2_event_identity_allocations
               where time_created_utc>=@start and time_created_utc<@end
                 and failed_logon_representation_sha555 is not null and failed_logon_alias_sha555 is not null),
              (select count(*) from event_hot where time_created_utc>=@start and time_created_utc<@end
                 and method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'),
              (select count(*) from event_hot where time_created_utc>=@start and time_created_utc<@end
                 and method#>>'{$origin,plugin_id}'='sli.workstations')
            """, owner);
        command.Parameters.AddWithValue("start", date);
        command.Parameters.AddWithValue("end", date.AddDays(1));
        await using var read = await command.ExecuteReaderAsync(ct);
        Assert.True(await read.ReadAsync(ct));
        Assert.Equal((long)RollingCounted, read.GetInt64(0));
        Assert.Equal((long)RollingFull, read.GetInt64(1));
        Assert.Equal((long)RollingWorkstations, read.GetInt64(2));
        return read.GetInt64(0) + read.GetInt64(1) + read.GetInt64(2);
    }

    private static async Task DrainRollingSemanticAsync(SemanticProduction production, NpgsqlConnection worker,
        CancellationToken ct)
    {
        for (;;)
        {
            var processing = await production.ProcessOutbox(worker, ct);
            var dispatch = await production.ProcessDispatch(worker, ct);
            var risk = await production.ProcessRisk(worker, ct);
            foreach (var stage in new[] { processing, dispatch, risk })
                Assert.Equal(0L, LifecycleJson.Number(stage, "failed"));
            if (new[] { processing, dispatch, risk }.All(stage => LifecycleJson.Number(stage, "claimed") == 0))
                return;
        }
    }

    private static async Task AgeRollingTransportAsync(NpgsqlConnection owner, DateTime wallStart, DateTimeOffset completed,
        CancellationToken ct)
    {
        // The test advances UTC days without sleeping. Age only this day's real,
        // completed transport/work metadata. Leave signed content and sequence intact.
        await using var command = new NpgsqlCommand("""
            with batch as materialized (
              select packet_id from sli_agent_packet_inbox
              where received_at>=@wall_start and imported_at is not null
                and envelope->>'module_id' in ('sli.windows.ad-dc','sli.workstations')
            ), receipts as (
              update sli_agent_receipts r set received_at=@completed from batch b where r.packet_id=b.packet_id
            )
            update sli_agent_packet_inbox i set received_at=@completed, imported_at=@completed
            from batch b where i.packet_id=b.packet_id;
            update semantic_processing_outbox set created_at=@completed,updated_at=@completed,completed_at=@completed
              where created_at>=@wall_start and status='completed';
            """, owner);
        command.Parameters.AddWithValue("wall_start", wallStart);
        command.Parameters.AddWithValue("completed", completed);
        await command.ExecuteNonQueryAsync(ct);
    }

    private static void ReportRollingSizes(int day, Dictionary<string, long> sizes, Dictionary<string, long> baseline, long input)
    {
        VolumeProgress($"stor12 day {day} | relation | total bytes | delta bytes / accepted event");
        foreach (var (name, bytes) in sizes.OrderByDescending(pair => pair.Value))
            VolumeProgress(FormattableString.Invariant(
                $"stor12 day {day} | {name} | {bytes} | {(bytes - baseline.GetValueOrDefault(name)) / (double)input:F2}"));
    }

    private static async Task<long> CountEligibleRollingExpiredAsync(NpgsqlConnection owner, DateTimeOffset cutoff,
        CancellationToken ct)
    {
        // Migration 548 keeps referenced rows. Check the post-cycle excess
        // using the same references, including backlogged semantic work.
        await using var query = new NpgsqlCommand("""
            with active_outbox as not materialized (
                select source_event_id from semantic_processing_outbox
                where status='leased' or (status in ('queued','failed') and attempt_count<max_attempts)
            )
            select
                (select count(*) from event_hot where time_created_utc<@cutoff)
                + (select count(*) from canonical_action_evidence e
                    join canonical_actions a using(canonical_action_id)
                    join normalized_events n using(normalized_event_id)
                    where a.occurred_at_utc<@cutoff and n.occurred_at_utc<@cutoff
                      and not hot_processing_action_referenced548(a.canonical_action_id))
                + (select count(*) from canonical_actions a
                    where a.occurred_at_utc<@cutoff and not hot_processing_action_referenced548(a.canonical_action_id)
                      and not exists(select 1 from canonical_action_evidence e where e.canonical_action_id=a.canonical_action_id))
                + (select count(*) from normalized_events n where n.occurred_at_utc<@cutoff
                    and not exists(select 1 from canonical_action_evidence e where e.normalized_event_id=n.normalized_event_id)
                    and not exists(select 1 from entity_identity_semantic_replays_v2 x where x.old_normalized_event_id=n.normalized_event_id)
                    and not exists(select 1 from entity_identity_semantic_replays_v2 x where x.new_normalized_event_id=n.normalized_event_id)
                    and not exists(select 1 from semantic_correlation_candidate_evidence x where x.normalized_event_id=n.normalized_event_id)
                    and not exists(select 1 from semantic_correlation_dispatch_jobs x where x.normalized_event_id=n.normalized_event_id)
                    and not exists(select 1 from semantic_scenario_evidence x where x.normalized_event_id=n.normalized_event_id)
                    and not exists(select 1 from active_outbox x where x.source_event_id=n.source_event_id))
                + (select count(*) from storage_v2_event_identity_allocations a where a.time_created_utc<@cutoff
                    and not exists(select 1 from entity_state_current x where x.source_event_db_id=a.id)
                    and not exists(select 1 from entity_states x where x.evidence_event_id=a.id)
                    and not exists(select 1 from dc_catalog_event_origins401 x where x.event_id=a.id)
                    and not exists(select 1 from finding_event_copies337 x where x.event_id=a.id)
                    and not exists(select 1 from finding_evidence x where x.event_id=a.id)
                    and not exists(select 1 from finding_evidence_refs x where x.storage_kind='core_event' and x.native_id=a.id::text)
                    and not exists(select 1 from normalized_events x where x.source_event_id=a.id)
                    and not exists(select 1 from entity_state_projection_jobs x where x.source_event_db_id=a.id
                        and x.status in ('queued','running','failed'))
                    and not exists(select 1 from active_outbox x where x.source_event_id=a.id))
            """, owner);
        query.Parameters.AddWithValue("cutoff", cutoff);
        return Assert.IsType<long>(await query.ExecuteScalarAsync(ct));
    }

    internal sealed partial class VolumeIngest
    {
        private const string RollingStationName = "ROLLING-STATION";
        private const string RollingStationChannel = "Security";
        private CapturedPosition? rollingStationCursor;
        private long rollingStationSequence;
        private int rollingStationRecord;

        internal sealed record RollingStation(Guid Agent, Guid Host, System.Security.Cryptography.X509Certificates.X509Certificate2 Certificate,
            WorkstationPolicy Policy, HttpClient Client);

        internal async Task<RollingStation> EnrollVolumeWorkstationAsync(SqlPostgresFixture fixture, NpgsqlConnection owner, ECDsa signer,
            CancellationToken ct)
        {
            var (agent, host, certificate, policy) = await AgentPacketReportPostgresTests.EnrollPackagedWorkstationAsync(
                fixture, owner, certificates.Ca, signer, RollingStationName, ct);
            return new(agent, host, certificate, policy, VolumeClient(certificate));
        }

        internal async Task<int> WriteVolumeWorkstationDayAsync(RollingStation station, ECDsa key, DateTimeOffset day, int count,
            CancellationToken ct, bool dense = false, bool localAdmin = false)
        {
            var signer = new EcdsaPacketSigner(key);
            int accepted = 0;
            while (accepted < count)
            {
                var events = Enumerable.Range(0, Math.Min(station.Policy.BatchSize, count - accepted))
                    .Select(index => RollingStationEvent(rollingStationRecord + 1 + index, dense
                        ? day.AddHours(8).AddTicks((accepted + index) * 10L)
                        : day.AddHours(8).AddSeconds(accepted + index), localAdmin))
                    .ToArray();
                var collector = new WorkstationsModule(station.Host.ToString("D"), station.Policy, new VolumeLog(events));
                var sample = Assert.IsType<Sample>(collector.Collect(rollingStationCursor, dense ? DateTimeOffset.UtcNow : day.AddHours(10), RollingStationChannel).Sample);
                var packet = Packets.Make(signer, station.Agent.ToString("D"), ++rollingStationSequence, sample, DateTimeOffset.UtcNow);
                var receipt = await AgentPacketReportPostgresTests.PostAsync(station.Client, packet, ct);
                Assert.True(receipt["status"]?.ToString() == "committed", receipt.ToJsonString());
                var result = await consumer.RunOnceAsync(1, ct);
                Assert.True(result.Imported == 1, string.Join(", ", result.PendingReasons));
                int collected = sample.Payload["records"]!.AsArray().Count;
                Assert.True(collected > 0 && sample.FilteredCount == 0);
                accepted += collected;
                rollingStationRecord += collected;
                rollingStationCursor = new(sample.Generation, sample.CursorAfter);
            }
            return accepted;
        }

        private static EventRow RollingStationEvent(int record, DateTimeOffset at, bool localAdmin = false) => localAdmin
            ? new(FormattableString.Invariant($"""
                <Event xmlns="{EventXml.Namespace}"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4732</EventID>
                <EventRecordID>{record}</EventRecordID><TimeCreated SystemTime="{Iso8601.Format(at)}"/>
                <Channel>{RollingStationChannel}</Channel><Computer>{RollingStationName.ToLowerInvariant()}.example.test</Computer>
                </System><EventData><Data Name="TargetSid">S-1-5-32-544</Data>
                <Data Name="MemberSid">S-1-5-21-100000001-200000002-300000003-1001</Data></EventData></Event>
                """), $"bookmark-{record}")
            : new(FormattableString.Invariant($"""
            <Event xmlns="{EventXml.Namespace}"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4688</EventID>
            <EventRecordID>{record}</EventRecordID><TimeCreated SystemTime="{Iso8601.Format(at)}"/>
            <Channel>{RollingStationChannel}</Channel><Computer>{RollingStationName.ToLowerInvariant()}.example.test</Computer>
            </System><EventData><Data Name="NewProcessName">C:\Windows\synthetic.exe</Data></EventData></Event>
            """), $"bookmark-{record}");
    }
}
