using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Npgsql;
using Sli.Server.Agents.Consumer;
using Sli.Server.Storage.Direct;
using Sli.Server.Tests.Semantic;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed partial class AdDcImportPerformanceTests
{
    private sealed record BatchAdmissionMetrics(
        double FullSqlMs, double FullCommitMs, double FailedSqlMs, double FailedCommitMs,
        long RowGuardCalls, long UncondReplayUpdates, long PerRowAttestCalls, double PerRowAttestMs,
        long BatchAttestCalls, double BatchAttestMs, long SprayInsertCalls,
        long HotCount, long ColdFactCount, long ColdDailySum, long FailedLogonAttempts,
        long SprayInputCount, long PublicationCount);

    [Fact]
    public async Task HotEvents_570_eliminates_per_row_attestation_and_preserves_equivalence() =>
        await RunBatchAdmissionComparisonAsync(packetSize: 10, warmup: 0, measured: 2, TestContext.Current.CancellationToken);

    [Fact(Explicit = true)]
    public async Task HotEvents_570_eliminates_per_row_attestation_and_speeds_up_mixed_and_failed_logon_packets()
    {
        var (before, after) = await RunBatchAdmissionComparisonAsync(
            packetSize: 40, warmup: 2, measured: 12, TestContext.Current.CancellationToken);

        output.WriteLine(FormattableString.Invariant(
            $"SPEEDUP SQL: full {before.FullSqlMs:F2}->{after.FullSqlMs:F2} ms ({before.FullSqlMs / Math.Max(after.FullSqlMs, 0.01):F2}x), failed-logon {before.FailedSqlMs:F2}->{after.FailedSqlMs:F2} ms ({before.FailedSqlMs / Math.Max(after.FailedSqlMs, 0.01):F2}x), attestation {before.PerRowAttestMs:F2}->{after.BatchAttestMs:F2} ms ({before.PerRowAttestMs / Math.Max(after.BatchAttestMs, 0.01):F2}x)"));
        output.WriteLine(FormattableString.Invariant(
            $"SPEEDUP WITH COMMIT: full {before.FullCommitMs:F2}->{after.FullCommitMs:F2} ms ({before.FullCommitMs / Math.Max(after.FullCommitMs, 0.01):F2}x), failed-logon {before.FailedCommitMs:F2}->{after.FailedCommitMs:F2} ms ({before.FailedCommitMs / Math.Max(after.FailedCommitMs, 0.01):F2}x)"));

        Assert.True(after.BatchAttestMs < before.PerRowAttestMs * 0.6,
            FormattableString.Invariant($"Expected batch attestation <=60% of per-row attestation: before={before.PerRowAttestMs:F2} ms, after={after.BatchAttestMs:F2} ms"));
        Assert.True(after.FailedSqlMs < before.FailedSqlMs * 0.75,
            FormattableString.Invariant($"Expected failed-logon SQL <=75% of 569: before={before.FailedSqlMs:F2} ms, after={after.FailedSqlMs:F2} ms"));
        Assert.True(after.FullSqlMs < before.FullSqlMs,
            FormattableString.Invariant($"Expected full HotEvents SQL faster than 569: before={before.FullSqlMs:F2} ms, after={after.FullSqlMs:F2} ms"));
    }

    private async Task<(BatchAdmissionMetrics Before, BatchAdmissionMetrics After)> RunBatchAdmissionComparisonAsync(
        int packetSize, int warmup, int measured, CancellationToken ct)
    {
        using var environment = new SemanticProducerPostgresTests.Admission(mode: null);
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 569);
        await using (var configure = await fixture.Pg.OpenAsync(ct))
        {
            await PostCollectionPostgres.Sql(configure, "alter system set shared_preload_libraries='pg_stat_statements'", ct);
            await PostCollectionPostgres.Sql(configure, "alter system set pg_stat_statements.track='all'", ct);
        }
        await fixture.Pg.RestartExistingAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, "create extension pg_stat_statements", ct);

        var day = DateTime.UtcNow.Date.AddDays(-1);
        await PostCollectionPostgres.Sql(owner,
            $"select public.create_event_storage_partitions(date '{day.AddDays(-30):yyyy-MM-dd}',date '{day:yyyy-MM-dd}')", ct);

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var cert = new CertificateRequest("CN=synthetic", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        await SeedAsync(owner, fixture.Pg.Root, cert, ct);

        string catalog = Path.Combine(PostCollectionPostgres.Repository(), "config/event_catalog.json");
        string migration570 = MigrationDirectory.Read(570).Single(item => item.Version == 570).Path;
        await using var worker = NpgsqlDataSource.Create(fixture.Dsn("sli_storage_login"));
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);

        async Task<BatchAdmissionMetrics> RunBenchAsync(string label, int baseRecord)
        {
            await PostCollectionPostgres.Sql(owner, "select public.pg_stat_statements_reset()", ct);
            var fullSqlTimes = new List<double>(measured);
            var fullCommitTimes = new List<double>(measured);
            var failedSqlTimes = new List<double>(measured);
            var failedCommitTimes = new List<double>(measured);
            int rec = baseRecord;

            // 1. Full hot-event packets (mixed 4624/4625-real/4769)
            for (int i = 0; i < warmup + measured; i++)
            {
                var packet = Sample(rec, packetSize, eventXml: r =>
                    new VolumeEvent(r % 5 == 0 ? 4624 : r % 7 == 0 ? 4769 : 4625,
                        day.AddHours(10).AddMilliseconds(r), $"fixture-real-user-{r % 80:D3}",
                        $"192.0.2.{r % 200 + 1}", AccountId: r % 80 + 1).Xml(r));
                rec += packetSize;
                await ReceiptAsync(owner, packet, ct);
                long started = 0;
                await using var tx = await app.BeginTransactionAsync(ct);
                await DirectAdDcPacket.ImportAsync(app, tx, worker, Guid.Parse(packet.Envelope["packet_id"]!.GetValue<string>()),
                    packet.Envelope, packet.Payload, packet.Rows, catalog, ct,
                    step => { if (step == AdDcProjectionStep.HotEvents) started = Stopwatch.GetTimestamp(); });
                double sqlMs = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                await tx.CommitAsync(ct);
                double commitMs = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                if (i >= warmup) { fullSqlTimes.Add(sqlMs); fullCommitTimes.Add(commitMs); }
            }

            // 2. Compacted unknown-account failed-logon packets (4625 spray + 4776)
            for (int i = 0; i < warmup + measured; i++)
            {
                var packet = Sample(rec, packetSize, eventXml: r =>
                    new VolumeEvent(r % 2 == 0 ? 4625 : 4776,
                        day.AddHours(12).AddMilliseconds(r), $"fixture-unknown-user-{r:D6}",
                        "192.0.2.77", AccountId: 0).Xml(r));
                rec += packetSize;
                await ReceiptAsync(owner, packet, ct);
                long started = 0;
                await using var tx = await app.BeginTransactionAsync(ct);
                await DirectAdDcPacket.ImportAsync(app, tx, worker, Guid.Parse(packet.Envelope["packet_id"]!.GetValue<string>()),
                    packet.Envelope, packet.Payload, packet.Rows, catalog, ct,
                    step => { if (step == AdDcProjectionStep.HotEvents) started = Stopwatch.GetTimestamp(); });
                double sqlMs = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                await tx.CommitAsync(ct);
                double commitMs = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                if (i >= warmup) { failedSqlTimes.Add(sqlMs); failedCommitTimes.Add(commitMs); }
            }

            double fullSql = Median(fullSqlTimes), fullCommit = Median(fullCommitTimes);
            double failedSql = Median(failedSqlTimes), failedCommit = Median(failedCommitTimes);
            output.WriteLine(FormattableString.Invariant(
                $"{label}: full HotEvents sql={fullSql:F2} ms (with commit={fullCommit:F2} ms), failed-logon HotEvents sql={failedSql:F2} ms (with commit={failedCommit:F2} ms) [{packetSize} rows/pkt]"));

            long rowGuardCalls = 0, replayUpdates = 0, perRowAttestCalls = 0, batchAttestCalls = 0, sprayInsertCalls = 0;
            double perRowAttestMs = 0, batchAttestMs = 0;
            await using (var stats = new NpgsqlCommand("""
                select coalesce(sum(calls) filter (where query like '%failed_logon_alias_sha555 is not null%' and query like '%a.id=new.event_id%'),0)::bigint,
                       coalesce(sum(calls) filter (where query like '%update public.event_hot h set method=i.method%'),0)::bigint,
                       coalesce(sum(calls) filter (where query like '%from public.sli_agent_packet_inbox i%' and query like '%i.event_rows->%'),0)::bigint,
                       coalesce(sum(total_exec_time) filter (where query like '%from public.sli_agent_packet_inbox i%' and query like '%i.event_rows->%'),0)::double precision,
                       coalesce(sum(calls) filter (where query like '%with raw_rows as materialized (%' and query like '%join public.sli_agent_packet_inbox i%'),0)::bigint,
                       coalesce(sum(total_exec_time) filter (where query like '%with raw_rows as materialized (%' and query like '%join public.sli_agent_packet_inbox i%'),0)::double precision,
                       coalesce(sum(calls) filter (where query like '%insert into public.failed_logon_spray_inputs555(%'),0)::bigint
                from public.pg_stat_statements where not toplevel;
                """, owner))
            {
                await using var r = await stats.ExecuteReaderAsync(ct);
                Assert.True(await r.ReadAsync(ct));
                rowGuardCalls = r.GetInt64(0);
                replayUpdates = r.GetInt64(1);
                perRowAttestCalls = r.GetInt64(2);
                perRowAttestMs = r.GetDouble(3);
                batchAttestCalls = r.GetInt64(4);
                batchAttestMs = r.GetDouble(5);
                sprayInsertCalls = r.GetInt64(6);
            }

            long hotCount = 0, coldFactCount = 0, coldDailySum = 0, failedLogonAttempts = 0, sprayInputCount = 0, publicationCount = 0;
            await using (var totals = new NpgsqlCommand("""
                select (select count(*) from public.event_hot where source_sha256 is not null)::bigint,
                       (select count(*) from public.event_cold_facts where source_sha256 is not null)::bigint,
                       (select coalesce(sum(event_count),0) from public.event_cold_daily)::bigint,
                       (select coalesce(sum(attempts),0) from public.failed_logon_counts)::bigint,
                       (select count(*) from public.failed_logon_spray_inputs555)::bigint,
                       (select count(*) from public.failed_logon_publications535)::bigint
                """, owner))
            {
                await using var r = await totals.ExecuteReaderAsync(ct);
                Assert.True(await r.ReadAsync(ct));
                hotCount = r.GetInt64(0);
                coldFactCount = r.GetInt64(1);
                coldDailySum = r.GetInt64(2);
                failedLogonAttempts = r.GetInt64(3);
                sprayInputCount = r.GetInt64(4);
                publicationCount = r.GetInt64(5);
            }

            await using (var top = new NpgsqlCommand("""
                select calls, round((total_exec_time)::numeric,2), round((total_exec_time/greatest(calls,1))::numeric,3),
                       left(regexp_replace(query,'\s+',' ','g'),140)
                from public.pg_stat_statements
                where not toplevel
                order by total_exec_time desc limit 12
                """, owner))
            {
                await using var r = await top.ExecuteReaderAsync(ct);
                while (await r.ReadAsync(ct))
                    output.WriteLine(FormattableString.Invariant($"  [{label}] {r.GetInt64(0),5} calls | {r.GetDecimal(1),8:F2} ms total | {r.GetDecimal(2),7:F3} ms/call | {r.GetString(3)}"));
            }

            return new(fullSql, fullCommit, failedSql, failedCommit, rowGuardCalls, replayUpdates,
                perRowAttestCalls, perRowAttestMs, batchAttestCalls, batchAttestMs, sprayInsertCalls,
                hotCount, coldFactCount, coldDailySum, failedLogonAttempts, sprayInputCount, publicationCount);
        }

        // Base records aligned modulo lcm(2,5,7,80,200)=2800 so both phases produce identical event distributions.
        var before = await RunBenchAsync("BEFORE-569", 11_200);
        await fixture.Pg.ApplyFileAsync(migration570, null, ct);
        var after = await RunBenchAsync("AFTER-570", 50_400);

        int totalPackets = 2 * (warmup + measured);
        Assert.True(before.RowGuardCalls > 0);
        Assert.Equal(0L, after.RowGuardCalls);
        Assert.True(before.UncondReplayUpdates > 0);
        Assert.Equal(0L, after.UncondReplayUpdates);
        Assert.Equal((long)totalPackets * packetSize, before.PerRowAttestCalls);
        Assert.Equal(0L, after.PerRowAttestCalls);
        Assert.Equal((long)totalPackets, after.BatchAttestCalls);
        Assert.True(before.SprayInsertCalls >= (warmup + measured) * (packetSize / 2));
        Assert.Equal((long)(warmup + measured), after.SprayInsertCalls);

        Assert.Equal(before.HotCount, after.HotCount - before.HotCount);
        Assert.Equal(before.ColdFactCount, after.ColdFactCount - before.ColdFactCount);
        Assert.Equal(before.ColdDailySum, after.ColdDailySum - before.ColdDailySum);
        Assert.Equal(before.FailedLogonAttempts, after.FailedLogonAttempts - before.FailedLogonAttempts);
        Assert.Equal(before.SprayInputCount, after.SprayInputCount - before.SprayInputCount);
        Assert.True(after.PublicationCount >= before.PublicationCount);
        await fixture.AssertNoSqlErrorsAsync(ct);

        return (before, after);

        static double Median(List<double> values)
        {
            double[] ordered = values.Order().ToArray();
            int mid = ordered.Length / 2;
            return ordered.Length % 2 == 0 ? (ordered[mid - 1] + ordered[mid]) / 2 : ordered[mid];
        }
    }
}
