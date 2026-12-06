using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using Npgsql;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Consumer;
using Sli.Server.Storage.Direct;
using Sli.Server.Tests.Semantic;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed partial class AdDcImportPerformanceTests
{
    [Fact(Explicit = true)]
    [Trait("Kind", "Volume")]
    public async Task HotEvents_median_is_at_most_100_ms_for_42_KiB_packets_with_31_days_and_2M_failures_per_day()
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission(mode: null);
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var day = DateTime.UtcNow.Date.AddDays(-1);
        await LoadHotEventHistoryAsync(fixture, owner, day, ct);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = new CertificateRequest("CN=synthetic", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        await SeedAsync(owner, fixture.Pg.Root, certificate, ct);
        var measurements = await MeasureHotEventPacketsAsync(owner, fixture.Dsn("adlog_user"),
            fixture.Dsn("sli_storage_login"), day, 1000, ct);
        double median = measurements.Order().ElementAt(measurements.Length / 2);
        Assert.True(median <= 100, FormattableString.Invariant($"HotEvents median was {median:F1} ms."));
    }

    [Fact]
    public async Task HotEvents_skips_unneeded_retirement_checks_with_at_most_four_client_commands()
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission(mode: null);
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using (var configure = await fixture.Pg.OpenAsync(ct))
        {
            await PostCollectionPostgres.Sql(configure, "alter system set shared_preload_libraries='pg_stat_statements'", ct);
            await PostCollectionPostgres.Sql(configure, "alter system set pg_stat_statements.track='all'", ct);
        }
        await fixture.Pg.RestartExistingAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, "create extension pg_stat_statements", ct);

        var day = DateTime.UtcNow.Date.AddDays(-2);
        await using (var partitions = new NpgsqlCommand("select public.create_event_storage_partitions(@first,@last)", owner))
        {
            partitions.Parameters.AddWithValue("first", DateOnly.FromDateTime(day));
            partitions.Parameters.AddWithValue("last", DateOnly.FromDateTime(day.AddDays(2)));
            await partitions.ExecuteNonQueryAsync(ct);
        }
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = new CertificateRequest("CN=synthetic", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        await SeedAsync(owner, fixture.Pg.Root, certificate, ct);

        string catalog = Path.Combine(PostCollectionPostgres.Repository(), "config/event_catalog.json");
        await using var worker = NpgsqlDataSource.Create(fixture.Dsn("sli_storage_login"));
        using var profile = new CommandProfile(output);
        using var logging = LoggerFactory.Create(builder => builder.SetMinimumLevel(LogLevel.Debug).AddProvider(profile));
        await using var appSource = new NpgsqlDataSourceBuilder(fixture.Dsn("adlog_user")).UseLoggerFactory(logging).Build();
        await using var app = await appSource.OpenConnectionAsync(ct);

        var full = Sample(1, eventXml: record => new VolumeEvent(4625, day.AddHours(12),
            "fixture-user", "192.0.2.1", AccountId: 1).Xml(record));
        var counted = Sample(2, eventXml: record => new VolumeEvent(4776, day.AddDays(1).AddHours(12),
            "fixture-missing-user").Xml(record));

        await Import(full);
        Assert.Equal((1L, 0L), await RetirementCalls());
        await Import(counted);
        Assert.Equal((1L, 0L), await RetirementCalls());
        await using (var stored = new NpgsqlCommand("""
            select (select count(*) from public.event_hot)=1
               and (select coalesce(sum(attempts),0) from public.failed_logon_counts)=1;
            """, owner))
            Assert.Equal(true, await stored.ExecuteScalarAsync(ct));

        // Hold a prepared packet across retirement so the writer receives the stale identity.
        await using var stale = await app.BeginTransactionAsync(ct);
        var batch = await DirectAdDcPacket.PrepareImportAsync(app, stale, worker, PacketId(full),
            full.Envelope, full.Payload, full.Rows, catalog, ct);
        Assert.NotNull(batch);
        Assert.Single(batch.Events);
        var expiryDsn = new NpgsqlConnectionStringBuilder(fixture.Dsn("sli_storage_lifecycle_delete_login"))
        {
            Options = "-c role=adlog_storage_lifecycle_delete"
        };
        await using (var expiry = new NpgsqlConnection(expiryDsn.ConnectionString))
        {
            await expiry.OpenAsync(ct);
            await using var expire = new NpgsqlCommand("select * from public.expire_short_storage_partitions342(@hot,@cold,@cold)", expiry);
            expire.Parameters.AddWithValue("hot", day.AddDays(1));
            expire.Parameters.AddWithValue("cold", day.AddDays(-365));
            await expire.ExecuteNonQueryAsync(ct);
        }
        var rejected = await Assert.ThrowsAsync<PostgresException>(() => batch.FinalizeAsync(app, stale, ct));
        Assert.Equal(PostgresErrorCodes.SerializationFailure, rejected.SqlState);
        Assert.Equal("short_event_retired_retry", rejected.MessageText);
        await stale.RollbackAsync(ct);
        var afterRetirement = await RetirementCalls();
        Assert.Equal(1L, afterRetirement.Probes);

        var fresh = Sample(3, eventXml: record => new VolumeEvent(4625, day.AddDays(1).AddHours(12),
            "fixture-user", "192.0.2.1", AccountId: 1).Xml(record));
        await Import(fresh);
        Assert.Equal((afterRetirement.Verifications + 1, 1L), await RetirementCalls());

        static Guid PacketId(Packet packet) => Guid.Parse(packet.Envelope["packet_id"]!.GetValue<string>());

        async Task Import(Packet packet)
        {
            await ReceiptAsync(owner, packet, ct);
            profile.Commands.Clear();
            await using var tx = await app.BeginTransactionAsync(ct);
            try
            {
                await DirectAdDcPacket.ImportAsync(app, tx, worker, PacketId(packet),
                    packet.Envelope, packet.Payload, packet.Rows, catalog, ct,
                    step => profile.Enabled = step == AdDcProjectionStep.HotEvents);
                await tx.CommitAsync(ct);
            }
            finally { profile.Enabled = false; }
            Assert.InRange(profile.Commands.Count, 1, 4);
        }

        async Task<(long Verifications, long Probes)> RetirementCalls()
        {
            await using var calls = new NpgsqlCommand("""
                select coalesce(sum(calls) filter (where query like '%public.verify_short_event_retirement524(%'),0)::bigint,
                       coalesce(sum(calls) filter (where query like '%left join public.storage_v2_event_identity_allocations%'
                                                   and query like '%public.short_event_retirement524%'
                                                   and query like '%from public.event_hot%'),0)::bigint
                from public.pg_stat_statements where not toplevel;
                """, owner);
            await using var result = await calls.ExecuteReaderAsync(ct);
            Assert.True(await result.ReadAsync(ct));
            return (result.GetInt64(0), result.GetInt64(1));
        }
    }

    private async Task<double[]> MeasureHotEventPacketsAsync(NpgsqlConnection owner, string appDsn, string workerDsn,
        DateTime day, int firstRecord, CancellationToken ct, Func<int, VolumeEvent>? eventFactory = null, int samples = 21)
    {
        string catalog = Path.Combine(PostCollectionPostgres.Repository(), "config/event_catalog.json");
        await using var storage = DirectAdDcRuntime.TryCreate(
            name => name == "ADLOG_STORAGE_V2_WORKER_DSN" ? workerDsn : null,
            _ => throw new InvalidOperationException(), catalog);
        Assert.NotNull(storage);
        using var profile = new CommandProfile(output);
        using var logging = LoggerFactory.Create(builder => builder.SetMinimumLevel(LogLevel.Debug).AddProvider(profile));
        await using var appSource = new NpgsqlDataSourceBuilder(appDsn).UseLoggerFactory(logging).Build();
        await using var app = await appSource.OpenConnectionAsync(ct);

        Func<int, VolumeEvent> makeEvent = eventFactory ?? (record => new VolumeEvent(
            record % 19 == 0 ? 4624 : record % 17 == 0 ? 4769 : 4625,
            day.AddHours(20).AddMilliseconds(record), $"fixture-packet-user-{record % 121:D3}",
            $"192.0.2.{record % 233 + 1}", AccountId: record % 121 + 1));
        Packet MakePacket(int first, int count) => Sample(first, count, eventXml: record => makeEvent(record).Xml(record));
        int packetRows = Enumerable.Range(20, 29).MinBy(count =>
            Math.Abs(CanonicalJson.Length(MakePacket(firstRecord, count).Payload) - 42 * 1024));

        async Task<double> Import(Packet packet)
        {
            profile.Commands.Clear();
            long started = 0;
            await using var tx = await app.BeginTransactionAsync(ct);
            await DirectAdDcPacket.ImportAsync(app, tx, storage.Worker, Guid.Parse(packet.Envelope["packet_id"]!.GetValue<string>()),
                packet.Envelope, packet.Payload, packet.Rows, catalog, ct, step =>
                {
                    if (step != AdDcProjectionStep.HotEvents) return;
                    profile.Enabled = true;
                    started = Stopwatch.GetTimestamp();
                });
            await tx.CommitAsync(ct);
            profile.Enabled = false;
            Assert.NotEqual(0, started);
            double elapsed = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
            Assert.InRange(profile.Commands.Count, 1, 4);
            return elapsed;
        }

        const int warmup = 3;
        var measurements = new List<double>(samples);
        for (int index = 0; index < warmup + samples; index++)
        {
            var packet = MakePacket(firstRecord + index * packetRows, packetRows);
            Assert.InRange(CanonicalJson.Length(packet.Payload), 39 * 1024, 45 * 1024);
            await ReceiptAsync(owner, packet, ct);
            double elapsed = await Import(packet);
            if (index >= warmup) measurements.Add(elapsed);
        }
        double[] sorted = measurements.Order().ToArray();
        double median = sorted[samples / 2];
        output.WriteLine(FormattableString.Invariant($"HotEvents including commit: median {median:F1} ms, p90 {sorted[(int)Math.Ceiling(samples * 0.9) - 1]:F1} ms, {packetRows} events per packet."));
        return measurements.ToArray();
    }

    private static async Task LoadHotEventHistoryAsync(SqlPostgresFixture fixture, NpgsqlConnection owner, DateTime lastDay, CancellationToken ct)
    {
        const int days = 31, rowsPerDay = 2_040_000;
        string first = lastDay.AddDays(1 - days).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        string last = lastDay.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        await PostCollectionPostgres.Sql(owner, $"select public.create_event_storage_partitions(date '{first}',date '{last}')", ct);

        // Load historical rows before attaching their tables. PostgreSQL checks the
        // rows and attaches the real indexes and triggers to the live partition tree.
        await Parallel.ForEachAsync(Enumerable.Range(0, days), new ParallelOptions { MaxDegreeOfParallelism = 4, CancellationToken = ct },
            async (offset, token) =>
            {
                DateTime day = lastDay.AddDays(-offset);
                string from = day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
                string until = day.AddDays(1).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
                string leaf = "event_hot_d" + day.ToString("yyyyMMdd", CultureInfo.InvariantCulture);
                string stage = "synthetic_" + leaf;
                await using var db = await fixture.Pg.OpenAsync(token);
                await using var load = new NpgsqlCommand($$"""
                    set role adlog_storage_owner;
                    create table public.{{stage}} (like public.event_hot including constraints including generated);
                    alter table public.{{stage}} add check (time_created_utc>=timestamptz '{{from}} 00:00:00+00'
                        and time_created_utc<timestamptz '{{until}} 00:00:00+00');
                    insert into public.{{stage}}(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,
                        method,outcome,fields,source_sha256,event_record_id,journal_search)
                    select id,timestamptz '{{from}} 00:00:00+00'+n*interval '35 milliseconds',kind,1,
                        account,address,'dc.example.test',
                        '{"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing","$server_id":900001,"$origin":{"plugin_id":"sli.windows.ad-dc","source_instance_id":"00000000-0000-4000-8000-000000000349"} }'::jsonb
                          || jsonb_build_object('$principals',jsonb_build_object('TargetUserName',account,'TargetDomainName','example.test','IpAddress',address)),
                        case when kind=4625 then '{"Status":"0xc000006d","SubStatus":"0xc000006a"}'::jsonb else '{"Status":"0x0"}'::jsonb end,
                        '{"LogonType":"3","AuthenticationPackageName":"NTLM","LogonProcessName":"NtLmSsp"}',
                        sha256(int8send(id)),id,concat_ws(chr(10),account,'dc.example.test',address)
                    from generate_series(1,{{rowsPerDay}}) series(n)
                    cross join lateral (select 5000000000::bigint+{{offset}}*3000000::bigint+n as id,
                        case when n%111=0 then 4624 when n%137=0 then 4769 else 4625 end as kind,
                        'fixture-user-'||(n%1201) as account,'192.0.2.'||(n%238+1) as address) names;
                    """, db) { CommandTimeout = 0 };
                Assert.Equal(rowsPerDay, await load.ExecuteNonQueryAsync(token));
                await using var indexDefinitions = new NpgsqlCommand("""
                    select string_agg(format('create %s index %I on public.%I %s',
                        case when i.indisunique then 'unique' else '' end, name.index_name, @stage,
                        substring(pg_get_indexdef(i.indexrelid) from strpos(pg_get_indexdef(i.indexrelid),' USING ')+1))
                        || case when i.indisprimary then format('; alter table public.%I add primary key using index %I',
                            @stage,name.index_name) else '' end, '; ' order by i.indexrelid)
                    from pg_index i cross join lateral (select @stage||'_'||i.indexrelid::text as index_name) name
                    where i.indrelid=to_regclass('public.'||@leaf)
                    """, db);
                indexDefinitions.Parameters.AddWithValue("stage", stage);
                indexDefinitions.Parameters.AddWithValue("leaf", leaf);
                string indexes = Assert.IsType<string>(await indexDefinitions.ExecuteScalarAsync(token));
                await using var build = new NpgsqlCommand(indexes, db) { CommandTimeout = 0 };
                await build.ExecuteNonQueryAsync(token);
            });

        // Drain bulk writes before sampling the leaves so ANALYZE does not
        // compete with the concurrent loads and index builds.
        await using (var checkpoint = new NpgsqlCommand("checkpoint", owner) { CommandTimeout = 0 })
            await checkpoint.ExecuteNonQueryAsync(ct);

        for (int offset = 0; offset < days; offset++)
        {
            DateTime day = lastDay.AddDays(-offset);
            string from = day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            string until = day.AddDays(1).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            string leaf = "event_hot_d" + day.ToString("yyyyMMdd", CultureInfo.InvariantCulture);
            await using var indexes = new NpgsqlCommand("select count(*) from pg_index where indrelid=to_regclass(@name)", owner);
            indexes.Parameters.AddWithValue("name", "public." + leaf);
            long originalIndexes = Assert.IsType<long>(await indexes.ExecuteScalarAsync(ct));
            await using var attach = new NpgsqlCommand($$"""
                begin;
                drop table public.{{leaf}};
                alter table public.synthetic_{{leaf}} rename to {{leaf}};
                alter table public.event_hot attach partition public.{{leaf}} for values
                    from ('{{from}} 00:00:00+00') to ('{{until}} 00:00:00+00');
                commit;
                """, owner) { CommandTimeout = 0 };
            await attach.ExecuteNonQueryAsync(ct);
            Assert.Equal(originalIndexes, Assert.IsType<long>(await indexes.ExecuteScalarAsync(ct)));
            await PostCollectionPostgres.Sql(owner, $"analyze public.{leaf}", ct);
        }
        await using var analyze = new NpgsqlCommand("analyze public.event_hot", owner) { CommandTimeout = 0 };
        await analyze.ExecuteNonQueryAsync(ct);
    }
}
