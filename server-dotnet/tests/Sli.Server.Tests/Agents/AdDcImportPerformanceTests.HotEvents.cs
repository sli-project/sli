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
    [Fact]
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
        double median = await MeasureHotEventPacketsAsync(owner, fixture.Dsn("adlog_user"),
            fixture.Dsn("sli_storage_login"), day, 1000, ct);
        Assert.True(median <= 100, FormattableString.Invariant($"HotEvents median was {median:F1} ms."));
    }

    private async Task<double> MeasureHotEventPacketsAsync(NpgsqlConnection owner, string appDsn, string workerDsn,
        DateTime day, int firstRecord, CancellationToken ct)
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

        Packet MakePacket(int first, int count) => Sample(first, count, eventXml: record => new VolumeEvent(
            record % 19 == 0 ? 4624 : record % 17 == 0 ? 4769 : 4625,
            day.AddHours(20).AddMilliseconds(record), $"fixture-packet-user-{record % 121:D3}",
            $"192.0.2.{record % 233 + 1}", AccountId: record % 121 + 1).Xml(record));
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

        const int warmup = 3, samples = 21;
        var measurements = new List<double>(samples);
        for (int index = 0; index < warmup + samples; index++)
        {
            var packet = MakePacket(firstRecord + index * packetRows, packetRows);
            Assert.InRange(CanonicalJson.Length(packet.Payload), 39 * 1024, 45 * 1024);
            await ReceiptAsync(owner, packet, ct);
            double elapsed = await Import(packet);
            if (index >= warmup) measurements.Add(elapsed);
        }
        measurements.Sort();
        double median = measurements[samples / 2];
        output.WriteLine(FormattableString.Invariant($"HotEvents including commit: median {median:F1} ms, p90 {measurements[18]:F1} ms, {packetRows} events per packet."));
        return median;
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
