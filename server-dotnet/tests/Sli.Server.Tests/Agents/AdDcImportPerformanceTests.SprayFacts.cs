using System.Diagnostics;
using Npgsql;
using Sli.Server.Semantic.Detections;
using Sli.Server.Tests.Semantic;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed partial class AdDcImportPerformanceTests
{
    [Fact(Explicit = true)]
    [Trait("Kind", "Volume")]
    public async Task HotEvents_stays_within_70_ms_through_a_400000_name_spray()
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 563);
        await using (var configure = await fixture.Pg.OpenAsync(ct))
        {
            await PostCollectionPostgres.Sql(configure, "alter system set shared_preload_libraries='pg_stat_statements'", ct);
            await PostCollectionPostgres.Sql(configure, "alter system set pg_stat_statements.track='all'", ct);
        }
        await fixture.Pg.RestartExistingAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, "create extension pg_stat_statements", ct);
        var day = DateTime.UtcNow.Date.AddDays(-1);
        await LoadHotEventHistoryAsync(fixture, owner, day, ct);

        const string address = "192.0.2.11";
        var start = new DateTimeOffset(day.AddHours(20).AddSeconds(-30), TimeSpan.Zero);
        await using (var ingest = await VolumeIngest.CreateAsync(fixture, owner, environment, ct))
            await ingest.WriteAsync(Enumerable.Range(0, 10)
                .Select(i => new VolumeEvent(4625, start.AddSeconds(i), $"synthetic-opening-{i}", address, AccountId: 1))
                .ToArray(), "Security", ct);
        await PostCollectionPostgres.Sql(owner,
            "update public.sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        await using var runtime = PasswordThresholdPostgresTests.Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var scope = await PasswordThresholdPostgresTests.Scope(worker, ct, Host.ToString());
        await PasswordThresholdPostgresTests.Pass(runtime, worker, scope, PasswordAttacks.Spray, start.AddSeconds(10), ct);

        await using (var seed = new NpgsqlCommand("""
            select public.create_failed_logon_partitions535(d::date)
            from generate_series(@day::date-3,@day::date,interval '1 day') d;
            with episode as (
                select e.scope_key,e.entity_key,e.episode_key,c.finding_id
                from public.problem_campaigns444 c
                join public.semantic_identity_attack_episodes_v301 e on e.password_finding418=c.finding_id
                where c.group_key='spray:1' and e.rule_id='qw.password-spray'
                order by e.last_at desc limit 1
            ), history as (
                select n,@day::date-3+((n-1)/100000) as day from generate_series(1,400000) n
            )
            insert into public.spray_finding_names
                (day,finding_id,scope_key,entity_key,episode_key,name_key,display_name,attempts,first_at,last_at)
            select day,finding_id,scope_key,entity_key,episode_key,'synthetic-name-'||n,'synthetic-name-'||n,
                1+n%12,day+time '19:00:00',day+time '19:59:00'
            from episode cross join history;
            analyze public.spray_finding_names;
            """, owner) { CommandTimeout = 0 })
        {
            seed.Parameters.AddWithValue("day", DateOnly.FromDateTime(day));
            await seed.ExecuteNonQueryAsync(ct);
        }
        await using (var verify = new NpgsqlCommand("""
            select count(distinct name_key)=400000 and count(distinct day)=4 from public.spray_finding_names
            """, owner))
            Assert.Equal(true, await verify.ExecuteScalarAsync(ct));

        const int windows = 20;
        string migration = MigrationDirectory.Read(565).Single(item => item.Version == 565).Path;
        await Measure("before 565", 1000);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        double[] current = await Measure("after 565", 5000);
        double median = Median(current);
        double first = Median(current.Take(windows));
        double last = Median(current.TakeLast(windows));
        output.WriteLine(FormattableString.Invariant($"After 565: median {median:F1} ms, first {first:F1} ms, last {last:F1} ms."));
        Assert.True(median <= 70, FormattableString.Invariant($"HotEvents median was {median:F1} ms."));
        // Permit a small amount of scheduling noise between equal-size windows.
        Assert.True(last <= first + 5, FormattableString.Invariant($"HotEvents median grew from {first:F1} to {last:F1} ms."));
        await using var exact = new NpgsqlCommand("""
            select password_threshold_facts418=public.password_campaign_facts444(f.id,true)
                and (password_threshold_facts418->>'account_count')::bigint>=400000
            from public.findings f join public.problem_campaigns444 c on c.finding_id=f.id where c.group_key='spray:1'
            """, owner) { CommandTimeout = 0 };
        Assert.Equal(true, await exact.ExecuteScalarAsync(ct));

        async Task<double[]> Measure(string phase, int firstRecord)
        {
            await PostCollectionPostgres.Sql(owner, "select public.pg_stat_statements_reset()", ct);
            var samples = await MeasureHotEventPacketsAsync(owner, fixture.Dsn("adlog_user"), fixture.Dsn("sli_storage_login"),
                day, firstRecord, ct, record =>
                {
                    int kind = record % 19 == 0 ? 4624 : record % 17 == 0 ? 4769 : 4625;
                    string name = record % 3 == 0 ? $"synthetic-name-{record}" : $"synthetic-packet-{record}";
                    return new VolumeEvent(kind, day.AddHours(20).AddMilliseconds(record), name, address, AccountId: kind == 4625 ? 0 : 1);
                }, samples: windows * 2);

            await using var expiry = new NpgsqlCommand("select public.expire_password_campaigns444()", worker) { CommandTimeout = 0 };
            var times = new List<double>();
            for (int i = 0; i < 5; i++)
            {
                long began = Stopwatch.GetTimestamp();
                Assert.Equal(0, await expiry.ExecuteScalarAsync(ct));
                times.Add(Stopwatch.GetElapsedTime(began).TotalMilliseconds);
            }
            output.WriteLine(FormattableString.Invariant($"{phase}: expire_password_campaigns444 median {Median(times):F1} ms."));
            await using var profile = new NpgsqlCommand("""
                select calls,total_exec_time/calls,left(regexp_replace(query,'\s+',' ','g'),180)
                from public.pg_stat_statements
                where query like any(array['%public.write_short_events349(%','%public.partition_failed_logons535(%',
                    '%public.spray_campaign_counts535(%','%password_threshold_facts418=public.password_campaign_facts444(%',
                    '%from public.spray_finding_names n where n.finding_id=p_finding%',
                    '%public.apply_spray_campaign_delta565(%','%insert into public.spray_campaign_names565 as%',
                    '%public.expire_password_campaigns444(%','%with gaps as (%','%with proofs as materialized (%'])
                order by total_exec_time desc
                """, owner);
            await using var rows = await profile.ExecuteReaderAsync(ct);
            while (await rows.ReadAsync(ct))
                output.WriteLine(FormattableString.Invariant($"{phase}: {rows.GetInt64(0)} calls, {rows.GetDouble(1):F3} ms each | {rows.GetString(2)}"));
            return samples;
        }

        static double Median(IEnumerable<double> samples)
        {
            double[] ordered = samples.Order().ToArray();
            int mid = ordered.Length / 2;
            return ordered.Length % 2 == 0 ? (ordered[mid - 1] + ordered[mid]) / 2 : ordered[mid];
        }
    }
}
