using System.Diagnostics;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed class PasswordCatchupPostgresTests(ITestOutputHelper output)
{
    [Fact]
    public async Task Migration_preserves_threshold_findings_counts_and_evidence()
    {
        var ct = TestContext.Current.CancellationToken;
        var now = DateTimeOffset.UtcNow;
        var start = now.AddHours(-2);
        var previous = await RunThresholds(upgrade: false);
        var upgraded = await RunThresholds(upgrade: true);
        Assert.Equal(previous, upgraded);

        async Task<string[]> RunThresholds(bool upgrade)
        {
            await using var fixture = new SqlPostgresFixture();
            await fixture.StartAsync(ct, throughVersion: 517);
            string migration = Assert.Single(await fixture.RollbackAfterAsync(516, ct));
            if (upgrade)
                await fixture.Pg.ApplyFileAsync(Path.Combine(Path.GetDirectoryName(migration)!, "517_password_threshold_catchup.sql"), null, ct);

            await using var owner = await fixture.Pg.OpenAsync(ct);
            var first = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: start, eventKinds: [4625]);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, first, ct);
            await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
            await using var runtime = PasswordProducerRuntime.Create(
                name => name == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null, _ => throw new InvalidOperationException());
            await using var worker = await runtime.OpenAsync(ct);
            await using var source = new NpgsqlCommand("select source::text from public.default_detection_sources() where source#>>'{scope,plugin_id}'='sli.windows.ad-dc'", worker);
            var scope = PasswordScope.Read(JsonNode.Parse((string)(await source.ExecuteScalarAsync(ct))!)!["scope"]);
            foreach (var rule in PasswordAttacks.Rules)
                Assert.Equal(0, await DetectionProducer.RunPasswordThreshold(worker, scope, rule, start, ct));

            var input = new List<(int Kind, DateTimeOffset At, string Account, string Address)>();
            void Burst(DateTimeOffset at)
            {
                for (int i = 0; i < 25; i++)
                    input.Add((4625, at.AddSeconds(i), "synthetic-brute", "192.0.2.5"));
                for (int i = 0; i < 12; i++)
                    input.Add((4625, at.AddSeconds(i), $"synthetic-spray-{i}", "192.0.2.6"));
            }
            Burst(start.AddMinutes(1));
            Burst(now.AddMinutes(-2));
            input.Add((4624, now.AddMinutes(-1), "synthetic-brute", "192.0.2.5"));
            for (int i = 0; i < 20; i++)
                input.Add((4776, start.AddMinutes(2).AddSeconds(i), "synthetic-ntlm", "-"));
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                eventKinds: input.Select(e => e.Kind).ToArray(), nativeTimestamps: input.Select(e => D.Stamp(e.At)).ToArray(),
                nativeAccounts: input.Select(e => e.Account).ToArray(), nativeAddresses: input.Select(e => e.Address).ToArray(),
                registered: (ShortEventAdmissionPostgresTests.Agent, ShortEventAdmissionPostgresTests.Agent, 900001, 1),
                packetId: Guid.NewGuid(), sequence: 2, firstRecordId: 2);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);

            int jobs = 0;
            foreach (var rule in PasswordAttacks.Rules)
                jobs += await DetectionProducer.RunPasswordThreshold(worker, scope, rule, now, ct);
            var production = new SemanticProduction(runtime, new(true, true, false, true, false, false), SemanticRuntimeSettings.FindingsMode, 16);
            var risk = await production.ProcessRisk(worker, ct);
            Assert.Equal(jobs, risk.Number("completed"));
            Assert.Equal(0, risk.Number("failed"));
            await using var findings = new NpgsqlCommand("""
                select jsonb_build_array(f.rule_code,f.status,f.severity,f.first_seen_utc,f.last_seen_utc,
                    f.evidence_count,f.password_threshold_facts418,
                    (select jsonb_agg(c.event_id order by c.event_id) from finding_event_copies337 c where c.finding_id=f.id))::text
                from findings f where f.rule_code in ('semantic.qw.password-brute-force','semantic.qw.password-spray')
                order by 1
                """, owner);
            var results = new List<string>();
            await using var reader = await findings.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct)) results.Add(reader.GetString(0));
            Assert.Contains(results, finding => finding.Contains("\"attempts\": 50", StringComparison.Ordinal));
            Assert.Contains(results, finding => finding.Contains("\"attempts\": 20", StringComparison.Ordinal));
            Assert.Contains(results, finding => finding.Contains("\"account_count\": 12", StringComparison.Ordinal));
            return results.ToArray();
        }
    }

    [Fact]
    public async Task Six_hours_of_password_events_are_processed_and_published()
    {
        const int failures = 12500; // 50,000 Security 4625 events per day.
        const int total = failures + failures / 4;
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 521);
        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/522_risk_claim_evidence.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await using (var configure = await fixture.Pg.OpenAsync(ct))
            await PostCollectionPostgres.Sql(configure, """
                alter system set shared_preload_libraries='pg_stat_statements';
                alter system set track_functions='all';
                """, ct);
        await fixture.Pg.RestartExistingAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, "create extension pg_stat_statements; set pg_stat_statements.track='all'", ct);
        var start = DateTimeOffset.UtcNow.AddHours(-6).AddMinutes(-10);
        var agent = ShortEventAdmissionPostgresTests.Agent;
        int sequence = 0;
        var freshStart = start;
        async Task Ingest(IEnumerable<int> indices, bool fresh = false)
        {
            foreach (int[] packet in indices.Chunk(250))
            {
                // The input rate is uniform. Rotating historical entities gives
                // the risk publisher both a queued backlog and a fresh burst.
                int Wave(int i) => i / 2000;
                int Address(int i) => fresh ? 240 : 2 + i % 10 + 12 * Wave(i);
                string Account(int i) => fresh ? $"synthetic-live-{i % 13}" :
                    $"synthetic-target-{(i % 4 < 2 ? 0 : 1 + i % 17)}-{Wave(i)}";
                await using var seed = await owner.BeginTransactionAsync(ct);
                var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                    eventKinds: packet.Select(i => !fresh && i % 5 == 4 ? 4776 : 4625).ToArray(),
                    nativeTimestamps: packet.Select(i => D.Stamp(fresh ? freshStart.AddMilliseconds(50 * (i - total)) :
                        start.AddSeconds(21600.0 * i / total))).ToArray(),
                    nativeAccounts: packet.Select(Account).ToArray(),
                    nativeAddresses: packet.Select(i => !fresh && i % 5 == 4 ? "-" : $"192.0.2.{Address(i)}").ToArray(),
                    registered: sequence == 0 ? null : (agent, agent, 900001, 1), packetId: Guid.NewGuid(),
                    sequence: ++sequence, firstRecordId: packet[0] + 1);
                await seed.CommitAsync(ct);
                await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
            }
        }
        await Ingest([0]);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        await using var runtime = PasswordProducerRuntime.Create(
            name => name == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null, _ => throw new InvalidOperationException());
        await using var worker = new NpgsqlConnection(fixture.Pg.ConnectionString);
        await worker.OpenAsync(ct);
        await PostCollectionPostgres.Sql(worker, "set pg_stat_statements.track='all'; set session authorization sli_semantic_login; set role adlog_semantic_worker", ct);
        await using var source = new NpgsqlCommand("select source::text from public.default_detection_sources() where source#>>'{scope,plugin_id}'='sli.windows.ad-dc'", worker);
        var scope = PasswordScope.Read(JsonNode.Parse((string)(await source.ExecuteScalarAsync(ct))!)!["scope"]);
        foreach (var rule in PasswordAttacks.Rules)
            await DetectionProducer.RunPasswordThreshold(worker, scope, rule, start, ct);
        await Ingest(Enumerable.Range(1, total - 1));
        const int freshCount = 265;
        freshStart = DateTimeOffset.UtcNow.AddMinutes(-1);
        await Ingest(Enumerable.Range(total, freshCount), fresh: true);
        await PostCollectionPostgres.Sql(owner, "analyze event_hot; select pg_stat_statements_reset()", ct);

        var watch = Stopwatch.StartNew();
        var now = DateTimeOffset.UtcNow;
        int jobs = 0;
        foreach (var rule in PasswordAttacks.Rules)
        {
            jobs += await DetectionProducer.RunPasswordThreshold(worker, scope, rule, now, ct);
            jobs += await DetectionProducer.RunPasswordThreshold(worker, scope, rule, now, ct);
        }
        TimeSpan producerElapsed = watch.Elapsed;
        output.WriteLine($"Producer: {total:N0} inputs, {jobs} jobs in {producerElapsed.TotalSeconds:F3}s");
        Assert.True(jobs > 32);
        await Profile("producer");
        var reads = await Work("select * from public.read_password_threshold_events517(%");
        Assert.InRange(reads.Calls, 1, 8);
        // The history lane spans two passes per rule and rereads one rule window at the boundary.
        long inputsForBothRules = 2L * (total + freshCount);
        long overlap = 2L * ((long)Math.Ceiling(total / 21600.0 * new PasswordThresholdPolicy().WindowSeconds) + 1);
        Assert.InRange(reads.Rows, inputsForBothRules, inputsForBothRules + overlap);
        Assert.InRange(reads.Buffers, 1, reads.Rows);
        var proof = await Work("select public.qw_signal_evidence_allowed_v228(jsonb_build_object(%as resolved");
        Assert.InRange(proof.Calls, 1, 4);
        var cursor = await Scalar("""
            select count(*) from semantic_identity_attack_episodes_v301 where entity_key=repeat('0',64)
              and (password_state418->>'cursor')::bigint=(select max(event_id) from event_hot)
            """);
        Assert.Equal(2L, cursor);
        await using (var evidenceTx = await worker.BeginTransactionAsync(ct))
        {
            var evidenceSession = new SemanticSession(worker, evidenceTx);
            var checks = await evidenceSession.QueryAsync("""
                with original as (
                    select document_json#>'{evidence_refs,0}' as ref from semantic_qw_signals limit 1
                ), samples as (
                    select jsonb_build_array(ref,ref) as refs,true as allowed from original
                    union all select jsonb_build_array(ref,jsonb_set(ref,'{sha256}',to_jsonb(repeat('0',64)))),false from original
                    union all select jsonb_build_array(ref,jsonb_set(ref,'{native_id}','"9223372036854775808"')),false from original
                    union all select jsonb_build_array(ref,jsonb_set(ref,'{scope,source_generation}','"unbound"')),false from original
                    union all select jsonb_build_array(ref,jsonb_set(ref,'{scope,collection_scope_id}','"unbound"')),false from original
                )
                select allowed,
                    public.qw_signal_evidence_allowed_v228(jsonb_build_object('evidence_refs',refs),true) as batched,
                    (select bool_and(public.resolve_finding_evidence_ref(
                        (ref#>>'{scope,installation_id}')::uuid,ref#>>'{scope,plugin_id}',ref#>>'{scope,source_instance_id}',
                        ref#>>'{scope,source_generation}',ref#>>'{scope,collection_scope_id}',
                        ref->>'storage_kind',ref->>'native_id',ref->>'sha256')) from jsonb_array_elements(refs) ref) as scalar
                from samples
                """, ct);
            Assert.NotEmpty(checks);
            foreach (var check in checks)
            {
                Assert.Equal(check.Flag("allowed"), check.Flag("scalar"));
                Assert.Equal(check.Flag("scalar"), check.Flag("batched"));
            }
            await evidenceTx.CommitAsync(ct);
        }
        await PostCollectionPostgres.Sql(worker, "select pg_stat_force_next_flush()", ct);
        await PostCollectionPostgres.Sql(owner, "analyze semantic_risk_evaluation_jobs; select pg_stat_statements_reset(),pg_stat_reset()", ct);
        watch.Restart();
        var production = new SemanticProduction(runtime, new(true, true, false, true, false, false), SemanticRuntimeSettings.FindingsMode, 128);
        var freshRisk = await production.ProcessRisk(worker, ct, freshPasswordsOnly: true);
        Assert.Equal(0, freshRisk.Number("failed"));
        await using (var home = new NpgsqlCommand("""
            select f.rule_code,extract(epoch from now()-max(f.last_seen_utc::timestamptz))::double precision
            from public.home_published_findings424(array(select id from findings)) h
            join findings f on f.id=h.finding_id
            where f.rule_code in ('semantic.qw.password-brute-force','semantic.qw.password-spray')
            group by f.rule_code order by f.rule_code
            """, owner))
        {
            int rules = 0;
            await using var published = await home.ExecuteReaderAsync(ct);
            while (await published.ReadAsync(ct))
            {
                double lag = published.GetDouble(1);
                output.WriteLine($"Home {published.GetString(0)} last evidence lag: {lag:F1}s");
                Assert.InRange(lag, 0, 300);
                rules++;
            }
            Assert.Equal(2, rules);
        }
        Assert.True(await Scalar("select count(*) from semantic_risk_evaluation_jobs where evaluation_status='queued'") > 32);
        long completed = freshRisk.Number("completed");
        while (completed < jobs)
        {
            var historyRisk = await production.ProcessRisk(worker, ct, passwordHistoryOnly: true);
            Assert.Equal(0, historyRisk.Number("failed"));
            Assert.True(historyRisk.Number("completed") > 0);
            completed += historyRisk.Number("completed");
        }
        watch.Stop();
        Assert.Equal(jobs, completed);
        double realtime = TimeSpan.FromHours(6).TotalSeconds / (producerElapsed + watch.Elapsed).TotalSeconds;
        output.WriteLine($"Risk: {completed} jobs in {watch.Elapsed.TotalSeconds:F3}s. Detection and publication ran at {realtime:F1}x real time.");
        Assert.True(realtime >= 10);
        await Profile("risk");
        var leases = await Work("with leased as(with effective_policy as materialized (%where job.job_id=$%", ignoreWhitespace: true);
        Assert.Equal(completed, leases.Calls);
        Assert.InRange(leases.Buffers, 1, leases.Calls * 1000);
        await PostCollectionPostgres.Sql(worker, "select pg_stat_force_next_flush()", ct);
        long scalarVerifiers = await Scalar("""
            select coalesce(sum(calls),0)::bigint from pg_stat_user_functions
            where funcname in ('resolve_finding_evidence_ref','finding_evidence_scope_allowed','short_ref_allowed337')
            """);
        Assert.Equal(0, scalarVerifiers);
        long batches = await Scalar("""
            select coalesce(sum(calls),0)::bigint from pg_stat_user_functions where funcname='qw_signal_evidence_allowed_v228'
            """);
        output.WriteLine($"Risk evidence: {batches} set checks, {scalarVerifiers} scalar checks");
        Assert.InRange(batches, completed, completed * 24);
        var copies = await Work("insert into public.finding_event_copies337%from jsonb_to_recordset%", ignoreWhitespace: true);
        Assert.InRange(copies.Calls, 1, completed);
        Assert.InRange(copies.Rows, 1, copies.Calls * 50);
        Assert.InRange(copies.Buffers, 1, copies.Calls * 5000);

        async Task<long> Scalar(string sql)
        {
            await using var command = new NpgsqlCommand(sql, owner);
            return (long)(await command.ExecuteScalarAsync(ct))!;
        }

        async Task<(long Calls, long Rows, long Buffers)> Work(string pattern, bool ignoreWhitespace = false)
        {
            await using var command = new NpgsqlCommand("""
                select coalesce(sum(calls),0)::bigint,coalesce(sum(rows),0)::bigint,
                       coalesce(sum(shared_blks_hit+shared_blks_read),0)::bigint
                from pg_stat_statements where (case when @normalize then regexp_replace(query,'\s+',' ','g') else query end) like @pattern
                """, owner);
            command.Parameters.AddWithValue("pattern", pattern);
            command.Parameters.AddWithValue("normalize", ignoreWhitespace);
            await using var reader = await command.ExecuteReaderAsync(ct);
            Assert.True(await reader.ReadAsync(ct));
            var work = (Calls: reader.GetInt64(0), Rows: reader.GetInt64(1), Buffers: reader.GetInt64(2));
            output.WriteLine($"{pattern}: calls={work.Calls}, rows={work.Rows}, buffers={work.Buffers}");
            return work;
        }

        async Task Profile(string phase)
        {
            await using var profile = new NpgsqlCommand("""
                select calls,rows,total_exec_time,shared_blks_hit+shared_blks_read,
                       left(regexp_replace(query,'\s+',' ','g'),140)
                from pg_stat_statements order by total_exec_time desc limit 12
                """, owner);
            await using var rows = await profile.ExecuteReaderAsync(ct);
            while (await rows.ReadAsync(ct))
                output.WriteLine($"{phase}: {rows.GetDouble(2):F1}ms, calls={rows.GetInt64(0)}, rows={rows.GetInt64(1)}, buffers={rows.GetInt64(3)}: {rows.GetString(4)}");
        }
    }
}
