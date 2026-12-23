using System.Diagnostics;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed partial class PasswordThresholdPostgresTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Live721_seven_minutes_include_failure_and_success(bool spray)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var start = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-1), TimeSpan.Zero);
        var rule = spray ? PasswordAttacks.Spray : PasswordAttacks.Brute;
        var packet = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            eventKinds: [.. Enumerable.Repeat(4625, 20), 4624],
            nativeAccounts: [.. Enumerable.Range(0, 20).Select(i => spray ? $"fixture-{i}" : "fixture-0"), "fixture-0"],
            nativeAddresses: Enumerable.Repeat("192.0.2.21", 21).ToArray(),
            nativeTimestamps: [.. Enumerable.Repeat(D.Stamp(start.AddSeconds(1)), 20), D.Stamp(start.AddSeconds(2))]);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, packet, ct);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        var scope = await Scope(worker, ct);
        await Pass(runtime, worker, scope, rule, start, ct);
        Task<int> Poll(int minutes) => DetectionProducer.RunPasswordThreshold(worker, scope, rule, start.AddMinutes(minutes), ct, true);
        Assert.Equal(0, await Poll(0));
        Assert.Equal(2, await Poll(7));
        await Publish(runtime, worker, 2, ct);
        Assert.Equal(20, Assert.Single(await Findings(owner, rule, ct)).Facts.Number("attempts"));
        Assert.Single(await Findings(owner, PasswordAttacks.Success, ct));
        Assert.Equal(0, await Poll(8));
    }

    [Theory]
    [InlineData(5, 500)]
    [InlineData(25, 500)]
    [InlineData(50, 500)]
    public Task Live721_window_is_independent_of_the_opening(int hours, int count) => MeasureLive721(hours, count, false);

    [Fact]
    public Task Live721_previous_schema_replays_the_25_hour_window() => MeasureLive721(25, 500, false, true);

    [Fact]
    public Task Live721_ten_hour_stop_prefers_the_newest_8192() => MeasureLive721(10, 100000, false);

    [Theory(Explicit = true)]
    [InlineData(false)]
    [InlineData(true)]
    public Task Live721_volume(bool two) => MeasureLive721(25, 500000, two);

    private async Task MeasureLive721(int hours, int count, bool two, bool previous = false)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        if (previous) await fixture.RollbackAfterAsync(720, ct);
        var now = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-1), TimeSpan.Zero);
        var start = now.AddHours(-hours);
        var agent = ShortEventAdmissionPostgresTests.Agent;
        await OpenCampaignOnDc(fixture, owner, runtime, worker, agent, 900001, "dc.example.test", 1, start, ct);
        var scope = await Scope(worker, ct);
        if (two)
        {
            var station = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                registered: (agent, agent, 900001, 1), packetId: Guid.NewGuid(), sequence: 2, firstRecordId: 11,
                eventKinds: Enumerable.Repeat(4776, 10).ToArray(), occurredAt: start.AddSeconds(5),
                nativeAccounts: Enumerable.Range(1, 10).Select(i => $"station-{i}").ToArray(),
                nativeAddresses: Enumerable.Repeat("-", 10).ToArray(),
                nativeWorkstations: Enumerable.Repeat("WS-01", 10).ToArray(), nativeCredentialStatus: "0xc000006a");
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, station, ct);
            await Pass(runtime, worker, scope, PasswordAttacks.Spray, start.AddSeconds(10), ct);
            Assert.Equal(2, (await Findings(owner, PasswordAttacks.Spray, ct)).Count);
        }
        bool restart = hours == 10;
        if (restart)
            Assert.Equal(0, await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Spray, start, ct, true));
        await using var seed = new NpgsqlCommand("""
            select public.create_failed_logon_partitions535(@at::date-i) from generate_series(0,3) i;
            insert into semantic_identity_attack_episodes_v301(scope_key,rule_id,entity_key,episode_key,last_at,password_state418,password_finding418)
            select scope_key,rule_id,entity_key,repeat('b',64),@opening,password_state418,password_finding418
                from semantic_identity_attack_episodes_v301 where rule_id='qw.password-spray' and password_finding418 is not null;
            update semantic_identity_attack_episodes_v301 set password_state418=null,
                password_live519=jsonb_build_object('first',@opening,'last_failure',@at-interval '1 minute')
                where rule_id='qw.password-spray' and password_finding418 is not null and episode_key<>repeat('b',64);
            insert into spray_finding_names
            select @at::date,password_finding418,scope_key,entity_key,episode_key,'fixture','fixture',1,@opening,@at-interval '1 minute'
                from semantic_identity_attack_episodes_v301 where rule_id='qw.password-spray' and password_finding418 is not null and password_state418 is null;
            insert into failed_logon_spray_inputs555(time_created_utc,event_id,event_record_id,domain_id,computer,origin,
                source_sha256,source,account,provider,status,validation_kind,workstation)
            select @opening+(@at-@opening-interval '15 minutes')*(g::float8/@total),2000000+g,g,1,
                'dc.example.test',h.method->'$origin',sha256(int8send(g)),'192.0.2.11','fixture-'||(g % @names),
                'synthetic','0xc0000064',case when @two and g%2=0 then 4776 else 4625 end,'WS-01'
            from (select method from event_hot limit 1) h cross join generate_series(1::bigint,@total) g;
            analyze failed_logon_spray_inputs555;
            """, owner) { CommandTimeout = 0 };
        seed.Parameters.AddWithValue("at", now);
        seed.Parameters.AddWithValue("opening", start);
        seed.Parameters.AddWithValue("total", count);
        seed.Parameters.AddWithValue("two", two);
        seed.Parameters.AddWithValue("names", restart ? 1 : 20);
        await seed.ExecuteNonQueryAsync(ct);
        var packet = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            registered: (agent, agent, 900001, 1), packetId: Guid.NewGuid(), sequence: two ? 3 : 2, firstRecordId: 2000001,
            eventKinds: Enumerable.Repeat(4625, 12).ToArray(), occurredAt: now.AddSeconds(-20),
            nativeAccounts: Enumerable.Range(1, 12).Select(i => $"new-{i}").ToArray(),
            nativeAddresses: Enumerable.Repeat("192.0.2.22", 12).ToArray());
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, packet, ct);
        if (restart)
        {
            await using var plan = await worker.BeginTransactionAsync(ct);
            var sql = new DetectionSql(worker, plan);
            var page = (await sql.Rows("select * from public.password_live_pass721(@s,@rule,@at)", ct,
                ("s", scope.Document), ("rule", PasswordAttacks.Spray), ("at", now))).Single();
            Assert.Equal(8192, page["seeds"]!.AsArray().Count);
            await using var latest = new NpgsqlCommand("select max(event_id) from event_hot where event_kind=4625", owner);
            Assert.Equal(await latest.ExecuteScalarAsync(ct), page["end_id"]!.GetValue<long>());
            await plan.RollbackAsync(ct);
        }
        var work = new SemanticWork();
        var watch = Stopwatch.StartNew();
        int scanned = await work.Run("live", async () =>
        {
            int jobs = await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Spray, now, ct, true);
            output.WriteLine($"Pass {watch.Elapsed.TotalSeconds:F3}s");
            if (!previous) await Publish(runtime, worker, jobs, ct);
            return work.Snapshot()[0]!["cursor"]!["scanned"]!.GetValue<int>();
        }, ct);
        output.WriteLine($"{hours}h, {count} rows, two={two}, read {scanned}, published in {watch.Elapsed.TotalSeconds:F3}s");
        if (previous)
        {
            Assert.Equal(count + 13, scanned);
            return;
        }
        Assert.Contains(await Findings(owner, PasswordAttacks.Spray, ct), f => f.Facts.Text("source") == "192.0.2.22");
        Assert.Equal(restart ? 8192 : 12, scanned);
    }

    [Fact]
    public async Task Live721_kerberos_precedes_waiting_spray_work()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var now = DateTimeOffset.UtcNow.AddSeconds(-30);
        var agent = ShortEventAdmissionPostgresTests.Agent;
        var pending = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            eventKinds: [4776], nativeAccounts: ["early"], nativeWorkstations: ["WS-01"],
            nativeAddresses: ["-"], nativeCredentialStatus: "0xc000006a", occurredAt: now.AddMinutes(-1));
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, pending, ct);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        var scope = await Scope(worker, ct);
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, now.AddMinutes(-2), ct);
        Assert.Equal(0, await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Spray, now, ct, true, separateNtlm: true));
        await using var backlog = new NpgsqlCommand("select count(*) from ntlm_work721 where live", owner);
        Assert.Equal(1L, await backlog.ExecuteScalarAsync(ct));
        var spray = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            registered: (agent, agent, 900001, 1), packetId: Guid.NewGuid(), sequence: 2, firstRecordId: 2,
            eventKinds: Enumerable.Repeat(4625, 12).ToArray(), occurredAt: now.AddSeconds(1),
            nativeAccounts: Enumerable.Range(1, 12).Select(i => $"fixture-{i}").ToArray(),
            nativeAddresses: Enumerable.Repeat("192.0.2.22", 12).ToArray());
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, spray, ct);
        var ticket = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            registered: (agent, agent, 900001, 1), packetId: Guid.NewGuid(), sequence: 3, firstRecordId: 14,
            eventKinds: [4768], occurredAt: now.AddSeconds(2), nativeAccounts: ["fixture-ticket"],
            nativeFields: new Dictionary<string, string> { ["Status"] = "0x0", ["PreAuthType"] = "0" });
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, ticket, ct);

        var producer = new DetectionProducer(new(), new()) { Work = new SemanticWork(), Runtime = runtime };
        var round = await producer.RunOnceAsync(worker, ct, discovered: null, refreshImport: false, live: true);
        Assert.Equal(0, round.Failed);
        await using var jobs = new NpgsqlCommand("""
            select array_agg(s.document_json->>'rule_id' order by j.created_at)
            from semantic_risk_evaluation_jobs j join semantic_qw_signals s on s.signal_id=j.qw_signal_id
            where j.evaluation_status='queued' and s.document_json->>'rule_id' in ('qw.asrep-roasting','qw.password-spray')
            """, owner);
        Assert.Equal(new[] { "qw.asrep-roasting", PasswordAttacks.Spray }, (string[]?)await jobs.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Live721_history_absorbs_672_attempts_without_a_second_alert()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var start = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.AddMinutes(-51).ToUnixTimeSeconds());
        var agent = ShortEventAdmissionPostgresTests.Agent;
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture,
            await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: start.AddMinutes(-2),
                firstRecordId: 1, eventKinds: [4625], nativeAddresses: ["192.0.2.99"]), ct);
        await PostCollectionPostgres.Sql(owner, """
            update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc';
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                select '00000000-0000-4000-8000-000000000721',id,id,'telegram',true
                from auth_users where username='platform-owner';
            """, ct);
        var scope = await Scope(worker, ct);
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, start.AddSeconds(-1), ct);
        long? number = null;
        for (int i = 0; i < 6; i++)
        {
            var now = start.AddMinutes(i * 10);
            await ImportCampaignEvents(fixture, owner, agent, 900001, "dc.example.test", i+2, 112*i+2,
                Enumerable.Repeat(4625, 112).ToArray(), Enumerable.Repeat(now, 112).ToArray(), ct);
            int jobs = await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Spray, now, ct, true);
            await Publish(runtime, worker, jobs, ct);
            var finding = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
            number ??= finding.Id;
            Assert.Equal(number, finding.Id);
            Assert.Equal(start, D.Time(finding.Facts["first"]));
            Assert.Equal(112 * (i + 1), finding.Facts.Number("attempts"));
            Assert.Equal(112 * (i + 1), finding.Facts.Number("account_count"));
        }
        await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Spray, start.AddMinutes(51), ct);
        await Publish(runtime, worker, (await QueuedPasswordJobs(owner, ct)).Length, ct);
        var result = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
        Assert.Equal(number, result.Id);
        Assert.Equal(672, result.Facts.Number("attempts"));
        Assert.Equal(672, result.Facts.Number("account_count"));
        await using var alerts = new NpgsqlCommand("select count(*) from notification_outbox where object_kind='semantic_finding' and channel='telegram'", owner);
        Assert.Equal(1L, await alerts.ExecuteScalarAsync(ct));
    }

    [Theory]
    [InlineData(4625, 1, 672, 672)]
    [InlineData(4771, 0, 12, 12)]
    [InlineData(4625, 0, 12, 12)]
    [InlineData(4625, 3, 12, 12)]
    [InlineData(4771, 3, 12, 12)]
    [InlineData(4625, 4, 12, 24)]
    public async Task Live721_repair_counts_attempts_once(int firstKind, int gap, int attempts, int expected)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        // Odd second to cross a two-second bucket even for a one-second pair.
        var start = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 2 * 2 - 599);
        var agent = ShortEventAdmissionPostgresTests.Agent;
        int sequence = 1, record = 1;
        for (int offset = 0; offset < attempts; offset += 112)
        {
            var rows = Enumerable.Range(offset, Math.Min(112, attempts - offset))
                .SelectMany(i => Enumerable.Range(0, gap == 0 ? 1 : 2).Select(j => new
                {
                    Kind = j == 0 ? firstKind : firstKind == 4625 ? 4771 : 4625,
                    Name = $"fixture-{i % 12}",
                    At = start.AddSeconds(i / 12 * 8 + i % 12 / 10 * 5 + j * gap)
                })).ToArray();
            var packet = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                registered: sequence == 1 ? null : (agent, agent, 900001, 1),
                packetId: Guid.NewGuid(), sequence: sequence++, firstRecordId: record,
                eventKinds: rows.Select(r => r.Kind).ToArray(),
                nativeTimestamps: rows.Select(r => D.Stamp(r.At)).ToArray(),
                nativeAccounts: rows.Select(r => r.Name).ToArray(),
                nativeAddresses: Enumerable.Repeat("192.0.2.11", rows.Length).ToArray(),
                nativeKerberosStatus: "0x18");
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, packet, ct);
            record += rows.Length;
        }
        await PostCollectionPostgres.Sql(owner,
            "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        await Pass(runtime, worker, await Scope(worker, ct), PasswordAttacks.Spray, start.AddSeconds(gap), ct);
        var before = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
        Assert.True(before.Facts.Number("attempts") < expected);
        await PostCollectionPostgres.Sql(owner, """
            insert into semantic_identity_attack_episodes_v301(scope_key,rule_id,entity_key,episode_key,last_at,password_live519,password_finding418)
            select scope_key,rule_id,entity_key,repeat('a',64),last_at+interval '8 minutes',
                jsonb_build_object('first',last_at,'last_failure',last_at+interval '8 minutes'),password_finding418
            from semantic_identity_attack_episodes_v301 where rule_id='qw.password-spray' and password_finding418 is not null;
            select public.repair_spray721();
            """, ct);
        var after = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
        Assert.Equal(before.Id, after.Id);
        Assert.Equal(expected, after.Facts.Number("attempts"));
        Assert.Equal(12, after.Facts.Number("account_count"));
        Assert.All(after.Facts["account_attempts"]!.AsArray(), n => Assert.Equal(expected / 12, D.Number(n)));
    }

    [Fact]
    public async Task Live721_repair_preserves_identity_and_borders_and_can_be_reapplied()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var migration = (await fixture.RollbackAfterAsync(720, ct)).Single(path => Path.GetFileName(path).StartsWith("721_", StringComparison.Ordinal));
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var start = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.AddMinutes(-2).ToUnixTimeSeconds());
        await PostCollectionPostgres.Sql(owner, """
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                select '00000000-0000-4000-8000-000000000721',id,id,'telegram',true
                from auth_users where username='platform-owner';
            """, ct);
        var stations = new[] {"WS-01", "WS-02"};
        var packet = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            eventKinds: Enumerable.Repeat(4776, 30).ToArray(),
            nativeTimestamps: Enumerable.Range(0, 30).Select(i => D.Stamp(start.AddSeconds(i % 15))).ToArray(),
            nativeAccounts: Enumerable.Range(0, 30).Select(i => $"fixture-{i}").ToArray(),
            nativeAddresses: Enumerable.Repeat("-", 30).ToArray(),
            nativeWorkstations: Enumerable.Range(0, 30).Select(i => stations[i / 15]).ToArray(),
            nativeCredentialStatus: "0xc000006a");
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, packet, ct);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        var scope = await Scope(worker, ct);
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, start.AddSeconds(9), ct);
        var before = await Findings(owner, PasswordAttacks.Spray, ct);
        Assert.Equal(2, before.Count);
        Assert.All(before, f => Assert.Equal(10, f.Facts.Number("attempts")));
        await using var alerts = new NpgsqlCommand("select count(*) from notification_outbox where object_kind='semantic_finding' and channel='telegram'", owner);
        var messages = await alerts.ExecuteScalarAsync(ct);
        await PostCollectionPostgres.Sql(owner, """
            insert into semantic_identity_attack_episodes_v301(scope_key,rule_id,entity_key,episode_key,last_at,password_live519,password_finding418)
            select scope_key,rule_id,entity_key,repeat('a',64),last_at+interval '5 seconds',
                jsonb_build_object('first',last_at-interval '4 seconds','last_failure',last_at+interval '5 seconds'),password_finding418
            from semantic_identity_attack_episodes_v301 where rule_id='qw.password-spray' and password_finding418 is not null;
            """, ct);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await PostCollectionPostgres.Sql(owner, "select public.repair_spray721()", ct);
        await using var verify = new NpgsqlCommand("""
            select count(*)=2 and bool_and(password_state418 is not null and password_live519 is not null
                and (spray_live_facts721->>'attempts')::bigint=(select count(distinct event_id) from event_hot h
                    where h.method#>>'{$principals,Workstation}'=e.spray_live_facts721->>'workstation'))
            from semantic_identity_attack_episodes_v301 e where password_finding418 is not null and rule_id='qw.password-spray'
            """, owner);
        Assert.Equal(true, await verify.ExecuteScalarAsync(ct));
        var repaired = await Findings(owner, PasswordAttacks.Spray, ct);
        Assert.Equal(before.Select(f => f.Id).Order(), repaired.Select(f => f.Id).Order());
        Assert.All(repaired, f =>
        {
            Assert.Equal(15, f.Facts.Number("attempts"));
            Assert.Equal(15, f.Facts.Number("account_count"));
            Assert.Equal(start, D.Time(f.Facts["first"]));
        });
        Assert.Equal(messages, await alerts.ExecuteScalarAsync(ct));
        await using var borders = new NpgsqlCommand("""
            select array_agg(public.spray_connected721(now(),now(),now()+gap,now()+gap,interval '20 minutes',ntlm)
                order by ntlm,gap)
            from (values(false,interval '20 minutes'),(true,interval '24 hours')) a(ntlm,base)
            cross join generate_series(-1,1) i cross join lateral (select base+i*interval '1 second' gap) g
            """, owner);
        Assert.Equal(new[] {true,false,false,true,true,false}, (bool[])(await borders.ExecuteScalarAsync(ct))!);
        await fixture.RollbackAfterAsync(720, ct);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(before.Select(f => f.Id).Order(), (await Findings(owner, PasswordAttacks.Spray, ct)).Select(f => f.Id).Order());
        Assert.Equal(messages, await alerts.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Live721_late_packets_and_cancelled_checkpoint_do_not_lose_or_duplicate_the_attack()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var now = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-1), TimeSpan.Zero);
        var agent = ShortEventAdmissionPostgresTests.Agent;
        var bootstrap = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: now.AddHours(-3),
            eventKinds: [4625], nativeAccounts: ["bootstrap"]);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, bootstrap, ct);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        var scope = await Scope(worker, ct);
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, now.AddHours(-3), ct);
        Task<int> Poll(CancellationToken token) => DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Spray, now, token, true);
        var packet = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            registered: (agent, agent, 900001, 1), packetId: Guid.NewGuid(), sequence: 2, firstRecordId: 100,
            eventKinds: Enumerable.Repeat(4625, 36).ToArray(),
            nativeAccounts: Enumerable.Range(0, 36).Select(i => $"fixture-{i}").ToArray(),
            nativeAddresses: Enumerable.Range(0, 36).Select(i => $"192.0.2.{20+i/12}").ToArray(),
            nativeTimestamps: Enumerable.Range(0, 36).Select(i => D.Stamp(now.AddHours(i/12-2))).ToArray());
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, packet, ct);

        // Hold only the final checkpoint write. The SELECT and the job writes can proceed.
        await using (var blocker = await owner.BeginTransactionAsync(ct))
        {
            await using var gate = new NpgsqlCommand("lock table password_threshold_live_checkpoints519 in share mode", owner, blocker);
            await gate.ExecuteNonQueryAsync(ct);
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var pass = Poll(stop.Token);
            await using var waiting = new NpgsqlCommand("select pg_backend_pid()=any(pg_blocking_pids(@pid))", owner, blocker);
            waiting.Parameters.AddWithValue("pid", worker.ProcessID);
            while (!pass.IsCompleted && !Equals(true, await waiting.ExecuteScalarAsync(ct)))
                await Task.Delay(20, ct);
            await stop.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pass);
            await blocker.RollbackAsync(ct);
        }
        Assert.Empty(await QueuedPasswordJobs(owner, ct));
        Assert.Equal(1, await Poll(ct));
        await Publish(runtime, worker, 1, ct);
        Assert.Equal("192.0.2.22", Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct)).Facts.Text("source"));
        Assert.Equal(0, await Poll(ct));
        await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Spray, now, ct);
        await Publish(runtime, worker, (await QueuedPasswordJobs(owner, ct)).Length, ct);
        var all = await Findings(owner, PasswordAttacks.Spray, ct);
        Assert.Equal(3, all.Count);
        Assert.All(all, finding => Assert.Equal(12, finding.Facts.Number("attempts")));
    }

    [Theory(Explicit = true)]
    [InlineData(50000)]
    [InlineData(200000)]
    [InlineData(500000)]
    public async Task Live721_each_window_is_read_once_across_fetches(int count)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var bootstrap = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            occurredAt: DateTimeOffset.UtcNow.AddHours(-12), eventKinds: [4625]);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, bootstrap, ct);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        await PasswordFirstBatchPostgresTests.SeedBacklog(owner, ct, count, 36000.0/count, accountCount: 130);
        var scope = await Scope(worker, ct);
        await using var tx = await worker.BeginTransactionAsync(ct);
        var sql = new DetectionSql(worker, tx);
        await using var reads = new NpgsqlCommand("""
            select sum(seq_tup_read + idx_tup_fetch)::bigint from pg_stat_xact_all_tables
            where relid in (select relid from pg_partition_tree('public.event_hot'))
            """, worker, tx);
        foreach (string rule in new[] {PasswordAttacks.Spray, PasswordAttacks.Brute})
        foreach (bool live in new[] {false, true})
        {
            var before = (long)(await reads.ExecuteScalarAsync(ct))!;
            var clock = Stopwatch.StartNew();
            await sql.Execute("select public.open_password_window721(@s,@r,@live,now()-interval '2 days',now(),9223372036854775807)", ct,
                ("s", scope.Document), ("r", rule), ("live", live));
            long total = 0;
            await using var fetch = new NpgsqlCommand("fetch forward 8192 from password_window721", worker, tx) { CommandTimeout = 0 };
            int moved;
            do
            {
                moved = 0;
                await using var page = await fetch.ExecuteReaderAsync(System.Data.CommandBehavior.SequentialAccess, ct);
                while (await page.ReadAsync(ct)) moved++;
                total += moved;
            } while (moved == 8192);
            await sql.Execute("close password_window721", ct);
            var delta = (long)(await reads.ExecuteScalarAsync(ct))! - before;
            output.WriteLine($"{rule} live={live} returned {total}, read {delta}, {clock.Elapsed.TotalSeconds:F3}s");
            Assert.Equal((long)count, total);
            Assert.InRange(delta, count, 2L * count);
        }
    }
}
