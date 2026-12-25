using System.Diagnostics;
using Npgsql;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

// The agent starts reading its log 24 hours back: on a new installation every delivered event is hours old.
public sealed partial class PasswordThresholdPostgresTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task FirstPass759_opens_a_problem_from_events_delivered_20_hours_late(bool spray)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await SubscribeFirstPass(owner, ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var now = WholeSecond(DateTimeOffset.UtcNow);
        var rule = spray ? PasswordAttacks.Spray : PasswordAttacks.Brute;
        var at = now.AddHours(-20);
        await SeedAttack(fixture, owner, spray, at, 1, 1, ct);
        var scope = await Scope(worker, ct);

        await Pass(runtime, worker, scope, rule, now, ct);

        var finding = Assert.Single(await Findings(owner, rule, ct));
        Assert.Equal(at, D.Time(finding.Facts["first"]));
        Assert.Equal(20, finding.Facts.Number("attempts"));
        Assert.Equal(900020L, await HistoryCursor(owner, rule, ct));
        output.WriteLine($"{rule}: problem status {await Scalar(owner, "select status from findings where rule_code='semantic." + rule + "'", ct)}, "
            + $"notifications {await Alerts(owner, ct)} "
            + await Scalar(owner, "select string_agg(delivery_reason||'/'||state||' delay '||delay_minutes||' min',',') from notification_outbox", ct));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task FirstPass759_reads_more_than_one_page_of_old_events(bool spray)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var now = WholeSecond(DateTimeOffset.UtcNow);
        var rule = spray ? PasswordAttacks.Spray : PasswordAttacks.Brute;
        await SeedAttack(fixture, owner, spray, now.AddHours(-19), 1, 20000, ct);
        // Successful logons with lower ids fill more than one page ahead of the attack.
        await SeedSuccessNoise(fixture, owner, 8300, now.AddHours(-22), ct);
        var scope = await Scope(worker, ct);

        await Pass(runtime, worker, scope, rule, now, ct);
        Assert.Empty(await Findings(owner, rule, ct));
        long first = await HistoryCursor(owner, rule, ct);
        Assert.True(first is > 0 and < 920000, $"cursor after the first page: {first}");

        await Pass(runtime, worker, scope, rule, now, ct);
        Assert.Single(await Findings(owner, rule, ct));
        Assert.Equal(920019L, await HistoryCursor(owner, rule, ct));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task FirstPass759_live_lane_finds_a_current_attack_while_history_is_unread(bool spray)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var now = WholeSecond(DateTimeOffset.UtcNow);
        var rule = spray ? PasswordAttacks.Spray : PasswordAttacks.Brute;
        await SeedAttack(fixture, owner, spray, now.AddHours(-20), 1, 1, ct);
        await SeedAttack(fixture, owner, spray, now.AddMinutes(-1), 2, 101, ct, "live", "192.0.2.22");
        var scope = await Scope(worker, ct);

        // A history pass admits the policy the live lane reads. This one is dated before every event.
        await Pass(runtime, worker, scope, rule, now.AddHours(-30), ct);

        int jobs = await DetectionProducer.RunPasswordThreshold(worker, scope, rule, now, ct, true);
        await Publish(runtime, worker, jobs, ct);

        var finding = Assert.Single(await Findings(owner, rule, ct));
        Assert.Equal(now.AddMinutes(-1), D.Time(finding.Facts["first"]));
        Assert.Equal(0L, await HistoryCursor(owner, rule, ct));
        // The pass submits both attacks again; only the old one is a new job.
        Assert.Equal(2, await DetectionProducer.RunPasswordThreshold(worker, scope, rule, now, ct));
        await Publish(runtime, worker, 1, ct);
        Assert.Contains(await Findings(owner, rule, ct), f => D.Time(f.Facts["first"]) == now.AddHours(-20));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    // One attack read in slices: the first page, then events that arrive between passes.
    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    public async Task FirstPass759_one_attack_read_in_several_passes_stays_one_problem(bool spray, bool live)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await SubscribeFirstPass(owner, ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var now = WholeSecond(DateTimeOffset.UtcNow);
        var rule = spray ? PasswordAttacks.Spray : PasswordAttacks.Brute;
        // With live polls the same attack is still running while its beginning is unread.
        var start = live ? now.AddMinutes(-26) : now.AddHours(-20);
        int batches = 0;
        async Task Batch(bool noise)
        {
            int first = batches * 10000 + 1;
            var at = start.AddMinutes(5 * batches);
            await SeedAttack(fixture, owner, spray, at, batches + 1, first, ct);
            if (noise) await SeedSuccessNoise(fixture, owner, 8300, at.AddSeconds(1), ct, 900000 + first + 100);
            batches++;
        }
        for (int i = 0; i < 3; i++) await Batch(noise: true);
        var scope = await Scope(worker, ct);
        if (live) await Pass(runtime, worker, scope, rule, now.AddHours(-30), ct);
        async Task Poll()
        {
            int jobs = await DetectionProducer.RunPasswordThreshold(worker, scope, rule, now, ct, true);
            await Publish(runtime, worker, jobs, ct);
        }
        async Task<string> Seen(string step)
        {
            var found = await Findings(owner, rule, ct);
            return $"{step}: cursor {await HistoryCursor(owner, rule, ct)}, problems {found.Count}, notifications {await Alerts(owner, ct)}, "
                + await Scalar(owner, "select coalesce(string_agg(delivery_reason||'/'||state,','),'-') from notification_outbox", ct) + " "
                + string.Join(";", found.Select(f => $"first+{(D.Time(f.Facts["first"]) - start).TotalMinutes}m attempts {f.Facts.Number("attempts")}"));
        }

        if (live)
        {
            // Two batches inside the live window exist before history has read anything.
            for (int i = 0; i < 3; i++) await Batch(noise: false);
            await Poll();
            output.WriteLine(await Seen("live before history"));
        }
        for (int pass = 1; pass <= 12; pass++)
        {
            await Pass(runtime, worker, scope, rule, now, ct);
            output.WriteLine(await Seen($"pass {pass}"));
            if (pass <= 2 && !live) await Batch(noise: true);
            if (live) await Poll();
        }

        output.WriteLine(await Seen("end"));
        var finding = Assert.Single(await Findings(owner, rule, ct));
        Assert.Equal(start, D.Time(finding.Facts["first"]));
        Assert.Equal(20 * batches, finding.Facts.Number("attempts"));
        Assert.True((long)(await Alerts(owner, ct))! <= 1);
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task FirstPass759_skips_events_older_than_25_hours_only_at_the_first_pass(bool spray)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var now = WholeSecond(DateTimeOffset.UtcNow);
        var rule = spray ? PasswordAttacks.Spray : PasswordAttacks.Brute;
        await SeedAttack(fixture, owner, spray, now.AddHours(-26), 1, 1, ct);
        var scope = await Scope(worker, ct);

        await Pass(runtime, worker, scope, rule, now, ct);
        Assert.Empty(await Findings(owner, rule, ct));
        Assert.Equal(0L, await HistoryCursor(owner, rule, ct));

        await SeedAttack(fixture, owner, spray, now.AddHours(-2), 2, 101, ct, "current", "192.0.2.22");
        await Pass(runtime, worker, scope, rule, now, ct);
        Assert.Single(await Findings(owner, rule, ct));

        // With a cursor the history lane has no age limit, as before.
        await SeedAttack(fixture, owner, spray, now.AddHours(-30), 3, 201, ct, "late", "192.0.2.23");
        await Pass(runtime, worker, scope, rule, now, ct);
        Assert.Contains(await Findings(owner, rule, ct), f => D.Time(f.Facts["first"]) == now.AddHours(-30));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task FirstPass759_upgrade_with_a_cursor_adds_nothing_and_rollback_restores_the_functions()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 758);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await SubscribeFirstPass(owner, ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var now = WholeSecond(DateTimeOffset.UtcNow);
        await SeedAttack(fixture, owner, true, now.AddHours(-20), 1, 1, ct);
        await SeedAttack(fixture, owner, true, now.AddMinutes(-2), 2, 101, ct, "current", "192.0.2.22");
        var scope = await Scope(worker, ct);
        foreach (var rule in new[] { PasswordAttacks.Spray, PasswordAttacks.Brute })
            await Pass(runtime, worker, scope, rule, now, ct);
        Assert.True(await HistoryCursor(owner, PasswordAttacks.Spray, ct) > 0);
        Assert.True(await HistoryCursor(owner, PasswordAttacks.Brute, ct) > 0);
        const string state = """
            select (select count(*) from findings)::text||'/'||(select count(*) from notification_outbox)::text
            """;
        const string functions = """
            select string_agg(pg_get_functiondef(p.oid)||pg_get_userbyid(p.proowner)||coalesce(p.proacl::text,'')
                ||coalesce(p.proconfig::text,''),chr(10) order by p.proname)
            from pg_proc p where p.proname in ('password_threshold_pass539','password_spray_pass568')
            """;
        var before = await Scalar(owner, state, ct);
        var definitions = await Scalar(owner, functions, ct);

        string migration = MigrationDirectory.Read(759).Single(item => item.Version == 759).Path;
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        foreach (var rule in new[] { PasswordAttacks.Spray, PasswordAttacks.Brute })
            await Pass(runtime, worker, scope, rule, now, ct);
        Assert.Equal(before, await Scalar(owner, state, ct));
        Assert.NotEqual(definitions, await Scalar(owner, functions, ct));
        foreach (var rule in new[] { PasswordAttacks.Spray, PasswordAttacks.Brute })
        {
            long cursor = await HistoryCursor(owner, rule, ct);
            await using var selection = await worker.BeginTransactionAsync(ct);
            var page = (await new DetectionSql(worker, selection).Rows("select * from public.password_threshold_pass539(@s,@rule,@now,false)", ct,
                ("s", scope.Document), ("rule", rule), ("now", now))).Single();
            Assert.Empty(page["seeds"]!.AsArray());
            Assert.Equal(cursor, page["end_id"]!.GetValue<long>());
            await selection.RollbackAsync(ct);
        }

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.Equal(definitions, await Scalar(owner, functions, ct));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    // One history pass over a day of failures that nobody has read yet.
    [Theory(Explicit = true)]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, false)]
    public async Task FirstPass759_volume(bool spray, bool counted)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var now = WholeSecond(DateTimeOffset.UtcNow);
        var rule = spray ? PasswordAttacks.Spray : PasswordAttacks.Brute;
        await SeedAttack(fixture, owner, spray, now.AddHours(-23), 1, 1, ct);
        await using (var seed = new NpgsqlCommand(counted
            ? """
            select public.create_failed_logon_partitions535((@from at time zone 'UTC')::date+i) from generate_series(0,2) i;
            insert into failed_logon_spray_inputs555(time_created_utc,event_id,event_record_id,domain_id,computer,origin,
                source_sha256,source,account,provider,status)
            select @from+(g*interval '9 hours 30 minutes')/235000,2000000+g,2000000+g,1,'dc.example.test',h.method->'$origin',
                sha256(int8send(g)),'192.0.2.11','fixture-'||(g % 500),'synthetic','0xc0000064'
            from (select method from event_hot limit 1) h cross join generate_series(1,235000-20) g;
            analyze failed_logon_spray_inputs555;
            """
            : """
            select create_event_storage_partitions((@from at time zone 'UTC')::date,((@from+interval '9 hours 30 minutes') at time zone 'UTC')::date);
            alter table event_hot disable trigger attest_short_event337;
            insert into event_hot
            select (jsonb_populate_record(null::event_hot,to_jsonb(h)||jsonb_build_object('event_id',2000000+g,'event_record_id',2000000+g,
                'time_created_utc',@from+(g*interval '9 hours 30 minutes')/235000,
                'source_sha256',sha256(int8send(g))))).*
            from (select * from event_hot order by event_id limit 1) h cross join generate_series(1,235000-20) g;
            alter table event_hot enable trigger attest_short_event337;
            analyze event_hot;
            """, owner) { CommandTimeout = 0 })
        {
            seed.Parameters.AddWithValue("from", now.AddHours(-22));
            await seed.ExecuteNonQueryAsync(ct);
        }
        await SeedAttack(fixture, owner, spray, now.AddMinutes(-1), 2, 3000001, ct, "live", "192.0.2.22");
        var scope = await Scope(worker, ct);
        Assert.Equal(235020L, await Scalar(owner, "select count(*) from password_threshold_inputs573", ct));
        // A history pass admits the policy the live lane reads. This one is dated before every event.
        await Pass(runtime, worker, scope, rule, now.AddHours(-30), ct);
        await using var second = await runtime.OpenAsync(ct);
        for (int pass = 1; pass <= 3; pass++)
        {
            if (pass == 1) await WritePlans(owner, scope, rule, counted, now, ct);
            var watch = Stopwatch.StartNew();
            var history = Task.Run(async () =>
            {
                int count = await DetectionProducer.RunPasswordThreshold(worker, scope, rule, now, ct);
                return (Jobs: count, Seconds: watch.Elapsed.TotalSeconds);
            }, ct);
            if (pass == 1)
            {
                await Task.Delay(500, ct);
                var poll = Stopwatch.StartNew();
                try
                {
                    int live = await DetectionProducer.RunPasswordThreshold(second, scope, rule, now, ct, true);
                    output.WriteLine($"live poll during history: {poll.Elapsed.TotalSeconds:F3}s, jobs {live}, history still running {!history.IsCompleted}");
                    await Publish(runtime, second, live, ct);
                }
                catch (PostgresException error)
                {
                    output.WriteLine($"live poll during history failed after {poll.Elapsed.TotalSeconds:F3}s: {error.SqlState}");
                }
            }
            var (jobs, seconds) = await history;
            output.WriteLine($"{rule} counted={counted} pass {pass}: {seconds:F3}s, jobs {jobs}, "
                + $"cursor {await HistoryCursor(owner, rule, ct)}");
            await Publish(runtime, worker, jobs, ct);
        }
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    // Plans of the statements inside the first history selection, written to the temporary directory.
    private async Task WritePlans(NpgsqlConnection owner, Sli.Server.Semantic.Password.PasswordScope scope, string rule, bool counted,
        DateTimeOffset now, CancellationToken ct)
    {
        var plans = new List<string>();
        void Collect(object sender, NpgsqlNoticeEventArgs notice) => plans.Add(notice.Notice.MessageText);
        owner.Notice += Collect;
        await using (var transaction = await owner.BeginTransactionAsync(ct))
        {
            await PostCollectionPostgres.Sql(owner, """
                load 'auto_explain';
                set local auto_explain.log_min_duration=100;
                set local auto_explain.log_analyze=on;
                set local auto_explain.log_buffers=on;
                set local auto_explain.log_nested_statements=on;
                set local auto_explain.log_level=notice;
                set local session authorization sli_semantic_login;
                set local role adlog_semantic_worker
                """, ct);
            await using var command = new NpgsqlCommand("select count(*) from public.password_threshold_pass539(@s::jsonb,@rule,@now,false)", owner, transaction)
                { CommandTimeout = 0 };
            command.Parameters.AddWithValue("s", scope.Document.ToJsonString());
            command.Parameters.AddWithValue("rule", rule);
            command.Parameters.AddWithValue("now", now);
            await command.ExecuteScalarAsync(ct);
            await transaction.RollbackAsync(ct);
        }
        owner.Notice -= Collect;
        var path = Path.Combine(Path.GetTempPath(), $"sli-plan759-{rule}-{counted}.txt");
        await File.WriteAllTextAsync(path, string.Join("\n\n", plans), ct);
        output.WriteLine($"plans: {path}");
    }

    private static DateTimeOffset WholeSecond(DateTimeOffset value) => DateTimeOffset.FromUnixTimeSeconds(value.ToUnixTimeSeconds());

    // Twenty failures at one moment: one address against twenty accounts, or one account.
    private static async Task SeedAttack(SqlPostgresFixture fixture, NpgsqlConnection owner, bool spray, DateTimeOffset at,
        int sequence, int firstRecordId, CancellationToken ct, string name = "fixture", string address = "192.0.2.21")
    {
        var agent = ShortEventAdmissionPostgresTests.Agent;
        var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: at,
            registered: sequence == 1 ? null : (agent, agent, 900001, 1),
            packetId: sequence == 1 ? null : Guid.NewGuid(), sequence: sequence, firstRecordId: firstRecordId,
            eventKinds: Enumerable.Repeat(4625, 20).ToArray(),
            nativeAccounts: Enumerable.Range(0, 20).Select(i => spray ? $"{name}-{i}" : name).ToArray(),
            nativeAddresses: Enumerable.Repeat(address, 20).ToArray());
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
    }

    private static async Task SeedSuccessNoise(SqlPostgresFixture fixture, NpgsqlConnection owner, int count, DateTimeOffset at,
        CancellationToken ct, long firstId = 900101)
    {
        await using var seed = new NpgsqlCommand("""
            select create_event_storage_partitions((@at at time zone 'UTC')::date,((@at+@count*interval '100 milliseconds') at time zone 'UTC')::date);
            alter table event_hot disable trigger attest_short_event337;
            insert into event_hot
            select (jsonb_populate_record(null::event_hot,to_jsonb(h)||jsonb_build_object('event_id',@id+g,'event_record_id',@id+g,'event_kind',4624,
                'time_created_utc',@at+g*interval '100 milliseconds','source_sha256',sha256(int8send(g)),
                'target','filler-user','actor','filler-user','source','198.51.100.9',
                'fields',h.fields||'{"TargetUserName":"filler-user","IpAddress":"198.51.100.9"}'::jsonb,
                'method',jsonb_set(jsonb_set(h.method,'{$principals,TargetUserName}','"filler-user"'),
                    '{$principals,IpAddress}','"198.51.100.9"')))).*
            from (select * from event_hot where event_kind=4625 order by event_id limit 1) h cross join generate_series(1,@count) g;
            alter table event_hot enable trigger attest_short_event337;
            """, owner) { CommandTimeout = 0 };
        seed.Parameters.AddWithValue("at", at);
        seed.Parameters.AddWithValue("count", count);
        seed.Parameters.AddWithValue("id", firstId - 1);
        await seed.ExecuteNonQueryAsync(ct);
        Assert.Equal((long)count, await Scalar(owner, $"select count(*) from password_threshold_inputs573 where event_id>={firstId} and event_id<{firstId + count}", ct));
    }

    private static Task SubscribeFirstPass(NpgsqlConnection owner, CancellationToken ct) => PostCollectionPostgres.Sql(owner, """
        insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
            select '00000000-0000-4000-8000-000000007590',id,id,'telegram',true
            from auth_users where username='platform-owner';
        """, ct);

    private static async Task<object?> Scalar(NpgsqlConnection db, string sql, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand(sql, db) { CommandTimeout = 0 };
        return await command.ExecuteScalarAsync(ct);
    }

    private static Task<object?> Alerts(NpgsqlConnection db, CancellationToken ct) =>
        Scalar(db, "select count(*) from notification_outbox where object_kind='semantic_finding' and channel='telegram'", ct);

    private static async Task<long> HistoryCursor(NpgsqlConnection db, string rule, CancellationToken ct) =>
        (long)(await Scalar(db, "select coalesce((select (password_state418->>'cursor')::bigint from semantic_identity_attack_episodes_v301 "
            + "where rule_id='" + rule + "' and entity_key=repeat('0',64) and episode_key=repeat('0',64)),0)", ct))!;
}
