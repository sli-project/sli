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
    [InlineData(false, 0)]
    [InlineData(true, 0)]
    [InlineData(false, 10)]
    [InlineData(true, 10)]
    [InlineData(false, 9)]
    [InlineData(true, 9)]
    [InlineData(false, 10, true)]
    [InlineData(true, 10, true)]
    [InlineData(false, null)]
    [InlineData(true, null)]
    public async Task Separate721_slow_prefix_survives_a_fast_burst(bool live, int? split, bool backlog = false)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var agent = ShortEventAdmissionPostgresTests.Agent;
        var burst = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 90);
        var first = burst.AddMinutes(-114);
        var bootstrap = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: first.AddMinutes(-2),
            eventKinds: [4625], nativeAccounts: ["bootstrap"], nativeAddresses: ["192.0.2.9"]);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, bootstrap, ct);
        await PostCollectionPostgres.Sql(owner, """
            update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc';
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                select '00000000-0000-4000-8000-000000000721',id,id,'telegram',true
                from auth_users where username='platform-owner';
            """, ct);
        var scope = await Scope(worker, ct);
        var rule = PasswordAttacks.Spray;
        await Pass(runtime, worker, scope, rule, first.AddMinutes(-1), ct);
        if (live) Assert.Equal(0, await DetectionProducer.RunPasswordThreshold(worker, scope, rule, first.AddMinutes(-1), ct, true));
        int sequence = 2;
        async Task<int> Import(int offset, int count, DateTimeOffset now)
        {
            var ids = Enumerable.Range(offset, count).ToArray();
            var packet = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                registered: (agent, agent, 900001, 1), packetId: Guid.NewGuid(), sequence: sequence++,
                firstRecordId: offset + 2, eventKinds: Enumerable.Repeat(4776, count).ToArray(),
                nativeAccounts: ids.Select(i => $"fixture-{i}").ToArray(),
                nativeTimestamps: ids.Select(i => D.Stamp(i < 10 ? first.AddMinutes(6 * i) : burst.AddSeconds(i - 10))).ToArray(),
                nativeAddresses: Enumerable.Repeat("-", count).ToArray(),
                nativeWorkstations: Enumerable.Repeat("WS-01", count).ToArray(), nativeCredentialStatus: "0xc000006a");
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, packet, ct);
            return await DetectionProducer.RunPasswordThreshold(worker, scope, rule, now, ct, live, separateNtlm: true);
        }
        if (split > 0)
        {
            Assert.Equal(0, await Import(0, split.Value, burst.AddMinutes(-59)));
            if (!backlog) await Publish(runtime, worker, await DetectionProducer.RunNtlmStep(worker, scope, live, ct), ct);
        }
        // A null split sends only the burst, without a slow prefix.
        int offset = split ?? 10;
        Assert.Equal(1, await Import(offset, 22 - offset, burst.AddMinutes(1)));
        await Publish(runtime, worker, 1, ct);
        var immediate = Assert.Single(await Findings(owner, rule, ct));
        // After nine rows the tenth seed also loads the ninth, six minutes earlier.
        int expectedNow = split == 9 ? 14 : split is null || backlog ? 12 : 22;
        Assert.Equal(expectedNow, immediate.Facts.Number("attempts"));
        if (backlog) await Publish(runtime, worker, await DetectionProducer.RunNtlmStep(worker, scope, live, ct), ct);
        await Publish(runtime, worker, await DetectionProducer.RunNtlmStep(worker, scope, live, ct), ct);
        var final = Assert.Single(await Findings(owner, rule, ct));
        Assert.Equal(immediate.Id, final.Id);
        Assert.Equal(split is null ? 12 : 22, final.Facts.Number("attempts"));
        Assert.Equal(split is null ? 12 : 22, final.Facts.Number("account_count"));
        Assert.Equal(split is null ? burst : first, D.Time(final.Facts["first"]));
        await using var alerts = new NpgsqlCommand("select count(*) from notification_outbox where object_kind='semantic_finding' and channel='telegram'", owner);
        Assert.Equal(1L, await alerts.ExecuteScalarAsync(ct));
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    public async Task Separate721_paired_publications_keep_one_finding(bool addressFirst, bool restart)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var initial = await runtime.OpenAsync(ct);
        await using var resumed = await runtime.OpenAsync(ct);
        var worker = initial;
        var agent = ShortEventAdmissionPostgresTests.Agent;
        // Notification eligibility uses the database clock. Freeze both passes
        // inside the current delivery interval.
        var at = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.AddMinutes(-3).ToUnixTimeSeconds());
        async Task Import(int sequence, bool address)
        {
            var packet = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                registered: sequence == 1 ? null : (agent, agent, 900001, 1), packetId: Guid.NewGuid(),
                sequence: sequence, firstRecordId: sequence * 20, eventKinds: Enumerable.Repeat(address ? 4625 : 4776, 12).ToArray(),
                nativeAccounts: Enumerable.Range(1, 12).Select(i => $"fixture-{i}").ToArray(),
                nativeWorkstations: Enumerable.Repeat("WS-01", 12).ToArray(),
                nativeAddresses: Enumerable.Repeat(address ? "192.0.2.17" : "-", 12).ToArray(),
                nativeFields: address ? new Dictionary<string, string> { ["WorkstationName"] = "WS-01" } : null,
                nativeCredentialStatus: "0xc000006a", occurredAt: at.AddSeconds(sequence));
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, packet, ct);
        }
        await Import(1, addressFirst);
        await PostCollectionPostgres.Sql(owner, """
            update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc';
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                select '00000000-0000-4000-8000-000000000721',id,id,'telegram',true
                from auth_users where username='platform-owner';
            """, ct);
        var scope = await Scope(worker, ct);
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, at, ct);
        async Task<long> Check(int minute)
        {
            var watch = Stopwatch.StartNew();
            int jobs = await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Spray, at.AddMinutes(minute), ct, true);
            output.WriteLine($"Live {minute}: {watch.Elapsed.TotalSeconds:F3}s");
            await Publish(runtime, worker, jobs, ct);
            var finding = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
            Assert.Equal(12, finding.Facts.Number("attempts"));
            Assert.Equal(12, finding.Facts.Number("account_count"));
            return finding.Id;
        }
        long id = await Check(1);
        if (restart)
        {
            await worker.CloseAsync();
            worker = resumed;
        }
        await Import(2, !addressFirst);
        Assert.Equal(id, await Check(2));
        await using var proof = new NpgsqlCommand("""
            select count(distinct event_kind) from finding_event_copies337 where finding_id=@id and event_kind in (4625,4776)
            """, owner);
        proof.Parameters.AddWithValue("id", id);
        Assert.Equal(2L, await proof.ExecuteScalarAsync(ct));
        await using var alerts = new NpgsqlCommand("select count(*) from notification_outbox where object_kind='semantic_finding' and channel='telegram'", owner);
        Assert.Equal(1L, await alerts.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Separate721_success_after_the_fast_window_only_requests_its_account()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var at = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-2).AddHours(12));
        var agent = ShortEventAdmissionPostgresTests.Agent;
        async Task Import(int sequence, int count, DateTimeOffset when)
        {
            var packet = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                registered: sequence == 1 ? null : (agent, agent, 900001, 1), packetId: Guid.NewGuid(),
                sequence: sequence, firstRecordId: sequence * 20, eventKinds: Enumerable.Repeat(4776, count).ToArray(),
                nativeAccounts: Enumerable.Range(1, count).Select(i => $"fixture-{i}").ToArray(),
                nativeWorkstations: Enumerable.Repeat("WS-01", count).ToArray(),
                nativeAddresses: Enumerable.Repeat("-", count).ToArray(),
                nativeCredentialStatus: sequence == 1 ? "0xc000006a" : "0x0", occurredAt: when);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, packet, ct);
        }
        await Import(1, 12, at);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        var scope = await Scope(worker, ct);
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, at.AddSeconds(-1), ct);
        var watch = Stopwatch.StartNew();
        await Publish(runtime, worker, await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Spray,
            at.AddMinutes(1), ct, true), ct);
        output.WriteLine($"Initial pass {watch.Elapsed.TotalSeconds:F3}s");
        var first = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
        await Import(2, 1, at.AddHours(6));
        watch.Restart();
        Assert.Equal(0, await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Spray,
            at.AddHours(6), ct, true, separateNtlm: true));
        await using var lookup = new NpgsqlCommand("select plan#>>'{windows,0,accounts}' from ntlm_work721 where live", owner);
        Assert.Equal("[\"fixture-1\"]", await lookup.ExecuteScalarAsync(ct));
        await Publish(runtime, worker, await DetectionProducer.RunNtlmStep(worker, scope, true, ct), ct);
        output.WriteLine($"Success pass {watch.Elapsed.TotalSeconds:F3}s");
        var result = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
        Assert.Equal(first.Id, result.Id);
        Assert.Equal(12, result.Facts.Number("attempts"));
        Assert.True(result.Facts.Flag("password_success"));
    }

    [Theory]
    [InlineData(32767, 1)]
    [InlineData(32768, 1)]
    [InlineData(32769, 2)]
    [InlineData(65536, 2)]
    public Task Separate721_terminal_page(int count, int steps) => ExerciseNtlm721(count, steps);

    [Theory]
    [InlineData("retention")]
    [InlineData("binding")]
    public Task Separate721_changed_inputs_restart_once(string cause) => ExerciseNtlm721(32769, 2, invalidate: cause);

    [Fact]
    public Task Separate721_prior_plan_restarts_when_the_history_cursor_moves() => ExerciseNtlm721(32769, 2, previous: true);

    [Fact(Explicit = true)]
    public Task Separate721_volume() => ExerciseNtlm721(60000, 2, volume: true);

    private async Task ExerciseNtlm721(int count, int steps, bool volume = false, string? invalidate = null, bool previous = false)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var initial = await runtime.OpenAsync(ct);
        await using var resumed = await runtime.OpenAsync(ct);
        var worker = initial;
        var at = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-2).AddHours(12));
        var agent = ShortEventAdmissionPostgresTests.Agent;
        var packet = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            eventKinds: [4776], nativeAccounts: ["last"], nativeWorkstations: ["WS-01"],
            nativeAddresses: ["-"], nativeCredentialStatus: "0xc000006a", occurredAt: at);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, packet, ct);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        var scope = await Scope(worker, ct);
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, at.AddSeconds(-1), ct);
        await using var seed = new NpgsqlCommand("""
            select public.create_failed_logon_partitions535(@at::date);
            insert into failed_logon_spray_inputs555(time_created_utc,event_id,event_record_id,domain_id,computer,origin,
                source_sha256,source,account,provider,status,validation_kind,workstation)
            select @at-interval '11 hours'+(g%1000)*interval '1 second',2000000+g,g,1,'dc.example.test',
                h.method->'$origin',sha256(int8send(g)),'-','fixture-'||(g%20),'synthetic','0xc0000064',4776,
                case when g<@count then 'WS-01' else 'unrelated' end
            from (select method from event_hot limit 1) h cross join generate_series(1::bigint,@total) g;
            analyze failed_logon_spray_inputs555;
            """, owner) { CommandTimeout = 0 };
        seed.Parameters.AddWithValue("at", at);
        seed.Parameters.AddWithValue("count", count);
        seed.Parameters.AddWithValue("total", volume ? 499977 : count - 1);
        await seed.ExecuteNonQueryAsync(ct);
        async Task Import(int sequence, int kind, int names, DateTimeOffset when)
        {
            var next = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                registered: (agent, agent, 900001, 1), packetId: Guid.NewGuid(), sequence: sequence,
                firstRecordId: 2100000 + sequence * 20, eventKinds: Enumerable.Repeat(kind, names).ToArray(),
                nativeAccounts: Enumerable.Range(1, names).Select(i => $"new-{i}").ToArray(),
                nativeWorkstations: Enumerable.Repeat(kind == 4625 ? "WS-03" : names == 1 ? "WS-01" : "WS-02", names).ToArray(),
                nativeAddresses: Enumerable.Repeat(kind == 4625 ? "192.0.2.22" : "-", names).ToArray(),
                nativeCredentialStatus: "0xc000006a", occurredAt: when);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, next, ct);
        }
        await Import(2, 4625, 12, at);
        if (volume) await Import(3, 4776, 10, at);
        await using var pending = new NpgsqlCommand("select count(*) from ntlm_pages702 where live", owner);
        async Task Poll(int minute, bool live = true)
        {
            var watch = Stopwatch.StartNew();
            // The first history pass is dated so that the seeded day is older than it reaches.
            await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Spray,
                !live && minute == 1 ? at.AddHours(15) : at.AddMinutes(minute), ct, live, separateNtlm: true);
            output.WriteLine($"Live={live} pass {minute}: {watch.Elapsed.TotalSeconds:F3}s");
            await Publish(runtime, worker, (await QueuedPasswordJobs(owner, ct)).Length, ct);
            output.WriteLine($"Published at {watch.Elapsed.TotalSeconds:F3}s");
            if (live && minute == 1)
            {
                var fast = await Findings(owner, PasswordAttacks.Spray, ct);
                Assert.Contains(fast, f => f.Facts.Text("source") == "192.0.2.22");
                if (volume) Assert.Contains(fast, f => f.Facts.Text("workstation") == "WS-02");
                await using var tx = await worker.BeginTransactionAsync(ct);
                await DetectionProducer.RunIdentity(new DetectionSql(worker, tx),
                    new JsonObject { ["scope"] = scope.Document }, at.AddMinutes(1), ct, kerberosLive: true);
                await tx.CommitAsync(ct);
                output.WriteLine($"Kerberos at {watch.Elapsed.TotalSeconds:F3}s");
            }
            watch.Restart();
            await DetectionProducer.RunNtlmStep(worker, scope, live, ct);
            output.WriteLine($"NTLM step {minute}: {watch.Elapsed.TotalSeconds:F3}s");
            await Publish(runtime, worker, (await QueuedPasswordJobs(owner, ct)).Length, ct);
        }
        if (previous)
        {
            await fixture.RollbackAfterAsync(720, ct);
            // Each history advance changes the old plan hash. No attempt
            // reaches the fifth page while that cursor keeps moving.
            await using var inserted = new NpgsqlCommand("""
                select array_agg(event_id order by event_id) from event_hot where event_kind=4625
                """, owner);
            var addresses = (long[])(await inserted.ExecuteScalarAsync(ct))!;
            await using var validation = new NpgsqlCommand("select event_id from event_hot where event_kind=4776", owner);
            var stationId = (long)(await validation.ExecuteScalarAsync(ct))!;
            long end = Math.Max(stationId, addresses[^1]);
            var liveRows = new List<DetectionRow>
            {
                new(new(scope, "core_event", stationId.ToString(System.Globalization.CultureInfo.InvariantCulture), new string('a', 64)), at, 4776,
                    Fields: new() { ["Workstation"] = "WS-01", ["TargetUserName"] = "last",
                        ["Status"] = "0xc000006a", ["domain_id"] = 1 })
            };
            string? hash = null;
            for (int i = 0; i < 3; i++)
            {
                var watch = Stopwatch.StartNew();
                await using var tx = await worker.BeginTransactionAsync(ct);
                var sql = new DetectionSql(worker, tx);
                await sql.Execute("select public.write_password_threshold_pass517(@s,'qw.password-spray',@id,'current','[]')",
                    ct, ("s", scope.Document), ("id", addresses[i]));
                var saved = (await sql.Rows("select * from public.ntlm_resume702(@s,true)", ct, ("s", scope.Document))).Single();
                await sql.Execute("savepoint ntlm_pass", ct);
                var fresh = addresses.Skip(i + 1).Append(stationId).ToHashSet();
                Assert.False(await PasswordAttacks.WarmNtlm(sql, scope, new(), liveRows, fresh,
                    new Dictionary<string, PasswordAttacks.Episode>(), end, true, ct, saved, at));
                await tx.CommitAsync(ct);
                await using var read = new NpgsqlCommand("select plan_hash from ntlm_pages702 where live and page=4", owner);
                var next = Assert.IsType<string>(await read.ExecuteScalarAsync(ct));
                Assert.NotEqual(hash, next);
                hash = next;
                Assert.Equal(4L, await pending.ExecuteScalarAsync(ct));
                output.WriteLine($"Before 721, history advance {i + 1}: still page 4 in {watch.Elapsed.TotalSeconds:F3}s");
            }
            return;
        }
        await Poll(1);
        var first = await Findings(owner, PasswordAttacks.Spray, ct);
        if (steps == 2)
        {
            Assert.DoesNotContain(first, f => f.Facts.Text("workstation") == "WS-01");
            Assert.Equal(4L, await pending.ExecuteScalarAsync(ct));
            await worker.CloseAsync();
            worker = resumed;
            if (invalidate is not null)
            {
                if (invalidate == "retention")
                {
                    await PostCollectionPostgres.Sql(owner, "delete from failed_logon_spray_inputs555 where event_id=2001000", ct);
                    count--;
                }
                else
                {
                    // Rebind the same number of events to another log source.
                    await PostCollectionPostgres.Sql(owner, """
                        update finding_evidence_source_bindings set log_source_id=log_source_id+1 where storage_kind='core_event';
                        update event_hot set method=jsonb_set(method,'{$origin,log_source_id}',
                            to_jsonb((method#>>'{$origin,log_source_id}')::bigint+1)) where event_kind=4776;
                        update failed_logon_spray_inputs555 set origin=jsonb_set(origin,'{log_source_id}',
                            to_jsonb((origin->>'log_source_id')::bigint+1));
                        """, ct);
                }
                var journal = new List<string>();
                Assert.Equal(0, await DetectionProducer.RunNtlmStep(worker, scope, true, ct, journal.Add));
                Assert.Equal("ntlm_history_restart:" + invalidate, Assert.Single(journal));
                Assert.Equal(0L, await pending.ExecuteScalarAsync(ct));
                Assert.Empty(await QueuedPasswordJobs(owner, ct));
                await Poll(3);
                if (invalidate == "binding") await Poll(4);
                Assert.Equal(count, Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct),
                    f => f.Facts.Text("workstation") == "WS-01").Facts.Number("attempts"));
                return;
            }
            await Poll(1, false);
            Assert.Equal(4L, await pending.ExecuteScalarAsync(ct));
            await Import(volume ? 4 : 3, 4776, 1, at.AddMinutes(2));
            await Poll(8);
        }
        Assert.Equal(0L, await pending.ExecuteScalarAsync(ct));
        var result = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct), f => f.Facts.Text("workstation") == "WS-01");
        Assert.Equal(count, result.Facts.Number("attempts"));
        Assert.Equal(21, result.Facts.Number("account_count"));
        Assert.Equal(at.AddHours(-11), D.Time(result.Facts["first"]));
        if (steps == 2)
        {
            await Poll(9);
            var continued = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct), f => f.Id == result.Id);
            Assert.Equal(count + 1, continued.Facts.Number("attempts"));
            Assert.Equal(22, continued.Facts.Number("account_count"));
            await Poll(10);
            await Poll(10, false);
            await Poll(11, false);
            Assert.Equal(count + 1, Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct), f => f.Id == result.Id).Facts.Number("attempts"));
            if (!volume) return;

            await using var load = new NpgsqlCommand("""
                insert into failed_logon_spray_inputs555(time_created_utc,event_id,event_record_id,domain_id,computer,origin,
                    source_sha256,source,account,provider,status,validation_kind,workstation)
                select @at+g*interval '37 milliseconds',@base+g,@base+g,1,'dc.example.test',h.method->'$origin',
                    sha256(int8send(@base+g)),'-','fixture-'||(g%20),'synthetic','0xc0000064',4776,'WS-01'
                from (select method from event_hot limit 1) h cross join generate_series(1::bigint,1600) g;
                """, owner);
            await using var lag = new NpgsqlCommand("""
                select @id-c.cursor_id,@id-(e.password_state418->>'cursor')::bigint
                from password_threshold_live_checkpoints519 c join semantic_identity_attack_episodes_v301 e
                  using(scope_key,rule_id) where c.rule_id='qw.password-spray'
                  and e.entity_key=repeat('0',64) and e.episode_key=repeat('0',64)
                """, owner);
            var elapsed = Stopwatch.StartNew();
            for (int i = 0; i < 30; i++)
            {
                long startId = 4000000L + 1600 * i;
                load.Parameters.Clear();
                load.Parameters.AddWithValue("at", at.AddMinutes(11 + i));
                load.Parameters.AddWithValue("base", startId);
                await load.ExecuteNonQueryAsync(ct);
                await Poll(12 + i);
                await Poll(12 + i, false);
                lag.Parameters.Clear();
                lag.Parameters.AddWithValue("id", startId + 1600);
                await using var reader = await lag.ExecuteReaderAsync(ct);
                Assert.True(await reader.ReadAsync(ct));
                output.WriteLine($"Minute {i + 1}: live lag {reader.GetInt64(0)}, history lag {reader.GetInt64(1)}, {(i + 1) * 1600 / elapsed.Elapsed.TotalMinutes:F0} ids/min");
                Assert.Equal(0, reader.GetInt64(0));
                Assert.Equal(0, reader.GetInt64(1));
            }
            var total = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct), f => f.Id == result.Id);
            Assert.Equal(count + 48001, total.Facts.Number("attempts"));
            Assert.Equal(22, total.Facts.Number("account_count"));
            Assert.Equal(at.AddHours(-11), D.Time(total.Facts["first"]));
        }
    }
}
