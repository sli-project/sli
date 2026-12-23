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
    [InlineData("stand")]
    [InlineData("overlap")]
    [InlineData("chain")]
    public Task Live721_repair_connected_history(string shape) => RepairHistory(shape);

    [Fact]
    public Task Live721_repair_expired_proofs() => RepairHistory("expired");

    [Fact]
    public Task Live721_repair_partial_raw_keeps_proven_names() => RepairHistory("partial");

    [Fact]
    public Task Live721_repair_excludes_other_origins() => RepairHistory("foreign");

    [Fact]
    public async Task Live721_repair_continues_large_ntlm_episode()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var start = DateTimeOffset.UtcNow.AddMinutes(-3);
        var agent = ShortEventAdmissionPostgresTests.Agent;
        async Task Import(int sequence, int index, int count)
        {
            var packet = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                registered: sequence == 1 ? null : (agent, agent, 900001, 1), packetId: Guid.NewGuid(),
                sequence: sequence, firstRecordId: 200 * sequence, eventKinds: Enumerable.Repeat(4776, count).ToArray(),
                nativeAccounts: Enumerable.Range(index, count).Select(i => $"fixture-{i}").ToArray(),
                nativeWorkstations: Enumerable.Repeat("WS-01", count).ToArray(),
                nativeAddresses: Enumerable.Repeat("-", count).ToArray(),
                nativeCredentialStatus: "0xc000006a", occurredAt: start.AddMinutes(sequence - 1));
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, packet, ct);
        }
        await Import(1, 151, 150);
        await PostCollectionPostgres.Sql(owner, """
            update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc';
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                select '00000000-0000-4000-8000-000000000721',id,id,'telegram',true
                from auth_users where username='platform-owner';
            """, ct);
        var scope = await Scope(worker, ct);
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, start.AddSeconds(-1), ct);
        async Task Live(DateTimeOffset at)
        {
            int jobs = await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Spray, at, ct, live: true);
            await Publish(runtime, worker, jobs, ct);
        }
        await Live(start.AddSeconds(10));
        var before = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
        Assert.Equal(150, before.Facts.Number("account_count"));
        await using var prepare = new NpgsqlCommand("""
            insert into semantic_identity_attack_episodes_v301(scope_key,rule_id,entity_key,episode_key,last_at,password_state418,password_finding418)
            select scope_key,rule_id,entity_key,repeat('b',64),last_at,
                f.password_threshold_facts418 || (select jsonb_build_object(
                    'accounts',jsonb_agg('fixture-'||i order by i) filter(where i<=20),
                    'account_members',jsonb_agg('fixture-'||i order by i))
                    from generate_series(1,150) i),f.id
            from semantic_identity_attack_episodes_v301 e join findings f on f.id=e.password_finding418
            where f.id=@id and password_live519 is not null;
            select repair_spray721();
            """, owner);
        prepare.Parameters.AddWithValue("id", before.Id);
        await prepare.ExecuteNonQueryAsync(ct);
        var repaired = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
        Assert.Equal(300, repaired.Facts.Number("account_count"));
        Assert.Equal(256, repaired.Facts["account_members"]!.AsArray().Count);
        await Import(2, 290, 12);
        await Live(start.AddSeconds(70));
        var after = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
        Assert.Equal(before.Id, after.Id);
        Assert.Equal(301, after.Facts.Number("account_count"));
        Assert.Equal(256, after.Facts["account_members"]!.AsArray().Count);
        await using var alerts = new NpgsqlCommand("select count(*) from notification_outbox where object_kind='semantic_finding' and channel='telegram'", owner);
        Assert.Equal(1L, await alerts.ExecuteScalarAsync(ct));
    }

    private static async Task RepairHistory(string shape)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var now = DateTimeOffset.UtcNow.AddMinutes(-2);
        bool partial = shape is "partial" or "foreign";
        int size = partial ? 100 : 12;
        var packet = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            eventKinds: Enumerable.Repeat(4625, size).ToArray(), occurredAt: now,
            nativeAccounts: Enumerable.Range(1, size).Select(i => $"fixture-{(partial ? (i - 1) % 20 + 11 : i)}").ToArray(),
            nativeAddresses: Enumerable.Repeat("192.0.2.11", size).ToArray());
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, packet, ct);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        await Pass(runtime, worker, await Scope(worker, ct), PasswordAttacks.Spray, now, ct);
        var before = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
        if (shape == "foreign")
            await PostCollectionPostgres.Sql(owner, """
                select create_failed_logon_partitions535(time_created_utc::date) from password_threshold_inputs573 limit 1;
                insert into failed_logon_spray_inputs555(time_created_utc,event_id,event_record_id,domain_id,computer,origin,
                    source_sha256,source,account,provider,status,validation_kind)
                select time_created_utc,2000000+i,i,1,'dc.example.test',
                    (method->'$origin') || case when i=1 then jsonb_build_object('agent_id',gen_random_uuid())
                        else jsonb_build_object('log_source_id',(method#>>'{$origin,log_source_id}')::bigint+1) end,
                    sha256(int8send(i)),'192.0.2.11','foreign-'||i,'synthetic','0xc0000064',4625
                from (select time_created_utc,method from password_threshold_inputs573 limit 1) h
                cross join generate_series(1::bigint,2) i;
                """, ct);
        await using var seen = new NpgsqlCommand("select first_seen_utc from findings where id=@id", owner);
        seen.Parameters.AddWithValue("id", before.Id);
        var firstSeen = await seen.ExecuteScalarAsync(ct);
        // These spans predate the fixture's raw events.
        static DateTimeOffset At(int day, int hour, int minute, int second = 0) => new(2025, 12, day, hour, minute, second, TimeSpan.Zero);
        JsonObject Proof(DateTimeOffset start, DateTimeOffset end, int total, int count, bool success = false, bool live = false)
        {
            var names = Enumerable.Range(partial && live ? 10 : 0, count).Select(i => (live ? "Fixture-" : "fixture-") + i).ToArray();
            return new JsonObject
            {
                ["source"] = "192.0.2.11", ["first"] = D.Stamp(start), ["last_failure"] = D.Stamp(end), ["last"] = D.Stamp(end),
                ["password_success"] = success, ["attempts"] = total, ["account_count"] = count,
                ["accounts"] = D.Array(names.Take(20), n => JsonValue.Create(n)),
                ["account_members"] = D.Array(names, n => JsonValue.Create(n)),
                ["account_attempts"] = D.Array(Enumerable.Range(0, count), i => JsonValue.Create(total / count + (i < total % count ? 1 : 0))),
                ["account_first_seen"] = D.Array(names, _ => JsonValue.Create(start))
            };
        }
        var live = Proof(At(18,3,53,56), At(19,16,37,54), 90, 20, live: true);
        JsonObject[] history = shape switch
        {
            "stand" => [Proof(At(14,21,54), At(14,22,7), 20, 10), Proof(At(15,11,49), At(15,12,0), 14, 10),
                Proof(At(17,13,47), At(18,4,14), 2713, 1050)],
            "partial" or "foreign" => [Proof(now.AddMinutes(-4), now, 100, 10)],
            "expired" => [Proof(At(18,3,40), At(18,4,0), 100, 10)],
            _ => [Proof(At(18,2,0), shape == "chain" ? At(18,3,0) : At(18,4,5), 40, 30),
                Proof(At(18,3,15), At(18,4,0), 100, 10, true)]
        };
        if (partial) live = Proof(now.AddMinutes(-1), now.AddMinutes(1), 90, 20, live: true);
        string? previous = null;
        foreach (bool reverse in new[] { false, true })
        {
            await using var tx = await owner.BeginTransactionAsync(ct);
            await using var prepare = new NpgsqlCommand("""
                update problem_campaigns444 set quiet_seconds=1200 where finding_id=@id;
                update semantic_identity_attack_episodes_v301
                set password_state418=null,password_live519=@live::jsonb,spray_live_facts721=@live::jsonb,
                    last_at=(@live::jsonb->>'last_failure')::timestamptz
                where password_finding418=@id;
                insert into semantic_identity_attack_episodes_v301(scope_key,rule_id,entity_key,episode_key,last_at,password_state418,password_finding418)
                select scope_key,rule_id,entity_key,repeat(ord::text,64),(item->>'last_failure')::timestamptz,item,@id
                from semantic_identity_attack_episodes_v301 cross join jsonb_array_elements(@history::jsonb) with ordinality a(item,ord)
                where password_finding418=@id order by case when @reverse then -ord else ord end;
                select repair_spray721();
                """, owner, tx);
            prepare.Parameters.AddWithValue("id", before.Id);
            prepare.Parameters.AddWithValue("live", live.ToJsonString());
            prepare.Parameters.AddWithValue("history", new JsonArray(history.Select(h => h.DeepClone()).ToArray()).ToJsonString());
            prepare.Parameters.AddWithValue("reverse", reverse);
            await prepare.ExecuteNonQueryAsync(ct);
            var after = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
            Assert.Equal(before.Id, after.Id);
            Assert.Equal(firstSeen, await seen.ExecuteScalarAsync(ct));
            await using var remaining = new NpgsqlCommand("select count(*) from semantic_identity_attack_episodes_v301 where password_finding418=@id", owner, tx);
            remaining.Parameters.AddWithValue("id", before.Id);
            Assert.Equal(shape == "stand" ? 3L : 1L, await remaining.ExecuteScalarAsync(ct));
            var facts = after.Facts;
            if (partial)
            {
                Assert.Equal(31, facts.Number("account_count"));
                Assert.Contains(facts["account_members"]!.AsArray(), name => D.Text(name) == "fixture-0");
                Assert.Contains(facts["account_members"]!.AsArray(), name => D.Text(name) == "Fixture-10");
                Assert.Contains(facts["account_members"]!.AsArray(), name => D.Text(name) == "fixture-30");
                Assert.Equal(205, facts.Number("attempts"));
                await tx.RollbackAsync(ct);
                continue;
            }
            Assert.Equal(shape == "stand" ? 1050 : shape == "expired" ? 20 : 30, facts.Number("account_count"));
            Assert.Equal(20, facts["accounts"]!.AsArray().Count);
            Assert.Equal(D.Time(history[shape == "stand" ? 2 : 0]["first"]), D.Time(facts["first"]));
            Assert.Equal(D.Time(live["last_failure"]), D.Time(facts["last_failure"]));
            if (shape == "expired")
            {
                Assert.Equal(140, facts.Number("attempts"));
                Assert.Equal(20, facts["account_members"]!.AsArray().Count);
                Assert.Equal(10, D.Number(facts["account_attempts"]![19]));
                Assert.Equal(At(18,3,40), D.Time(facts["account_first_seen"]![19]));
            }
            else if (shape == "stand") Assert.Equal(2743, facts.Number("attempts"));
            else Assert.True(facts["password_success"]!.GetValue<bool>());
            previous ??= facts.ToJsonString();
            Assert.Equal(previous, facts.ToJsonString());
            await tx.RollbackAsync(ct);
        }
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task Separate721_rollback_replays_pending_history(bool pending, bool legacy)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var at = DateTimeOffset.UtcNow.AddMinutes(-2);
        var agent = ShortEventAdmissionPostgresTests.Agent;
        var initial = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: at.AddHours(-3),
            eventKinds: [4625], nativeAccounts: ["bootstrap"], nativeAddresses: ["192.0.2.9"]);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, initial, ct);
        await PostCollectionPostgres.Sql(owner, """
            update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc';
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                select '00000000-0000-4000-8000-000000000721',id,id,'telegram',true
                from auth_users where username='platform-owner';
            """, ct);
        var scope = await Scope(worker, ct);
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, at.AddHours(-3), ct);
        await using var cursor = new NpgsqlCommand("""
            select (password_state418->>'cursor')::bigint from semantic_identity_attack_episodes_v301
            where rule_id='qw.password-spray' and entity_key=repeat('0',64) and episode_key=repeat('0',64)
            """, owner);
        var start = (long)(await cursor.ExecuteScalarAsync(ct))!;
        Assert.True(start > 0);
        var packet = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            registered: (agent, agent, 900001, 1), packetId: Guid.NewGuid(), sequence: 2, firstRecordId: 2,
            eventKinds: Enumerable.Repeat(4776, 12).Concat(Enumerable.Repeat(4625, 12)).ToArray(),
            nativeAccounts: Enumerable.Range(0, 24).Select(i => $"fixture-{i}").ToArray(),
            nativeTimestamps: Enumerable.Range(0, 24).Select(i => D.Stamp(i < 12 ? at.AddMinutes((i-11)*6) : at)).ToArray(),
            nativeWorkstations: Enumerable.Repeat("WS-01", 24).ToArray(),
            nativeAddresses: Enumerable.Range(0, 24).Select(i => i < 12 ? "-" : "192.0.2.11").ToArray(),
            nativeCredentialStatus: "0xc000006a");
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, packet, ct);
        int jobs = await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Spray, at.AddSeconds(1), ct, separateNtlm: pending);
        await Publish(runtime, worker, jobs, ct);
        var advanced = (long)(await cursor.ExecuteScalarAsync(ct))!;
        Assert.True(advanced > start);
        await using var queue = new NpgsqlCommand("select count(*) from ntlm_work721 where not live", owner);
        Assert.Equal(pending ? 1L : 0L, await queue.ExecuteScalarAsync(ct));
        var before = await Findings(owner, PasswordAttacks.Spray, ct);
        Assert.Equal(pending ? 1 : 2, before.Count);
        if (legacy) await PostCollectionPostgres.Sql(owner, "update ntlm_work721 set plan=plan-'cursor'", ct);
        await fixture.RollbackAfterAsync(720, ct);
        Assert.Equal(pending ? start : advanced, await cursor.ExecuteScalarAsync(ct));
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, at.AddSeconds(2), ct);
        var after = await Findings(owner, PasswordAttacks.Spray, ct);
        Assert.Equal(2, after.Count);
        Assert.Contains(after, f => f.Facts.Text("workstation") == "WS-01");
        Assert.All(before, f => Assert.Contains(after, a => a.Id == f.Id));
        await using var alerts = new NpgsqlCommand("select count(*) from notification_outbox where object_kind='semantic_finding' and channel='telegram'", owner);
        Assert.Equal(2L, await alerts.ExecuteScalarAsync(ct));
    }
}
