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

public sealed partial class PasswordThresholdPostgresTests
{
    [Fact]
    public async Task Migration_702_upgrades_the_previous_maximum_and_rolls_back()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        int previous = MigrationDirectory.Read().Where(m => m.Version < 702).Max(m => m.Version);
        await fixture.StartAsync(ct, throughVersion: previous);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        string file = MigrationDirectory.Read(702).Single(m => m.Version == 702).Path;
        await using var reader = new NpgsqlCommand("""
            select to_regprocedure('public.ntlm_history620(jsonb,jsonb,bigint,boolean,jsonb)') is not null
                and to_regclass('public.ntlm_pages702') is not null
            """, owner);
        await fixture.Pg.ApplyFileAsync(file, null, ct);
        Assert.Equal(true, await reader.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(file, ".rollback.sql"), null, ct);
        Assert.Equal(false, await reader.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(file, null, ct);
        Assert.Equal(true, await reader.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Ntlm_history_seeks_across_full_pages_and_retries_without_changing_episode_or_proof()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        await using var liveWorker = await runtime.OpenAsync(ct);
        var at = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-2).AddHours(12));
        var agent = ShortEventAdmissionPostgresTests.Agent;
        var other = Guid.NewGuid();
        async Task Import(Guid dc, long server, string host)
        {
            await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc, dc, server, 1, host, "Security", ct);
            var packet = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [4776],
                nativeAccounts: ["hot"], nativeWorkstations: [" Straße "], nativeAddresses: ["-"],
                nativeCredentialStatus: "0xc000006a", registered: (dc, dc, server, 1), hostName: host,
                packetId: Guid.NewGuid(), firstRecordId: dc == agent ? 1 : 101, occurredAt: at);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, packet, ct);
        }
        await Import(agent, 900001, "dc.example.test");
        await Import(other, 900002, "dc2.example.test");
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        var scope = await Scope(worker, ct, agent.ToString());
        var second = await Scope(worker, ct, other.ToString());
        // Reverse IDs within the time range, with many equal timestamps. The
        // first failure is exactly 24h old. Unrelated validations share the source.
        await using (var seed = new NpgsqlCommand("""
            select public.create_failed_logon_partitions535(@at::date);
            insert into failed_logon_spray_inputs555(time_created_utc,event_id,event_record_id,domain_id,computer,origin,
                source_sha256,source,account,provider,status,validation_kind,workstation)
            select @at + case when g=1 then -interval '1 microsecond' when g=2 then interval '0'
                              else interval '1 hour' + (32780-g%32780)/10000*interval '1 second' end,
                2000000+g,g,1,'dc.example.test',h.method->'$origin',sha256(int8send(g)),'-',
                'fixture-'||(g%20),'synthetic','0xc0000064',4776,
                case when g<=32780 then 'STRASSE' when g=32781 then 'early' else 'unrelated' end
            from event_hot h cross join generate_series(1::bigint,132780) g
            where h.method#>>'{$origin,source_instance_id}'=@instance;
            insert into password_threshold_deferred539(scope_key,rule_id,live,native_id,due_at)
            select encode(sha256(convert_to(@scope::jsonb::text,'UTF8')),'hex'),'qw.password-spray',false,2000003,@at;
            analyze event_hot;
            analyze failed_logon_spray_inputs555;
            """, owner) { CommandTimeout = 0 })
        {
            seed.Parameters.AddWithValue("at", at);
            seed.Parameters.AddWithValue("scope", scope.Document.ToJsonString());
            seed.Parameters.AddWithValue("instance", scope.SourceInstanceId);
            await seed.ExecuteNonQueryAsync(ct);
        }

        var now = at.AddHours(24);
        var active = new Dictionary<string, PasswordAttacks.Episode>();
        var policy = new PasswordThresholdPolicy();
        var fresh = new HashSet<long> { 3000000 };
        List<DetectionRow> Input() => [new(new(scope, "core_event", "3000000", new string('a', 64)), now, 4776,
            Fields: new() { ["Workstation"] = "strasse", ["TargetUserName"] = "new", ["Status"] = "0xc000006a", ["domain_id"] = 1 })];
        JsonObject Episode(List<DetectionRow> rows) => Assert.Single(PasswordAttacks.Evaluate(scope, PasswordAttacks.Spray,
            policy, rows, 0, active, now, freshIds: fresh));

        await CheckNtlmSeek(owner, scope, agent, at, ct);
        var old = Input();
        var timer = Stopwatch.StartNew();
        await using (var tx = await worker.BeginTransactionAsync(ct))
        {
            Assert.True(await PasswordAttacks.WarmNtlm(new DetectionSql(worker, tx), scope, policy, old, fresh,
                active, 3000000, false, ct));
            await tx.CommitAsync(ct);
        }
        timer.Stop();
        output.WriteLine($"620, {old.Count - 1} failures, {timer.Elapsed.TotalMilliseconds:F1} ms");
        Assert.DoesNotContain(old, e => e.Ref.NativeId is "2000001" or "2000003");
        Assert.Contains(old, e => e.Ref.NativeId == "2000002");
        Assert.Single(old, e => e.Get("TargetUserName") == "hot");
        var expected = Episode(old);
        async Task<bool> Warm(List<DetectionRow> rows, bool rollback = false)
        {
            await using var tx = await worker.BeginTransactionAsync(ct);
            var sql = new DetectionSql(worker, tx);
            var progress = (await sql.Rows("select * from public.ntlm_resume702(@s,false)", ct, ("s", scope.Document))).Single();
            await sql.Execute("savepoint ntlm_pass", ct);
            bool done = await PasswordAttacks.WarmNtlm(sql, scope, policy, rows, fresh, active, 3000000, false, ct, progress, now);
            if (done) await PasswordAttacks.ClearNtlmPages(sql, scope, false, ct);
            if (rollback) await tx.RollbackAsync(ct);
            else await tx.CommitAsync(ct);
            return done;
        }

        await using var liveTx = await liveWorker.BeginTransactionAsync(ct);
        var live = new DetectionSql(liveWorker, liveTx);
        await live.Rows("select * from public.ntlm_resume702(@s,true)", ct, ("s", scope.Document));
        timer.Restart();
        Assert.False(await Warm(Input()));
        timer.Stop();
        var firstPortion = timer.Elapsed;
        await using var progressCount = new NpgsqlCommand("select count(*) from ntlm_pages702 where not live", owner);
        Assert.Equal(4L, await progressCount.ExecuteScalarAsync(ct));
        Assert.True(await Warm(Input(), rollback: true));
        Assert.Equal(4L, await progressCount.ExecuteScalarAsync(ct));
        var resumed = Input();
        timer.Restart();
        Assert.True(await Warm(resumed));
        timer.Stop();
        output.WriteLine($"702, {resumed.Count - 1} failures, {(firstPortion + timer.Elapsed).TotalMilliseconds:F1} ms");
        Assert.Equal(old.Select(e => e.Ref.NativeId).Order(), resumed.Select(e => e.Ref.NativeId).Order());
        Assert.True(JsonNode.DeepEquals(expected, Episode(resumed)));
        Assert.Equal(0L, await progressCount.ExecuteScalarAsync(ct));

        var groups = new JsonArray(
            new JsonObject { ["domain"] = 1, ["host"] = "strasse", ["lo"] = D.Stamp(at), ["hi"] = D.Stamp(now),
                ["accounts"] = new JsonArray("fixture-3") },
            new JsonObject { ["domain"] = 1, ["host"] = "early", ["lo"] = D.Stamp(at.AddHours(-24)), ["hi"] = D.Stamp(at) });
        async Task<JsonArray> Keys(PasswordScope source, long end)
        {
            var page = (await live.Rows("select public.ntlm_history620(@s,@groups,@end,true,'[]'::jsonb) as data", ct,
                ("s", source.Document), ("groups", groups), ("end", end))).Single();
            return page["data"]!["keys"]!.AsArray();
        }
        Assert.Equal(2000003, Assert.Single(await Keys(scope, 2000003))![1]!.GetValue<long>());
        Assert.Empty(await Keys(scope, 2000002));
        var local = await Keys(scope, 3000000);
        Assert.DoesNotContain(local, key => key![1]!.GetValue<long>() == 2032781);
        groups[1]!["hi"] = D.Stamp(now);
        Assert.Contains(await Keys(scope, 3000000), key => key![1]!.GetValue<long>() == 2032781);
        groups[0]!.AsObject().Remove("accounts");
        Assert.Single(await Keys(second, 3000000));
        await liveTx.CommitAsync(ct);

        // Hold the real live pass open while history commits a portion. The
        // due row deleted by pass539 must survive that intermediate commit.
        var late = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [4776],
            nativeAccounts: ["new"], nativeWorkstations: ["strasse"], nativeAddresses: ["-"],
            registered: (agent, agent, 900001, 1), sequence: 2, firstRecordId: 2100000,
            packetId: Guid.NewGuid(), occurredAt: now);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, late, ct);
        await using var passTx = await liveWorker.BeginTransactionAsync(ct);
        var livePass = (await new DetectionSql(liveWorker, passTx).Rows("select * from public.password_threshold_pass539(@s,'qw.password-spray',@now,true)",
            ct, ("s", scope.Document), ("now", now))).Single();
        Assert.Equal(3000000, livePass["end_id"]!.GetValue<long>());
        // Dated so that the day of seeded failures is older than the first pass reaches:
        // only the due row and the late event enter it.
        Assert.Equal(0, await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Spray, now.AddHours(3), ct));
        Assert.Equal(4L, await progressCount.ExecuteScalarAsync(ct));
        await using var untouched = new NpgsqlCommand("""
            select exists(select 1 from password_threshold_deferred539 where native_id=2000003 and not live)
               and not exists(select 1 from semantic_identity_attack_episodes_v301
                   where rule_id='qw.password-spray' and (password_state418->>'cursor')::bigint>0)
               and not exists(select 1 from password_threshold_live_checkpoints519 where cursor_id>0)
            """, owner);
        Assert.Equal(true, await untouched.ExecuteScalarAsync(ct));
        await passTx.RollbackAsync(ct);

        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    private async Task CheckNtlmSeek(NpgsqlConnection owner, PasswordScope scope, Guid agent, DateTimeOffset at, CancellationToken ct)
    {
        await using var source = new NpgsqlCommand("select log_source_id::text from finding_evidence_source_bindings where agent_id=@id and storage_kind='core_event'", owner);
        source.Parameters.AddWithValue("id", agent);
        var log = (string)(await source.ExecuteScalarAsync(ct))!;
        await using var explain = new NpgsqlCommand("""
            explain (analyze,buffers,format json) select * from public.ntlm_keys702(@s::jsonb,@agent,@log,
                encode(sha256(convert_to(@s::jsonb::text,'UTF8')),'hex'),false,true,1,'strasse',null,
                @at,@at+interval '24 hours',3000000,@after,2010000,8192)
            """, owner);
        explain.Parameters.AddWithValue("s", scope.Document.ToJsonString());
        explain.Parameters.AddWithValue("agent", agent.ToString());
        explain.Parameters.AddWithValue("log", log);
        explain.Parameters.AddWithValue("at", at);
        explain.Parameters.AddWithValue("after", at.AddHours(1).AddSeconds(1));
        var root = JsonNode.Parse((string)(await explain.ExecuteScalarAsync(ct))!)![0]!["Plan"]!;
        static IEnumerable<JsonNode> Nodes(JsonNode parent)
        {
            yield return parent;
            if (parent["Plans"] is JsonArray children)
                foreach (var child in children)
                    foreach (var nested in Nodes(child!)) yield return nested;
        }
        var scans = Nodes(root).Where(n => n.Text("Relation Name")?.StartsWith("failed_logon_spray_inputs555", StringComparison.Ordinal) == true).ToArray();
        foreach (var n in Nodes(root))
            output.WriteLine($"{n.Text("Node Type")} {n.Text("Index Name")} rows={n["Actual Rows"]} filtered={n["Rows Removed by Filter"]}");
        // The constant-false branch may contain an empty Sort over Result.
        Assert.DoesNotContain(Nodes(root), n => (n.Text("Node Type") is "Sort" or "Incremental Sort")
            && n["Actual Rows"]!.GetValue<double>() > 0);
        Assert.Equal(8192, root["Actual Rows"]!.GetValue<double>());
        Assert.NotEmpty(scans);
        Assert.All(scans, n =>
        {
            Assert.Equal("Index Scan", n.Text("Node Type"));
            Assert.Contains("ROW(", n.Text("Index Cond"));
            Assert.True(n["Actual Rows"]!.GetValue<double>() + n["Rows Removed by Filter"]!.GetValue<double>() <= 8193);
        });
    }

    [Fact]
    public async Task Migration_716_upgrades_715_and_restores_publication_on_rollback()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 715);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var file = MigrationDirectory.Read(716).Single(m => m.Version == 716).Path;
        await using var definition = new NpgsqlCommand(
            "select pg_get_functiondef('public.publish_password_threshold_facts418(bigint,uuid)'::regprocedure)", owner);
        var before = await definition.ExecuteScalarAsync(ct);
        await fixture.Pg.ApplyFileAsync(file, null, ct);
        await using var permissions = new NpgsqlCommand("""
            select array_agg(pg_get_userbyid(a.grantee)::text) from pg_proc p, lateral aclexplode(p.proacl) a
            where p.oid=to_regprocedure('public.read_ntlm_openings716(jsonb,timestamptz)')
              and a.grantee<>p.proowner and a.privilege_type='EXECUTE'
            """, owner);
        Assert.Equal(new[] { "adlog_semantic_worker" }, await permissions.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(file, ".rollback.sql"), null, ct);
        Assert.Equal(before, await definition.ExecuteScalarAsync(ct));
        Assert.Equal(DBNull.Value, await permissions.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(file, null, ct);
        Assert.Equal(new[] { "adlog_semantic_worker" }, await permissions.ExecuteScalarAsync(ct));
    }

    [Fact]
    public Task Long_ntlm_reads_only_its_station_among_20000_other_failures() => MeasureNtlmPass(12, 20000);

    [Fact(Explicit = true)]
    public Task Long_ntlm_pass_with_100000_failures() => MeasureNtlmPass(100000, 0);

    private async Task MeasureNtlmPass(int attempts, int unrelated)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var start = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-3));
        var packet = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            eventKinds: Enumerable.Repeat(4776, 10).ToArray(),
            nativeAccounts: Enumerable.Range(1, 10).Select(i => $"fixture-{i}").ToArray(),
            nativeWorkstations: Enumerable.Repeat("WS-01", 10).ToArray(),
            nativeAddresses: Enumerable.Repeat("-", 10).ToArray(),
            nativeCredentialStatus: "0xc000006a", occurredAt: start);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, packet, ct);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        var scope = await Scope(worker, ct);
        // Admit the policy before the live lane sees its first event.
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, start.AddSeconds(-1), ct);
        Task<int> Poll(int hour) => DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Spray,
            start.AddHours(hour).AddMinutes(1), ct, live: true);
        await Publish(runtime, worker, await Poll(0), ct);
        await using var seed = new NpgsqlCommand("""
            select public.create_failed_logon_partitions535(@at::date);
            select public.create_failed_logon_partitions535(@at::date+1);
            insert into failed_logon_spray_inputs555(time_created_utc,event_id,event_record_id,domain_id,computer,origin,
                source_sha256,source,account,provider,status,validation_kind,workstation)
            select @at + case when g=1 then interval '15 hours' when g=@total then interval '30 hours'
                else interval '16 hours' + (g%45000)*interval '1 second' end,
                2000000+g,g,1,'dc.example.test',h.method->'$origin',sha256(int8send(g)),'-',
                'fixture-'||(g%20),'synthetic','0xc0000064',4776,
                case when g>1 and g<=@others+1 then 'other-'||(g%100) else 'WS-01' end
            from (select method from event_hot where method#>>'{$origin,source_instance_id}'=@instance limit 1) h
            cross join generate_series(1::bigint,@total) g
            where (g>1 and g<=@others+1)=@foreign_only;
            analyze failed_logon_spray_inputs555;
            """, owner) { CommandTimeout = 0 };
        seed.Parameters.AddWithValue("at", start);
        seed.Parameters.AddWithValue("total", attempts - 10 + unrelated);
        seed.Parameters.AddWithValue("others", unrelated);
        seed.Parameters.AddWithValue("instance", scope.SourceInstanceId);
        seed.Parameters.AddWithValue("foreign_only", false);
        await seed.ExecuteNonQueryAsync(ct);
        if (unrelated > 0)
        {
            await using var tx = await worker.BeginTransactionAsync(ct);
            var sql = new DetectionSql(worker, tx);
            var groups = new JsonArray(new JsonObject { ["domain"] = 1, ["host"] = "ws-01",
                ["lo"] = D.Stamp(start), ["hi"] = D.Stamp(start.AddHours(30)) });
            await using var reads = new NpgsqlCommand("""
                select sum(seq_tup_read + idx_tup_fetch)::bigint
                from pg_stat_xact_all_tables
                where relid in (select relid from pg_partition_tree('public.event_hot')
                                union select relid from pg_partition_tree('public.failed_logon_spray_inputs555'))
                """, worker, tx);
            async Task<long> MeasureReads()
            {
                long before = (long)(await reads.ExecuteScalarAsync(ct))!;
                var page = (await sql.Rows("select public.ntlm_history620(@s,@groups,3000000,true,'[]') as page", ct,
                    ("s", scope.Document), ("groups", groups))).Single()["page"]!;
                long delta = (long)(await reads.ExecuteScalarAsync(ct))! - before;
                Assert.Null(page["resume"]);
                Assert.Equal(attempts, page["keys"]!.AsArray().Count);
                output.WriteLine($"NTLM history read {delta} rows");
                return delta;
            }
            long own = await MeasureReads();
            seed.Parameters["foreign_only"].Value = true;
            await seed.ExecuteNonQueryAsync(ct);
            long mixed = await MeasureReads();
            Assert.Equal(attempts, own);
            Assert.InRange(mixed, own, 2 * own);
        }
        await Publish(runtime, worker, await Poll(15), ct);
        int polls = 0, jobs;
        var watch = Stopwatch.StartNew();
        do
        {
            jobs = await Poll(30);
            polls++;
            output.WriteLine($"Poll {polls} cumulative time {watch.Elapsed.TotalSeconds:F3}s");
            if (jobs == 0)
            {
                await using var pages = new NpgsqlCommand("select max(page) from ntlm_pages702 where live", owner);
                Assert.Equal(polls * 4, await pages.ExecuteScalarAsync(ct));
            }
        } while (jobs == 0);
        watch.Stop();
        output.WriteLine($"{attempts} attempts in {polls} polls, {watch.Elapsed.TotalSeconds:F3}s");
        await Publish(runtime, worker, jobs, ct);
        var finding = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
        Assert.Equal(attempts, finding.Facts.Number("attempts"));
    }
}
