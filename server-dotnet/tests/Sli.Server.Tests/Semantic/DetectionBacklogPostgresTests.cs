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

[Collection("Semantic producer environment")]
public sealed class DetectionBacklogPostgresTests(ITestOutputHelper output)
{
    // Before 754 the database returns the whole 10001 rows and the server alone cuts the page.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_backlog_above_the_limit_is_worked_off_and_alarms_once(bool before754)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct, before754 ? 753 : null);
        var now = DateTimeOffset.UtcNow;
        await lab.Seed(1102, now.AddMinutes(-1));
        await lab.Seed(4688, now.AddMinutes(-2), "cmd.exe /c dir");
        // IDs next to the seeded ones: before 754 the position still moves past what is more
        // than 200000 IDs behind the newest, and that waits for the hourly complete read.
        await lab.Copies(1_000_000, 1_010_499);
        const long total = 10_502;

        var passes = await lab.Drain(output);
        Assert.True(passes.Count > 1);
        Assert.All(passes.SkipLast(1), pass => Assert.True(pass.More));
        Assert.False(passes[^1].More);
        Assert.All(passes, pass => Assert.InRange(pass.Marked, 1, 10_000));
        Assert.Equal(total, passes.Sum(pass => pass.Marked));
        Assert.Equal(total, await lab.Scalar("select count(distinct native_id) from semantic_t109_seen"));
        Assert.Equal(1, passes.Sum(pass => pass.Jobs));

        await lab.Publish();
        Assert.Equal(1L, await lab.Scalar("select count(*) from findings"));
        Assert.Equal(1L, await lab.Scalar("select count(*) from notification_outbox"));
        Assert.Equal((0, 0L, false), await lab.Pass());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Long_events_above_the_byte_bound_are_all_processed(bool before754)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct, before754 ? 753 : null);
        var now = DateTimeOffset.UtcNow;
        await lab.Seed(1102, now.AddMinutes(-1));
        await lab.Seed(4688, now.AddMinutes(-2), "cmd.exe /c dir");
        // Cyrillic: 2 bytes in the database, 6 characters in canonical JSON.
        await lab.Copies(1_000_000, 1_000_799, 15_000);

        var passes = await lab.Drain(output);
        Assert.True(passes.Count > 2);
        Assert.Equal(802L, passes.Sum(pass => pass.Marked));
        Assert.Equal(1, passes.Sum(pass => pass.Jobs));
    }

    // The database caps the fields of one event at 32 KiB, so only the rule itself can be checked.
    [Fact]
    public void One_row_above_the_bound_is_still_taken() => Assert.True(DetectionPage.Admits(0, long.MaxValue));

    [Fact]
    public async Task A_cut_page_keeps_the_read_position_and_rollback_and_reapply_work()
    {
        var ct = TestContext.Current.CancellationToken;
        var migration = MigrationDirectory.Read().Single(m => m.Version == 754);
        await using var lab = await Lab.Start(ct, 753);
        var now = DateTimeOffset.UtcNow;
        await lab.Seed(4688, now.AddMinutes(-2), "cmd.exe /c dir");
        // The newest event has a far higher ID, so the position lands after all the old ones.
        await lab.Copies(1_500_000, 1_500_000, newer: true);
        await lab.Copies(1, 600, 15_000);
        // What the old version left: nothing marked and its position row.
        await lab.Sql("""
            insert into t109_read_position707
            select (method->'$origin')-'agent_id'-'log_source_id',0,now()-interval '10 minutes' from event_hot limit 1
            """);
        const string position = "select after_event_id::text||' '||full_read_at::text from t109_read_position707";
        object? old = await lab.Scalar(position);
        // Bodies, settings and grants of everything the migration touches.
        const string functions = """
            select string_agg(pg_get_functiondef(oid)||coalesce(proacl::text,''),'' order by proname)
            from pg_proc where proname in ('read_t109_native','short_t109_events337','short_ref_allowed337',
                'qw_signal_evidence_allowed_v228')
            """;
        // Without the speed-up the other cases add to old schemas.
        await lab.Sql("alter function public.short_ref_allowed337(jsonb,text,text) reset plan_cache_mode");
        object? installed = await lab.Scalar(functions);
        await lab.Apply(migration.Path);
        object? changed = await lab.Scalar(functions);
        await lab.Apply(Path.ChangeExtension(migration.Path, ".rollback.sql"));
        Assert.Equal(installed, await lab.Scalar(functions));
        await lab.Apply(migration.Path);
        Assert.Equal(changed, await lab.Scalar(functions));

        var first = await lab.Pass();
        Assert.True(first.More);
        Assert.Equal(old, await lab.Scalar(position));
        var passes = await lab.Drain(output);
        Assert.Equal(602L, first.Marked + passes.Sum(pass => pass.Marked));
        Assert.Equal(1_300_000L, await lab.Scalar("select after_event_id from t109_read_position707"));
    }

    // The size and mix of the laboratory backlog; run by hand. Times are of this computer.
    [Fact(Explicit = true)]
    public async Task Measure_a_laboratory_sized_backlog()
    {
        var ct = TestContext.Current.CancellationToken;
        // SLI_BACKLOG_SCRIPT runs a psql file, as testing does, on the schema before 754.
        string? script = Environment.GetEnvironmentVariable("SLI_BACKLOG_SCRIPT");
        await using var lab = await Lab.Start(ct, script is null ? null : 753);
        var at = DateTimeOffset.UtcNow.AddMinutes(-2);
        await lab.Seed(4688, at, "cmd.exe /c dir");
        await lab.Seed(5156, at, fields: new() { ["Direction"] = "%%14592", ["Protocol"] = "6", ["DestPort"] = "9389",
            ["Application"] = "Microsoft.ActiveDirectory.WebServices.exe", ["SourceAddress"] = "192.0.2.10", ["SourcePort"] = "51001" });
        await lab.Seed(4907, at, fields: new() { ["ObjectName"] = @"C:\Windows\Temp\a", ["ProcessName"] = @"C:\Windows\a.exe",
            ["SubjectUserName"] = "synthetic-user", ["SubjectUserSid"] = "S-1-5-18", ["OldSd"] = "S:AI", ["NewSd"] = "S:AI(AU;SA;FA;;;WD)" });
        // 40 % process starts, 40 % connections, 15 % directory reads, 5 % audit list changes.
        await lab.Mix(int.Parse(Environment.GetEnvironmentVariable("SLI_BACKLOG_EVENTS") ?? "12324"));

        if (script is not null)
        {
            await lab.Psql(script, output);
            return;
        }
        if (Environment.GetEnvironmentVariable("SLI_BACKLOG_CHECKS") == "1")
        {
            await lab.Checks(output);
            return;
        }
        if (int.TryParse(Environment.GetEnvironmentVariable("SLI_BACKLOG_EXPLAIN"), out int pending))
        {
            await lab.Explain(output, pending);
            return;
        }
        if (Environment.GetEnvironmentVariable("SLI_BACKLOG_PROFILE") == "1") await lab.Profile(output);
        if (Environment.GetEnvironmentVariable("SLI_BACKLOG_SQL") is { Length: > 0 } change) await lab.Sql(change);
        var passes = await lab.Drain(output);
        output.WriteLine(lab.Times());
    }

    [Fact]
    public async Task Rows_without_proof_ahead_of_a_real_event_do_not_hide_it()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct, null);
        var now = DateTimeOffset.UtcNow;
        await lab.Seed(1102, now.AddMinutes(-1));
        await lab.Seed(4688, now.AddMinutes(-2), "cmd.exe /c dir");
        // More than a page of older events of the same source that another agent claims.
        await lab.Copies(1, 10_500);
        await lab.Sql("""
            set session_replication_role='replica';
            update event_hot set method=jsonb_set(method,'{$origin,agent_id}','"99999999-9999-4999-8999-999999999999"')
                where event_id<=10500;
            set session_replication_role='origin';
            analyze event_hot;
            """);

        var pass = await lab.Pass();
        Assert.Equal((1, 2L, false), pass);
        await lab.Publish();
        Assert.Equal(1L, await lab.Scalar("select count(*) from findings"));
        Assert.Equal((0, 0L, false), await lab.Pass());
    }

    // One operation on the audit list whose events fall on both sides of a page boundary.
    [Fact]
    public async Task A_series_split_between_two_pages_alarms_once()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct, null);
        var at = DateTimeOffset.UtcNow.AddMinutes(-2);
        await lab.Seed(4907, at, fields: new() { ["ObjectName"] = @"C:\Data\a", ["ProcessName"] = @"C:\Windows\a.exe",
            ["SubjectUserName"] = "synthetic-user", ["SubjectUserSid"] = "S-1-5-18", ["OldSd"] = "S:AI", ["NewSd"] = "S:AI(AU;SA;FA;;;WD)" });
        // Five events of the series open the first page, long commands fill it, and the sixth
        // follows them two seconds later.
        await lab.Seed(4688, at, "cmd.exe /c dir");
        await lab.Copies(1, 200, 15_000);
        await lab.Sql("""
            set session_replication_role='replica';
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256)
            select 700000+g,time_created_utc-interval '2 seconds'-g*interval '1 millisecond',event_kind,domain_id,computer,method,outcome,fields,sha256(int8send(700000+g))
                from event_hot cross join generate_series(1,5) g where event_kind=4907;
            set session_replication_role='origin';
            analyze event_hot;
            """);

        var passes = await lab.Drain(output);
        Assert.True(passes.Count > 1);
        Assert.Equal(1, passes[^1].Jobs);
        Assert.Equal(207L, passes.Sum(pass => pass.Marked));
        await lab.Publish();
        Assert.Equal(1L, await lab.Scalar("select count(*) from findings"));
        Assert.Equal(1L, await lab.Scalar("select count(*) from notification_outbox"));
    }

    [Fact]
    public async Task The_producer_asks_for_the_next_pass_only_after_a_cut_page()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct, null);
        await lab.Seed(4688, DateTimeOffset.UtcNow.AddMinutes(-2), "cmd.exe /c dir");
        await lab.Copies(1, 200, 15_000);

        Assert.Equal(1, await lab.Produce());
        int cut = 0;
        while (await lab.Produce() == 1) Assert.True(++cut < 10);
        Assert.Equal(201L, await lab.Scalar("select count(*) from semantic_t109_seen"));
    }

    private sealed class Lab : IAsyncDisposable
    {
        private readonly SqlPostgresFixture fixture = new();
        private NpgsqlConnection owner = null!, worker = null!;
        private PasswordProducerRuntime runtime = null!;
        private CancellationToken ct;
        private int sequence, record = 1;

        internal static async Task<Lab> Start(CancellationToken ct, int? through)
        {
            var lab = new Lab { ct = ct };
            await lab.fixture.StartAsync(ct, throughVersion: through);
            lab.owner = await lab.fixture.Pg.OpenAsync(ct);
            // Older schemas plan the proof again for every row (seconds per hundred rows);
            // the server's own page cut is what these cases look at.
            if (through is not null)
                await lab.Sql("alter function public.short_ref_allowed337(jsonb,text,text) set plan_cache_mode='force_generic_plan'");
            await lab.Sql("""
                insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                values(gen_random_uuid(),1,1,'telegram',true)
                """);
            var agent = ShortEventAdmissionPostgresTests.Agent;
            await ShortEventAdmissionPostgresTests.RegisterDcAsync(lab.owner, agent, agent, 900001, 1,
                "dc.example.test", "Security", ct, "System", completePolicy: true);
            lab.runtime = PasswordProducerRuntime.Create(
                key => key == "ADLOG_SEMANTIC_WORKER_DSN" ? lab.fixture.Dsn("sli_semantic_login") : null,
                _ => throw new InvalidOperationException());
            lab.worker = await lab.runtime.OpenAsync(ct);
            return lab;
        }

        internal Task Sql(string sql) => PostCollectionPostgres.Sql(owner, sql, ct);
        internal Task Apply(string path) => fixture.Pg.ApplyFileAsync(path, null, ct);
        internal async Task<object?> Scalar(string sql)
        {
            await using var command = new NpgsqlCommand(sql, owner);
            return await command.ExecuteScalarAsync(ct);
        }

        private readonly Dictionary<string, (double Seconds, int Calls)> times = [];
        internal string Times() => string.Join(Environment.NewLine, times.OrderByDescending(pair => pair.Value.Seconds)
            .Select(pair => $"{pair.Key}: {pair.Value.Seconds:F1} s in {pair.Value.Calls} calls"));

        private sealed class Timed(DetectionSql sql, Dictionary<string, (double Seconds, int Calls)> times) : IDetectionSql
        {
            private async Task<T> Time<T>(string query, Func<Task<T>> run)
            {
                string key = query.Contains("read_t109_native", StringComparison.Ordinal)
                    ? query.Contains("@from", StringComparison.Ordinal) ? "rules: proof read" : "read: page"
                    : query.Contains("semantic_t109_seen(", StringComparison.Ordinal) ? "marking"
                    : "rules: " + new string(query.Trim().Take(60).ToArray()).ReplaceLineEndings(" ");
                var timer = Stopwatch.StartNew();
                var result = await run();
                var old = times.GetValueOrDefault(key);
                times[key] = (old.Seconds + timer.Elapsed.TotalSeconds, old.Calls + 1);
                return result;
            }
            public Task<List<JsonObject>> Rows(string query, CancellationToken ct, params (string, object?)[] args) =>
                Time(query, () => sql.Rows(query, ct, args));
            public Task<(List<JsonObject> Rows, bool Cut)> Page(string query, CancellationToken ct, params (string, object?)[] args) =>
                Time(query, () => sql.Page(query, ct, args));
            public Task Execute(string query, CancellationToken ct, params (string, object?)[] args) =>
                Time(query, async () => { await sql.Execute(query, ct, args); return true; });
        }

        internal Task Mix(int count) => Sql($"""
            begin;
            set local session_replication_role='replica';
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256)
            select g,h.time_created_utc-interval '1 second'-({count}-g)*interval '5 millisecond',
                case when g%20 between 16 and 18 then 4662 else h.event_kind end,h.domain_id,h.computer,h.method,h.outcome,
                -- A short 4662 cannot be seeded without a key or a password attribute; the reader needs only a name.
                case when g%20 between 16 and 18 then jsonb_build_object('ObjectName','synthetic-object') else h.fields end,sha256(int8send(g))
            from generate_series(1,{count}) g join (
                select distinct on (event_kind) * from event_hot where event_record_id is not null order by event_kind,event_id) h
              on h.event_kind=case when g%20<8 or g%20 between 16 and 18 then 4688 when g%20<16 then 5156 else 4907 end;
            commit;
            analyze event_hot;
            """);

        // The plan of every statement inside the reader, for a few pending rows, under the service login.
        internal async Task Explain(ITestOutputHelper output, int pending)
        {
            await using (var tx = await worker.BeginTransactionAsync(ct))
            {
                await new DetectionSql(worker, tx).Rows("select source from public.t109_detection_sources()", ct);
                await tx.CommitAsync(ct);
            }
            string scope = (string)(await Scalar("select ((method->'$origin')-'agent_id'-'log_source_id')::text from event_hot limit 1"))!;
            await using var db = await fixture.Pg.OpenAsync(ct);
            db.Notice += (_, e) => { if (e.Notice.MessageText.Length > 0) output.WriteLine(e.Notice.MessageText); };
            await using var seenTx = await db.BeginTransactionAsync(ct);
            await PostCollectionPostgres.Sql(db, $"""
                insert into semantic_t109_seen(source_key,native_id,scope_json,storage_kind)
                select repeat('a',64),event_id::text,'{scope}'::jsonb,'core_event' from event_hot order by time_created_utc,event_id offset {pending};
                analyze semantic_t109_seen;
                {Environment.GetEnvironmentVariable("SLI_BACKLOG_SQL")}
                load 'auto_explain';
                set local auto_explain.log_min_duration=0;
                set local auto_explain.log_nested_statements=on;
                set local auto_explain.log_analyze=on;
                set local auto_explain.log_level=notice;
                set session authorization sli_semantic_login;
                set local role adlog_semantic_worker
                """, ct);
            await using var read = new NpgsqlCommand($"select count(*) from read_t109_native('{scope}'::jsonb)", db, seenTx) { CommandTimeout = 0 };
            var timer = Stopwatch.StartNew();
            output.WriteLine($"rows {await read.ExecuteScalarAsync(ct)} in {timer.Elapsed.TotalSeconds:F2} s");
            await seenTx.RollbackAsync(ct);
        }

        internal async Task Psql(string script, ITestOutputHelper output)
        {
            await Sql("alter function public.short_ref_allowed337(jsonb,text,text) reset plan_cache_mode");
            await using (var tx = await worker.BeginTransactionAsync(ct))
            {
                await new DetectionSql(worker, tx).Rows("select source from public.t109_detection_sources()", ct);
                await tx.CommitAsync(ct);
            }
            var server = new NpgsqlConnectionStringBuilder(fixture.Pg.ConnectionString);
            var start = new ProcessStartInfo(@"D:\PostgreSQL\18\bin\psql.exe") { RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (string argument in new[] { "-X", "-h", server.Host!, "-p", server.Port.ToString(), "-U", server.Username!, "-d", server.Database!,
                "-v", "role=sli_semantic_login", "-v", "source=" + await Scalar("select method#>>'{$origin,source_instance_id}' from event_hot limit 1"),
                "-f", script })
                start.ArgumentList.Add(argument);
            start.Environment["PGPASSWORD"] = server.Password;
            start.Environment["PGCLIENTENCODING"] = "UTF8";
            using var process = Process.Start(start)!;
            var text = process.StandardOutput.ReadToEndAsync(ct);
            var errors = process.StandardError.ReadToEndAsync(ct);
            await process.WaitForExitAsync(ct);
            output.WriteLine(await text);
            output.WriteLine(await errors);
            Assert.Equal(0, process.ExitCode);
            Assert.Equal(0L, await Scalar("select count(*) from semantic_t109_seen"));
        }

        // Who calls the two checks in the installed schema, and what one call costs under each plan setting.
        internal async Task Checks(ITestOutputHelper output)
        {
            foreach (string name in new[] { "short_ref_allowed337", "qw_signal_evidence_allowed_v228" })
                output.WriteLine($"callers of {name}: " + await Scalar($"""
                    select string_agg(caller,', ' order by caller) from (
                        select oid::regprocedure::text||coalesce(' '||proconfig::text,'') as caller from pg_proc
                        where prosrc like '%{name}%' and proname<>'{name}'
                        union all select 'view '||viewname from pg_views where definition like '%{name}%'
                        union all select 'policy '||policyname||' on '||tablename from pg_policies
                            where coalesce(qual,'')||coalesce(with_check,'') like '%{name}%') c
                    """));
            output.WriteLine("event_hot partitions: " + await Scalar("select count(*) from pg_inherits where inhparent='event_hot'::regclass"));
            await using (var tx = await worker.BeginTransactionAsync(ct))
            {
                await new DetectionSql(worker, tx).Rows("select source from public.t109_detection_sources()", ct);
                await tx.CommitAsync(ct);
            }
            string scope = (string)(await Scalar("select ((method->'$origin')-'agent_id'-'log_source_id')::text from event_hot limit 1"))!;
            // In this throwaway database only, so the check can be timed by itself.
            await Sql("grant execute on function public.short_ref_allowed337(jsonb,text,text) to adlog_semantic_worker");
            var checks = new (string Name, string Restore, string Call)[]
            {
                ("short_ref_allowed337(jsonb,text,text)", "reset plan_cache_mode",
                    "public.short_ref_allowed337(s,item.event_id::text,encode(item.source_sha256,'hex'))"),
                ("qw_signal_evidence_allowed_v228(jsonb,boolean)", "set plan_cache_mode='force_custom_plan'",
                    "public.qw_signal_evidence_allowed_v228(jsonb_build_object('evidence_refs',jsonb_build_array(jsonb_build_object("
                    + "'storage_kind','core_event','native_id',item.event_id::text,'sha256',encode(item.source_sha256,'hex'),'scope',s))),true)")
            };
            foreach (var check in checks)
                foreach (string caller in new[] { "force_custom_plan", "auto" })
                    foreach (bool generic in new[] { false, true })
                    {
                        await Sql($"alter function public.{check.Name} {(generic ? "set plan_cache_mode='force_generic_plan'" : check.Restore)}");
                        await using var db = await fixture.Pg.OpenAsync(ct);
                        string notice = "";
                        db.Notice += (_, e) => notice = e.Notice.MessageText;
                        // The view is closed to the service role, so the rows are picked first.
                        await PostCollectionPostgres.Sql(db, "create temp table picked as select event_id,source_sha256 from event_hot order by event_id limit 11; grant select on picked to public", ct);
                        await PostCollectionPostgres.Sql(db, $"""
                            select set_config('sli.test_scope','{scope}',false);
                            set session authorization sli_semantic_login;
                            set role adlog_semantic_worker;
                            set plan_cache_mode='{caller}'
                            """, ct);
                        await using var timed = new NpgsqlCommand($$"""
                            do $do$
                            declare s jsonb := current_setting('sli.test_scope')::jsonb; item record; started timestamptz; allowed integer := 0; spent numeric := 0; first numeric; took numeric;
                            begin
                                for item in select * from picked loop
                                    started := clock_timestamp();
                                    if {{check.Call}} then allowed := allowed+1; end if;
                                    took := extract(epoch from clock_timestamp()-started)*1000;
                                    if first is null then first := took; else spent := spent+took; end if;
                                end loop;
                                raise notice 'first call % ms, then % ms per row, % of 11 allowed',round(first,1),round(spent/10,2),allowed;
                            end $do$
                            """, db) { CommandTimeout = 0 };
                        await timed.ExecuteNonQueryAsync(ct);
                        output.WriteLine($"{check.Name} caller={caller} generic={generic}: {notice}");
                        await Sql($"alter function public.{check.Name} {check.Restore}");
                    }
        }

        // Every nested statement above 200 ms, with its trigger or caller.
        internal async Task Profile(ITestOutputHelper output)
        {
            await Sql("""
                alter role sli_semantic_login set session_preload_libraries='auto_explain';
                alter role sli_semantic_login set auto_explain.log_min_duration=200;
                alter role sli_semantic_login set auto_explain.log_nested_statements=on;
                alter role sli_semantic_login set auto_explain.log_analyze=on;
                alter role sli_semantic_login set auto_explain.log_triggers=on;
                alter role sli_semantic_login set auto_explain.log_level=notice
                """);
            await worker.DisposeAsync();
            worker = await runtime.OpenAsync(ct);
            worker.Notice += (_, e) => output.WriteLine(e.Notice.MessageText);
        }

        internal async Task Seed(int kind, DateTimeOffset at, string? command = null, Dictionary<string, string>? fields = null)
        {
            var agent = ShortEventAdmissionPostgresTests.Agent;
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture,
                await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [kind], registered: (agent, agent, 900001, 1),
                    occurredAt: at, packetId: Guid.NewGuid(), sequence: ++sequence, firstRecordId: record++,
                    nativeFields: command is null ? fields : new Dictionary<string, string> { ["CommandLine"] = command }), ct);
        }

        // Harmless copies of the seeded process start with the IDs first..last, older than it
        // unless asked otherwise; length makes each one a long Cyrillic command.
        internal Task Copies(long first, long last, int length = 0, bool newer = false) => Sql($"""
            begin;
            set local session_replication_role='replica';
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256)
            select g,h.time_created_utc{(newer ? "+interval '1 second'" : "-interval '1 second'-g%10000*interval '1 microsecond'")},
                h.event_kind,h.domain_id,h.computer,h.method,h.outcome,
                {(length == 0 ? "h.fields" : $"h.fields||jsonb_build_object('CommandLine',repeat('ж',{length}))")},sha256(int8send(g))
            from (select * from event_hot where event_kind=4688 and event_record_id is not null limit 1) h
                cross join generate_series({first}::bigint,{last}) g;
            commit;
            analyze event_hot;
            """);

        internal async Task<(int Jobs, long Marked, bool More)> Pass()
        {
            const string seen = "select count(*) from semantic_t109_seen";
            long earlier = (long)(await Scalar(seen))!;
            bool more = false;
            int jobs = 0;
            await using (var tx = await worker.BeginTransactionAsync(ct))
            {
                IDetectionSql sql = new Timed(new DetectionSql(worker, tx), times);
                foreach (var row in await sql.Rows("select source from public.t109_detection_sources()", ct))
                    jobs += await DetectionProducer.RunPrecursors(sql, row["source"]!.AsObject(), DateTimeOffset.UtcNow, ct, () => more = true);
                await tx.CommitAsync(ct);
            }
            return (jobs, (long)(await Scalar(seen))! - earlier, more);
        }

        // The whole producer pass, as the service runs it; returns how often it asked for more.
        internal async Task<int> Produce()
        {
            int asked = 0;
            var producer = new DetectionProducer(new(), new()) { MoreWork = () => asked++ };
            var batch = await producer.RunOnceAsync(worker, ct, discovered: null, refreshImport: false, live: true);
            Assert.Equal(0, batch.Failed);
            return asked;
        }

        internal async Task<List<(int Jobs, long Marked, bool More)>> Drain(ITestOutputHelper output, int limit = 100)
        {
            var passes = new List<(int Jobs, long Marked, bool More)>();
            while (passes.Count < limit)
            {
                var timer = Stopwatch.StartNew();
                var pass = await Pass();
                if (pass.Marked == 0) return passes;
                output.WriteLine($"pass {passes.Count + 1}: {pass.Marked} events, {timer.Elapsed.TotalSeconds:F1} s, more={pass.More}");
                passes.Add(pass);
            }
            Assert.True(limit < 100 || passes.Count < 100);
            return passes;
        }

        internal async Task Publish()
        {
            var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(_ => null), SemanticRuntimeSettings.FindingsMode, 32);
            while (true)
            {
                var result = await production.ProcessRisk(worker, ct);
                Assert.Equal(0L, result.Number("failed"));
                if (result.Number("completed") == 0) return;
            }
        }

        public async ValueTask DisposeAsync()
        {
            await worker.DisposeAsync();
            await runtime.DisposeAsync();
            await owner.DisposeAsync();
            await fixture.DisposeAsync();
        }
    }
}
