using System.Diagnostics;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Semantic;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed partial class SigmaProcessLivePostgresTests
{
    [Fact(Explicit = true)]
    public async Task Sigma_inbox_plans_and_drain_under_continuous_input()
    {
        var ct = TestContext.Current.CancellationToken;
        var migrations = MigrationDirectory.Read();
        await using var f = await ProcessFixture.OpenAsync(ct, migrations.Last(m => m.Version < 689).Version);
        await f.AddAsync(10, "ordinary", @"C:\Windows\System32\notepad.exe", "notepad.exe");
        async Task Sql(string sql)
        {
            await using var command = new NpgsqlCommand(sql, f.Owner) { CommandTimeout = 0 };
            await command.ExecuteNonQueryAsync(ct);
        }

        // Keep only the two lookup indexes in this disposable volume fixture.
        // Copy an admitted non-match including its original representation.
        await Sql("""
            set role adlog_storage_owner;
            do $$
            declare inputs text := pg_get_viewdef('public.password_threshold_inputs555'::regclass);
            begin
                alter table public.event_hot rename to fixture_source;
                create table public.event_hot (like public.fixture_source) partition by range(time_created_utc);
                -- Rebind the unchanged admission view to the volume table.
                execute 'create or replace view public.password_threshold_inputs555 as ' || inputs;
                for d in 0..16 loop
                    execute format('create unlogged table public.sigma_day%s partition of public.event_hot for values from (%L) to (%L)',
                        d,current_date-d,current_date-d+1);
                end loop;
            end $$;
            create unique index on public.event_hot(time_created_utc,event_id);
            create index on public.event_hot(event_id);
            reset role;
            truncate public.sigma_live_inbox433;
            create function pg_temp.arrive(first_id bigint,n integer) returns void language sql as $$
                with added as (
                    insert into public.event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256,event_record_id)
                    select g,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256,event_record_id
                    from public.fixture_source cross join generate_series(first_id,first_id+n-1) g where event_id=900010
                    returning event_id,time_created_utc
                ) insert into public.sigma_live_inbox433(event_id,occurred_at) select * from added;
                insert into public.event_source_representations_v2
                select g,normalized_hash,2,canonical_hash,representation,representation_sha256
                from public.event_source_representations_v2 cross join generate_series(first_id,first_id+n-1) g where event_id=900010;
            $$;
            select pg_temp.arrive(7000000,37394);
            create function pg_temp.history(n integer) returns void language sql as $$
                insert into public.event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256)
                select g,current_date-1-((g-1)/400000)+((g-1)%400000)*interval '1 ms',1,1,'other.example.test',
                    '{}','{}','{}',sha256(int4send(g)) from generate_series(1,n) g;
            $$;
            select pg_temp.history(50000);
            analyze public.event_hot;
            analyze public.sigma_live_inbox433;
            analyze public.event_source_representations_v2;
            set track_functions='all';
            """);

        async Task Measure(string label, bool bounded)
        {
            // Let nested admission queries reuse plans in the normal run.
            foreach (string mode in new[] { "auto", "force_generic_plan" })
            {
                await using var tx = await f.Owner.BeginTransactionAsync(ct);
                await using var count = new NpgsqlCommand("""
                    select coalesce(sum(calls),0)::bigint from pg_stat_xact_user_functions
                    where funcid='public.short_ref_allowed337(jsonb,text,text)'::regprocedure
                    """, f.Owner, tx);
                long start = (long)(await count.ExecuteScalarAsync(ct))!;
                await Sql($"set local plan_cache_mode={mode}; set local session authorization sli_semantic_login; set local role adlog_semantic_worker");
                string args = bounded ? "64,true" : "64";
                await using var explain = new NpgsqlCommand(
                    $"explain (analyze,buffers,format json) select * from public.read_admitted_sigma_events({args})",
                    f.Owner, tx) { CommandTimeout = 0 };
                var plan = JsonNode.Parse((string)(await explain.ExecuteScalarAsync(ct))!)![0]!;
                var root = plan["Plan"]!;
                await Sql("reset role; reset session authorization");
                long calls = (long)(await count.ExecuteScalarAsync(ct))! - start;
                output.WriteLine($"{label} {mode}: {plan["Execution Time"]} ms, calls {calls}, hit/read {root["Shared Hit Blocks"]}/{root["Shared Read Blocks"]}, temp read/write {root["Temp Read Blocks"]}/{root["Temp Written Blocks"]}");
                Assert.Equal(64, root["Actual Rows"]!.GetValue<double>());
                if (bounded) Assert.Equal(64, calls);
                await tx.RollbackAsync(ct);
            }
        }

        await Measure("87394 before", false);
        await f.Database.Pg.ApplyFileAsync(migrations.Single(m => m.Version == 689).Path, null, ct);
        await Measure("87394 after", true);
        await Sql("""
            truncate public.sigma_day1;
            select pg_temp.history(5962606);
            analyze public.event_hot;
            """);
        await Measure("6000000 after", true);
        var clock = Stopwatch.StartNew();
        for (int page = 0; page < 32; page++)
        {
            await Sql($"select pg_temp.arrive({8000000 + page * 16},16)");
            var result = await SemanticProduction.ProcessSigma(f.Worker, ct);
            Assert.Equal(64, result.Number("events"));
            Assert.Equal(0, result.Number("rejected"));
            Assert.Equal(0, result.Number("jobs"));
        }
        clock.Stop();
        Assert.Equal(37394 - 32 * 48, (await f.RowsAsync("select count(*) as n from sigma_live_inbox433")).Single().Number("n"));
        output.WriteLine($"2048 consumed, 512 added in {clock.Elapsed.TotalSeconds:F3} s, net {1536 / clock.Elapsed.TotalSeconds:F1}/s");
    }
}
