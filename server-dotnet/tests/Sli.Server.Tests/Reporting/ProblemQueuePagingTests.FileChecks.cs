using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Problems;
using Sli.Server.Reporting.V2;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Reporting;

public sealed partial class ProblemQueuePagingTests
{
    [Fact]
    public async Task FileChecksCountPublishedEpisodesOnceAndRetainTheCursorWhenItsRowCloses()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        var migrations = MigrationDirectory.Read();
        await fixture.StartAsync(ct, throughVersion: migrations.Last(m => m.Version < 722).Version);
        await fixture.Pg.ApplyMigrationsAsync([migrations.Single(m => m.Version == 722).Path], ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await SeedPopulation(db, ct);
        await PostCollectionPostgres.Sql(db, """
            -- 150 write twice, 151 delete, 152 both. The other episodes are not attributable.
            create temporary table episodes as
            select n, lpad(n::text,64,'0') as episode, repeat('b',64) as checkpoint, repeat('c',64) as entity,
                '{"source_instance_id":"source","collection_scope_id":"root"}'::jsonb as scope
            from generate_series(150,213) n where n<=160 or n>=210;
            update findings f set rule_code='semantic.qw.file-ransom',target='object-'||n,
                last_seen_utc=case when n=160 then (now()-interval '2 days')::text else now()::text end
                from episodes where f.id=n;
            insert into semantic_suppressions(semantic_type,domain_id,scope_kind,scope_value,reason,expires_at,created_by)
                select 'semantic.qw.file-ransom',domain_id,scope_kind,scope_value,reason,expires_at,created_by
                from semantic_suppressions where semantic_type='synthetic-rule' and scope_kind='subject_sid';
            update semantic_security_scenarios s set scenario_kind='qw.file-ransom',
                strict_keys_json=jsonb_build_object('episode',episode,'entity',case when n=159 then repeat('d',64) else entity end)
                from episodes where s.scenario_id=md5('scenario-'||n)::uuid;
            insert into semantic_file_ransom_episodes
                select episode,checkpoint,scope,entity,now(),now(),false from episodes;
            create temporary table results as
                select *, lpad((n*10+i)::text,64,'0') as result_id,
                    case when n=151 or (n=152 and i=2) then 'file-audit.mass-delete' else 'file-audit.mass-write' end as code
                from episodes cross join generate_series(1,2) i where i=1 or n in (150,152);
            insert into sli_plugin_file_audit.rule_results
                (result_id,finding_id,agent_id,source_instance_id,collection_scope_id,rule_code,rule_version,conclusion_state,observed_at,result,result_sha256)
                select result_id,n,md5('agent')::uuid,'source','root',code,1,'observed',now(),'{}',repeat('a',64) from results;
            insert into semantic_file_ransom_members(checkpoint_key,result_id,episode_key,scope_json,evaluation_mode,exclusion_json)
                select checkpoint,result_id,case when n<>156 then episode end,
                    case when n=158 then scope || '{"other":true}'::jsonb else scope end,
                    case n when 153 then 'test' when 154 then 'shadow' when 155 then null else 'enabled' end,
                    case when n=156 then jsonb_build_object('subject_sid','S-1-5-21-100000001-200000002-300000003-1101',
                        'collection_scope_id','root','reason','exception','approved_by','operator','active_from',now(),'active_to',now()+interval '1 day') end
                from results where n<>157;
            """, ct);
        await using var app = await fixture.Pg.OpenAsync(ct, "adlog_user");
        await using var permission = new NpgsqlCommand("""
            select not has_table_privilege(current_user,'public.semantic_file_ransom_members','select')
                and not file_ransom_check722(150,array[2]::bigint[],'write')
                and file_ransom_check722(150,array[1]::bigint[],'write')
            """, app);
        Assert.True((bool)(await permission.ExecuteScalarAsync(ct))!);
        var reader = new SecurityProblemsReader(new ProblemRepository(new ReaderConnections(fixture), TimeProvider.System), new NoEvidence());
        var now = DateTimeOffset.UtcNow;
        var context = Context(new() { ["queue_view"] = "open", ["rule_code"] = "semantic.qw.file-ransom",
            ["time_from"] = now.AddDays(-1).ToString("O"), ["time_to"] = now.AddMinutes(1).ToString("O") }) with { DomainIds = [1] };
        foreach (var check in new[] { "write", "delete" })
        {
            context.Params["file_check"] = check;
            long[] expected = check == "write" ? [150, 152] : [151, 152];
            foreach (var fold in new[] { "false", "true" })
            {
                context.Params["fold"] = fold;
                var page = await reader.QueryAsync(context, ct);
                Assert.Equal(expected, Ids(page).Order());
                Assert.Equal(2L, page["filtered_count"]!.GetValue<long>());
                // The current reader uses stored rows. Exercise both fallback populations with the same grants.
                var query = SecurityProblemsReader.Input(context) with { QueueList = true };
                foreach (bool projected in new[] { false, true })
                {
                    var sql = ProblemRepository.FindingsQueries(query, useQueueRead: projected, usePasswordProjection: query.GroupQueue);
                    var args = sql.Arguments.Where(pair => pair.Key != "cohort_zone")
                        .Select(pair => (pair.Key, pair.Value!)).ToArray();
                    var rows = await Rows(app, $"select id from ({sql.Page}) page", args);
                    Assert.Equal(expected, rows.Select(row => row["id"]!.GetValue<long>()).Order());
                }
            }
        }
        // Unattributed episodes remain visible to ordinary rule consumers.
        context.Params.Remove("file_check");
        Assert.Contains(157L, Ids(await reader.QueryAsync(context, ct)));
        await PostCollectionPostgres.Sql(db, "update findings set status='closed' where id between 153 and 160", ct);
        Assert.Equal(new long[] { 150, 151, 152 }, Ids(await reader.QueryAsync(context, ct)).Order());
        context.Params["file_check"] = "write";
        var one = context with { Paging = context.Paging with { Limit = 1 } };
        var first = await reader.QueryAsync(one, ct);
        Assert.Equal(2L, first["filtered_count"]!.GetValue<long>());
        var closed = Assert.Single(Ids(first));
        await PostCollectionPostgres.Sql(db, $"update findings set status='closed' where id={closed}", ct);
        var current = await reader.QueryAsync(context, ct);
        Assert.Equal(closed == 152 ? 150L : 152L, Assert.Single(Ids(current)));
        var next = await reader.QueryAsync(one with { Paging = one.Paging with { Cursor = first["next_cursor"]!.ToString() } }, ct);
        Assert.Equal(Ids(current), Ids(next));
        Assert.Equal(1L, next["filtered_count"]!.GetValue<long>());
    }

    [Fact]
    public async Task FileCheckFiltersTwentyThousandOpenEpisodesAtOneCheckpoint()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        var migrations = MigrationDirectory.Read();
        await fixture.StartAsync(ct, throughVersion: migrations.Last(m => m.Version < 722).Version);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await SeedPopulation(db, ct);
        for (int first = 215; first <= 20214; first += 1000)
        {
            await SeedFindings(db, ct, first, first + 999);
            await PostCollectionPostgres.Sql(db, $$"""
                update findings set rule_code='semantic.qw.file-ransom',target='object-'||id
                where id between {{first}} and {{first + 999}};
                """, ct);
        }
        await PostCollectionPostgres.Sql(db, """
            create temporary table episodes as
            select n,lpad(n::text,64,'0') as episode,repeat('b',64) as checkpoint,repeat('c',64) as entity,
                '{"source_instance_id":"source","collection_scope_id":"root"}'::jsonb as scope
            from generate_series(215,20214) n;
            update semantic_security_scenarios s set scenario_kind='qw.file-ransom',
                strict_keys_json=jsonb_build_object('episode',episode,'entity',entity)
                from episodes where s.scenario_id=md5('scenario-'||n)::uuid;
            insert into semantic_file_ransom_episodes
                select episode,checkpoint,scope,entity,now(),now(),false from episodes;
            insert into sli_plugin_file_audit.rule_results
                (result_id,finding_id,agent_id,source_instance_id,collection_scope_id,rule_code,rule_version,conclusion_state,observed_at,result,result_sha256)
                select episode,n,md5('agent')::uuid,'source','root',
                    case when n%2=0 then 'file-audit.mass-write' else 'file-audit.mass-delete' end,
                    1,'observed',now(),'{}',repeat('a',64) from episodes;
            insert into semantic_file_ransom_members(checkpoint_key,result_id,episode_key,scope_json,evaluation_mode)
                select checkpoint,episode,episode,scope,'enabled' from episodes;
            analyze semantic_file_ransom_members;
            analyze semantic_file_ransom_episodes;
            analyze semantic_security_scenarios;
            analyze semantic_finding_publications;
            analyze sli_plugin_file_audit.rule_results;
            analyze findings;
            """, ct);
        async Task<string> Explain(NpgsqlConnection connection, string sql)
        {
            await using var command = new NpgsqlCommand("explain (analyze, buffers) " + sql, connection);
            await using var rows = await command.ExecuteReaderAsync(ct);
            var plan = new List<string>();
            while (await rows.ReadAsync(ct)) plan.Add(rows.GetString(0));
            var text = string.Join(Environment.NewLine, plan);
            TestContext.Current.TestOutputHelper!.WriteLine(text);
            return text;
        }
        // The security definer function hides its inner scan from the outer plan.
        const string member = """
            select result_id from semantic_file_ransom_members
            where episode_key=lpad('20214',64,'0') and checkpoint_key=repeat('b',64)
                and evaluation_mode='enabled' and exclusion_json is null
            """;
        await Explain(db, member);
        await fixture.Pg.ApplyMigrationsAsync([migrations.Single(m => m.Version == 722).Path], ct);
        var lookup = await Explain(db, member);
        Assert.DoesNotContain("Seq Scan", lookup);
        await using var app = await fixture.Pg.OpenAsync(ct, "adlog_user");
        const string count = """
            select count(*) from findings_active findings where findings.status='new'
                and findings.rule_code='semantic.qw.file-ransom'
                and public.file_ransom_check722(findings.id,array[1]::bigint[],'write')
            """;
        await Explain(app, count);
        await using var read = new NpgsqlCommand(count, app);
        Assert.Equal(10000L, await read.ExecuteScalarAsync(ct));
    }
}
