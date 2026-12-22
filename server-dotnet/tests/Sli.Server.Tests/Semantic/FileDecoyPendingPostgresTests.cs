using System.Diagnostics;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed class FileDecoyPendingPostgresTests(ITestOutputHelper output)
{
    [Fact]
    public async Task Pending_pass_skips_history_and_preserves_native_evidence_and_context()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 710);
        await using var db = await fixture.Pg.OpenAsync(ct);
        var path = MigrationDirectory.Read(711).Single(m => m.Version == 711).Path;
        Task Sql(string sql) => PostCollectionPostgres.Sql(db, sql, ct);
        async Task<string> Scalar(string sql)
        {
            await using var cmd = new NpgsqlCommand(sql, db) { CommandTimeout = 0 };
            return (string)(await cmd.ExecuteScalarAsync(ct))!;
        }

        async Task Refused()
        {
            var error = await Assert.ThrowsAsync<PostgresException>(() => Sql(File.ReadAllText(path)));
            Assert.Equal("55000", error.SqlState);
            Assert.Equal("file_decoy_pending711_preflight", error.MessageText);
            await Sql("rollback");
        }

        await Sql("begin; delete from schema_migrations where version=710");
        await Refused();
        const string metadata = """
            select jsonb_build_array(proowner,proacl,prosecdef,provolatile,proconfig)::text
            from pg_proc where oid='public.read_file_decoy_observations(jsonb,uuid,text,text)'::regprocedure
            """;
        const string definition = "select pg_get_functiondef('public.read_file_decoy_observations(jsonb,uuid,text,text)'::regprocedure)";
        var original = await Scalar(definition);
        var grants = await Scalar(metadata);
        await Sql("""
            insert into sli_agents(id,host_id,key_fingerprint,assigned_modules)
            values(md5('711-agent')::uuid,md5('711-host')::uuid,repeat('e',64),'[]');
            insert into sli_plugin_file_audit.policy_revisions(agent_id,source_instance_id,revision,authored_at,actor_kind,actor_id,policy,policy_sha256)
            values(md5('711-agent')::uuid,'files',1,now(),'session',1,'{"source_kind":"server"}',repeat('e',64));
            insert into finding_evidence_source_bindings(principal_oid,principal_name,installation_id,plugin_id,
                source_instance_id,source_generation,collection_scope_id,storage_kind,agent_id)
            select 'sli_semantic_login'::regrole,'sli_semantic_login',installation_id,'sli.file-audit',
                'files','current',root,'file_audit_observation',md5('711-agent')::uuid
            from semantic_default_installation cross join unnest(array['first','second']) root;
            create temporary table inputs(n int, event int, root text, seconds int, handle int);
            insert into inputs select n,4663,case when n<=20000 then 'first' else 'second' end,
                case when n<=20000 then n else n+50000 end,null
                from generate_series(1,25000) n;
            set track_functions='all';
            """);
        const string load = """
            insert into sli_plugin_file_audit.observations(evidence_key,agent_id,source_instance_id,collection_scope_id,
                channel,provider,generation,record_id,event_id,event_version,observed_at,policy_revision,core_evidence_ref,payload_sha256,normalized)
            select lpad(n::text,64,'0'),md5('711-agent')::uuid,'files',root,'Security','Microsoft-Windows-Security-Auditing',
                'current',n,event,1,'2026-01-01'::timestamptz+seconds*interval '1 second',1,'synthetic',repeat('e',64),
                jsonb_build_object('record_id',n,'event_id',event,'evidence_key',lpad(n::text,64,'0'),'payload_sha256',repeat('e',64),
                    'path',case when event<>4660 then 'test.txt' end,
                    'scopes',case when event=4660 then '[]'::jsonb else jsonb_build_array(jsonb_build_object('collection_scope_id',root)) end,
                    'facts',jsonb_build_object('outcome','success','handle_id',handle,'subject_user_sid',
                        'S-1-5-21-100000001-200000002-300000003-1001','logon_id_numeric',1,'server_process_id',2))
            from inputs;
            truncate inputs;
            analyze sli_plugin_file_audit.observations;
            """;
        await Sql(load);
        await Sql("""
            insert into semantic_file_decoy_checks(checkpoint_key,observation_key,scope_json,result_code)
            select repeat('a',64),evidence_key,'{}','no_match' from sli_plugin_file_audit.observations where record_id<=20000;
            analyze semantic_file_decoy_checks;
            """);
        await Sql("vacuum analyze sli_plugin_file_audit.observations");
        string scope = await Scalar("""
            select jsonb_build_object('installation_id',installation_id,'plugin_id',plugin_id,'source_instance_id',source_instance_id,
                'source_generation',source_generation,'collection_scope_id',collection_scope_id)::text
            from finding_evidence_source_bindings where plugin_id='sli.file-audit' and collection_scope_id='first'
            """);
        async Task<(string Rows, long Calls)> Read(string name, int? native = null, bool second = false)
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            const string calls = """
                select coalesce(sum(calls),0)::text from pg_stat_xact_user_functions
                where funcid='public.file_decoy_evidence_in_root(uuid,text,text,text,text)'::regprocedure
                """;
            var start = long.Parse(await Scalar(calls));
            await Sql("set session authorization sli_semantic_login; set role adlog_semantic_worker");
            await using var cmd = new NpgsqlCommand("""
                select coalesce(jsonb_agg(to_jsonb(r)),'[]')::text from public.read_file_decoy_observations(
                    @scope::jsonb,md5('711-agent')::uuid,repeat('a',64),lpad(@native::text,64,'0')) r
                """, db, tx) { CommandTimeout = 0 };
            cmd.Parameters.AddWithValue("scope", second ? scope.Replace("first", "second", StringComparison.Ordinal) : scope);
            cmd.Parameters.AddWithValue("native", NpgsqlTypes.NpgsqlDbType.Integer, (object?)native ?? DBNull.Value);
            var watch = Stopwatch.StartNew();
            var rows = (string)(await cmd.ExecuteScalarAsync(ct))!;
            watch.Stop();
            await Sql("reset role; reset session authorization");
            var count = long.Parse(await Scalar(calls)) - start;
            output.WriteLine($"{name}: {watch.Elapsed.TotalMilliseconds:F2} ms, {count} root calls");
            await tx.RollbackAsync(ct);
            return (rows, count);
        }

        var before = await Read("710 idle");
        Assert.Equal("[]", before.Rows);
        await fixture.Pg.ApplyFileAsync(path, null, ct);
        await Refused();
        Assert.Equal(grants, await Scalar(metadata));
        var after = await Read("711 idle");
        Assert.Equal(before.Rows, after.Rows);
        Assert.Equal(0, after.Calls);
        var direct = await Read("checked", 1);
        Assert.Equal(1, JsonNode.Parse(direct.Rows)![0]!["observation"]!["record_id"]!.GetValue<int>());
        await Sql("""
            insert into inputs values(25001,4663,'first',-1,null),(25002,4663,'first',30000,null);
            """);
        await Sql(load);
        var pair = await Read("late and new");
        static int[] Records(string rows) => JsonNode.Parse(rows)!.AsArray()
            .Select(r => r!["observation"]!["record_id"]!.GetValue<int>()).ToArray();
        Assert.Equal(new[] { 25001, 25002 }, Records(pair.Rows));
        await Sql("""
            insert into semantic_file_decoy_checks(checkpoint_key,observation_key,scope_json,result_code)
            select repeat('a',64),evidence_key,'{}','no_match' from sli_plugin_file_audit.observations where record_id in (25001,25002);
            -- Unique handles have no prior context, but all 200 pass the cheap deletion filter.
            insert into inputs select n,4660,'first',n,n from generate_series(25003,25202) n;
            insert into inputs values(25203,4656,'first',31000,7),(25204,4660,'first',31001,7);
            insert into decoy_label_versions(id,revision,kind,identity,owner,reason,active,active_from,actor_type,
                actor_id,readiness,plugin_id,source_instance_id,device_id,collection_scope_id)
            values(md5('711-label')::uuid,1,'file',jsonb_build_object('agent_id',md5('711-agent')::uuid,
                'source_instance_id','files','collection_scope_id','first','path','test.txt'),'test','test',true,
                '2025-01-01','session',1,'{"state":"ready"}','sli.file-audit','files',md5('711-agent')::uuid::text,'first');
            """);
        await Sql(load);
        var mixed = await Read("711 mixed");
        Assert.Equal(new[] { 25203, 25204 }, Records(mixed.Rows));
        var deletion = JsonNode.Parse(mixed.Rows)![1]!;
        Assert.Equal(25203, deletion["contexts"]![0]!["record_id"]!.GetValue<int>());
        Assert.Single(deletion["labels"]!.AsArray());
        Assert.Equal("[]", (await Read("other root", 25204, true)).Rows);
        // The deletion precedes every second-root record and would appear on the first page.
        var other = Records((await Read("other root pass", second: true)).Rows);
        Assert.Equal(Enumerable.Range(20001, 128), other);
        var labeled = await Read("711 checked with label", 1);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(path, ".rollback.sql"), null, ct);
        Assert.Equal(original, await Scalar(definition));
        Assert.Equal(grants, await Scalar(metadata));
        Assert.Equal(mixed.Rows, (await Read("710 mixed")).Rows);
        Assert.Equal(labeled.Rows, (await Read("710 checked", 1)).Rows);
    }
}

