using Npgsql;
using Xunit;

namespace Sli.Server.Tests;

public class FileAuditAclServerName709Tests
{
    [Fact]
    public async Task Upgrade_and_rollback_restore_proofs()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 708);
        await using var db = await fixture.Pg.OpenAsync(ct);
        async Task<object?> Scalar(string sql)
        {
            await using var query = new NpgsqlCommand(sql, db);
            return await query.ExecuteScalarAsync(ct);
        }
        const string proofs = """
            from pg_proc where oid in ('public.file_audit_snapshot_provenance_v264(uuid,uuid)'::regprocedure,
              'public.file_acl_native_verdict_v265(jsonb,text,text)'::regprocedure,
              'public.file_acl_link_binding_v265(bigint,uuid,text,text,text,text,text)'::regprocedure)
            """;
        const string authority = "select jsonb_agg(jsonb_build_array(proowner,proacl,prosecdef,proconfig) order by oid)::text " + proofs;
        const string definitions = "select jsonb_agg(pg_get_functiondef(oid) order by oid)::text " + proofs;
        var before = await Scalar(definitions);
        var grants = await Scalar(authority);
        var path = Path.Combine(SqlPostgresFixture.Repository(), "config/postgres_migrations/709_file_audit_acl_server_name.sql");
        await fixture.Pg.ApplyFileAsync(path, null, ct);
        Assert.Equal(grants, await Scalar(authority));
        Assert.True((bool)(await Scalar("""
            select proowner='adlog_storage_owner'::regrole and prosecdef and provolatile='s'
              and not exists(select from aclexplode(proacl) where grantee<>proowner)
              and not has_function_privilege('adlog_user',oid,'execute')
            from pg_proc where oid='public.file_audit_server_domain_709(uuid,text)'::regprocedure
            """))!);

        const string lookup = "select public.file_audit_server_domain_709(md5('agent709')::uuid,null)";
        await Agents.PostCollectionPostgres.Sql(db, """
            insert into sli_agents(id,host_id,key_fingerprint,registration_host_name)
            values(md5('agent709')::uuid,md5('host709')::uuid,repeat('a',64),'FILES.example.test');
            """, ct);
        Assert.Equal(DBNull.Value, await Scalar(lookup));
        await Agents.PostCollectionPostgres.Sql(db, """
            insert into servers(domain_id,hostname,fqdn,role,is_active)
            values(1,'files','files.example.test','file_server',false)
            """, ct);
        Assert.Equal(DBNull.Value, await Scalar(lookup));
        await Agents.PostCollectionPostgres.Sql(db, "update servers set is_active=true where hostname='files'", ct);
        Assert.Equal(1L, await Scalar(lookup));
        Assert.Equal(1L, await Scalar("select public.file_audit_server_domain_709(md5('agent709')::uuid,'files')"));
        Assert.Equal(DBNull.Value, await Scalar("select public.file_audit_server_domain_709(md5('agent709')::uuid,'FILES')"));
        Assert.Equal(DBNull.Value, await Scalar("select public.file_audit_server_domain_709(md5('agent709')::uuid,'other')"));
        await Agents.PostCollectionPostgres.Sql(db, """
            insert into servers(domain_id,hostname,fqdn,role)
            values(1,'other','FILES.example.test','file_server')
            """, ct);
        Assert.Equal(DBNull.Value, await Scalar(lookup));
        await Agents.PostCollectionPostgres.Sql(db, """
            update sli_agents set registration_host_name=null where id=md5('agent709')::uuid;
            insert into sli_agent_module_bindings(agent_id,module_id,source_instance_id,source_name,channel,module_version,policy_revision)
            values(md5('agent709')::uuid,'sli.windows.ad-dc',md5('host709')::uuid::text,'FILES','Security','1.0.0','1')
            """, ct);
        Assert.Equal(1L, await Scalar(lookup));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(path, ".rollback.sql"), null, ct);
        Assert.Equal(before, await Scalar(definitions));
        Assert.Equal(grants, await Scalar(authority));
        Assert.Equal(DBNull.Value, await Scalar("select to_regprocedure('public.file_audit_server_domain_709(uuid,text)')::text"));
        Assert.Equal(708, await Scalar("select max(version)::int from schema_migrations"));
    }
}
