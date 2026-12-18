using Npgsql;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class FailedLogonPartitionOwnerTests
{
    [Fact]
    public async Task Current_day_counts_survive_index_upgrade_and_new_partitions_belong_to_storage()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.InstallAsync(ct, throughVersion: 543);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            select public.create_failed_logon_partitions535(current_date);
            insert into public.failed_logon_counts(hour,domain_id,server_id,computer,event_kind,source,
                attempts,first_at,last_at,samples)
            values(date_trunc('hour',now()),1,1,'dc.example.test',4625,'192.0.2.1',17,now(),now(),'[]');
            """, ct);
        await using var check = new NpgsqlCommand("""
            select c.relowner=current_user::regrole from public.failed_logon_counts f
            join pg_class c on c.oid=f.tableoid where f.attempts=17
            """, db);
        Assert.Equal(true, await check.ExecuteScalarAsync(ct));

        var migrations = MigrationDirectory.Read(544);
        await fixture.Pg.ApplyMigrationsAsync(migrations.Where(m => m.Version < 651).Select(m => m.Path), ct);
        check.CommandText = """
            select c.relowner='adlog_storage_owner'::regrole and i.indisvalid
            from public.failed_logon_counts f join pg_class c on c.oid=f.tableoid
            join pg_index i on i.indrelid=c.oid
            join pg_inherits a on a.inhrelid=i.indexrelid and a.inhparent='public.home_failures640'::regclass
            where f.attempts=17
            """;
        Assert.Equal(true, await check.ExecuteScalarAsync(ct));

        var migration = migrations.Single(m => m.Version == 651);
        await PostCollectionPostgres.Sql(db, """
            select public.create_failed_logon_partitions535(current_date+1);
            grant execute on function public.create_failed_logon_partitions535(date) to adlog_user;
            """, ct);
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => fixture.Pg.ApplyMigrationsAsync([migration.Path], ct));
        Assert.Contains("failed_logon_partition_owner651_preflight", error.Message);
        await PostCollectionPostgres.Sql(db, "revoke execute on function public.create_failed_logon_partitions535(date) from adlog_user", ct);
        await fixture.Pg.ApplyMigrationsAsync([migration.Path], ct);
        await PostCollectionPostgres.Sql(db, "select public.create_failed_logon_partitions535(current_date+2)", ct);
        check.CommandText = """
            select not has_function_privilege('adlog_user','public.create_failed_logon_partitions535(date)','EXECUTE')
                and not has_function_privilege('adlog_storage_worker','public.create_failed_logon_partitions535(date)','EXECUTE')
                and bool_and(coalesce(c.relowner='adlog_storage_owner'::regrole,false))
            from unnest(array['failed_logon_counts','spray_finding_names','failed_logon_spray_inputs555']) parent(name)
            cross join (values (current_date+1),(current_date+2)) days(day)
            left join pg_class c on c.oid=to_regclass('public.'||parent.name||'_d'||to_char(days.day,'YYYYMMDD'))
            """;
        Assert.Equal(true, await check.ExecuteScalarAsync(ct));
        await fixture.RollbackAfterAsync(650, ct);
        check.CommandText = "select prosecdef from pg_proc where oid='public.create_failed_logon_partitions535(date)'::regprocedure";
        Assert.Equal(false, await check.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyMigrationsAsync([migration.Path], ct);
        Assert.Equal(true, await check.ExecuteScalarAsync(ct));
    }
}
