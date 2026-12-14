using Npgsql;
using Sli.Server.Tests.Domains;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class WorkstationSmbClientSchemaTests
{
    [Fact]
    public async Task Smb_requires_one_code_and_version_and_preserves_outlook_and_app_control_on_rollback()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 605);
        var migration = Path.Combine(PostCollectionPostgres.Repository(), "config", "postgres_migrations", "606_workstation_smb_client.sql");
        var rollback = Path.ChangeExtension(migration, ".rollback.sql");
        await using var db = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            with station as (
                insert into public.sli_agents(id, host_id, key_fingerprint)
                values(gen_random_uuid(),gen_random_uuid(),repeat('a',64)) returning id
            )
            insert into public.sli_workstation_app_control604
                (agent_id,log_key,binding_sha256,generation,subscribed,event_ids,changed_at)
            select id,k,repeat('b',64),1,true,
                case when k='outlook_ntlm' then array[4020,4021] else array[3077] end,now()
            from station cross join (values ('integrity'),('outlook_ntlm')) as logs(k)
            """, ct);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await using (var empty = new NpgsqlCommand("select count(*) from public.sli_workstation_app_control604 where log_key='smb_client'", db))
            Assert.Equal(0L, await empty.ExecuteScalarAsync(ct));
        await PostCollectionPostgres.Sql(db, """
            insert into public.sli_workstation_app_control604
                (agent_id,log_key,binding_sha256,generation,subscribed,event_ids,smb_version,changed_at)
            select agent_id,'smb_client',binding_sha256,1,true,array[31017],0,now()
            from public.sli_workstation_app_control604 where log_key='integrity'
            """, ct);
        foreach (var invalid in new[] { "event_ids=array[31022]", "event_ids=array[31017,31018]",
            "smb_version=null", "smb_version=-1", "smb_version=256" })
        {
            await using var change = new NpgsqlCommand($"update public.sli_workstation_app_control604 set {invalid} where log_key='smb_client'", db);
            Assert.Equal("23514", (await Assert.ThrowsAsync<PostgresException>(() => change.ExecuteNonQueryAsync(ct))).SqlState);
        }
        async Task Blocked()
        {
            var rejected = await Assert.ThrowsAsync<InvalidOperationException>(() => fixture.Pg.ApplyFileAsync(rollback, null, ct));
            Assert.Contains("stop_and_restore_first", rejected.Message);
        }
        await Blocked();
        await PostCollectionPostgres.Sql(db, "update public.sli_workstation_app_control604 set subscribed=false,lease=gen_random_uuid() where log_key='smb_client'", ct);
        await Blocked();
        await PostCollectionPostgres.Sql(db, "update public.sli_workstation_app_control604 set lease=null where log_key='smb_client'", ct);
        await fixture.Pg.ApplyFileAsync(rollback, null, ct);
        await using var unchanged = new NpgsqlCommand("""
            select string_agg(log_key,',' order by log_key) from public.sli_workstation_app_control604
            where generation=1 and subscribed
            """, db);
        Assert.Equal("integrity,outlook_ntlm", await unchanged.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal("integrity,outlook_ntlm", await unchanged.ExecuteScalarAsync(ct));
    }
}
