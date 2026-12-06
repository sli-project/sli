using Npgsql;
using Sli.Server.Tests.Agents;
using Sli.Server.Workstations;
using Xunit;

namespace Sli.Server.Tests.Workstations;

public sealed class WorkstationProgramDailyPostgresTests
{
    [Fact]
    public async Task Migration_562_applies_to_561_rolls_back_and_enforces_worker_permissions()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 561);
        await using var db = await fixture.Pg.OpenAsync(ct);
        string up = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/562_workstation_program_daily.sql");
        Assert.Equal(561, await Ws.Scalar(db, "select max(version) from schema_migrations", ct));
        await fixture.Pg.ApplyFileAsync(up, null, ct);
        Assert.Equal(562, await Ws.Scalar(db, "select max(version) from schema_migrations", ct));
        Assert.Equal(0L, await Ws.Scalar(db, "select count(*) from workstation_program_daily562", ct));
        Assert.Equal(true, await Ws.Scalar(db, """
            select pg_get_userbyid(relowner)='adlog_storage_owner'
                and has_table_privilege('adlog_user',oid,'SELECT')
                and not has_table_privilege('adlog_user',oid,'INSERT,UPDATE,DELETE')
                and not has_table_privilege('sli_job_publisher_light',oid,'INSERT,UPDATE,DELETE')
                and not has_table_privilege('sli_job_executor_light',oid,'SELECT')
            from pg_class where oid='public.workstation_program_daily562'::regclass
            """, ct));
        await Ws.Exec(db, "set session authorization sli_job_publisher_light", ct);
        var backfill = await Assert.ThrowsAsync<PostgresException>(
            () => Ws.Scalar(db, "select public.backfill_workstation_program_day562(90)", ct));
        Assert.Equal("workstation_program_backfill_denied", backfill.MessageText);
        var trim = await Assert.ThrowsAsync<PostgresException>(
            () => Ws.Scalar(db, "select public.trim_workstation_program_days562(90)", ct));
        Assert.Equal("workstation_program_retention_denied", trim.MessageText);
        await Ws.Exec(db, "reset session authorization", ct);

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(up, ".rollback.sql"), null, ct);
        Assert.Equal(561, await Ws.Scalar(db, "select max(version) from schema_migrations", ct));
        Assert.Equal(true, await Ws.Scalar(db, "select to_regclass('public.workstation_program_daily562') is null", ct));
        await fixture.Pg.ApplyFileAsync(up, null, ct);
        Assert.Equal(562, await Ws.Scalar(db, "select max(version) from schema_migrations", ct));
    }
}
