using Npgsql;
using Sli.Server.Tests.Agents;
using Sli.Server.Workstations;
using Xunit;

namespace Sli.Server.Tests.Workstations;

public sealed class WorkstationProgramDailyPostgresTests
{
    [Fact]
    public async Task Backfill_resumes_a_busy_day_and_counts_late_launches_once()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        // Load already-admitted facts in this disposable database. Keep the
        // program capture trigger active for the seed and the late arrivals.
        await Ws.Exec(db, """
            select public.create_event_storage_partitions(current_date-1,current_date-1);
            alter table event_hot disable trigger attest_short_event337;
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select n, (current_date-1)::timestamp at time zone 'UTC', 4688, 1, 'ws.example.test',
                '{"$server_id":"1","$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing",
                  "$origin":{"plugin_id":"sli.workstations","source_instance_id":"synthetic-source"}}',
                '{}', '{"NewProcessName":"C:/Tools/example.exe"}'
            from generate_series(1,9000) n;
            """, ct);

        const string slice = "select public.backfill_workstation_program_day562(90)::text";
        Assert.Equal(9000L, await Ws.Scalar(db, "select count(*) from event_hot where event_kind=4688", ct));
        Assert.Equal(9000L, await Ws.Scalar(db, "select sum(launch_count)::bigint from workstation_program_daily562", ct));
        Assert.Equal(await Ws.Scalar(db, "select (current_date-1)::text", ct), await Ws.Scalar(db, slice, ct));
        Assert.Equal(0L, await Ws.Scalar(db, "select count(*) from workstation_program_days562", ct));
        long first = (long)(await Ws.Scalar(db, "select coalesce(sum(launch_count),0)::bigint from workstation_program_daily562", ct))!;
        Assert.InRange(first, 1, 8999);

        // One arrival is behind the cursor, one ahead. Both hit the same summary row.
        await Ws.Exec(db, """
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select n, time_created_utc+case when n=0 then interval '0' else interval '1 second' end,
                event_kind,domain_id,computer,method,outcome,fields
            from event_hot cross join (values(0),(9002)) added(n) where event_id=1
              and time_created_utc>=(current_date-1)::timestamp at time zone 'UTC';
            alter table event_hot enable trigger attest_short_event337;
            """, ct);
        for (int i = 0; i < 8 && await Ws.Scalar(db, slice, ct) is string; i++) { }
        Assert.Equal(1L, await Ws.Scalar(db, "select count(*) from workstation_program_days562", ct));
        Assert.Equal(9002L, await Ws.Scalar(db, "select sum(launch_count)::bigint from workstation_program_daily562", ct));
        Assert.Equal(DBNull.Value, await Ws.Scalar(db, slice, ct));
    }

    [Fact]
    public async Task Migration_567_applies_to_566_and_rolls_back_without_losing_completed_days()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 566);
        await using var db = await fixture.Pg.OpenAsync(ct);
        string up = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/567_workstation_program_backfill.sql");
        Assert.Equal(566, await Ws.Scalar(db, "select max(version) from schema_migrations", ct));
        await Ws.Exec(db, "insert into workstation_program_days562 values(current_date-1,1)", ct);
        await fixture.Pg.ApplyFileAsync(up, null, ct);
        Assert.Equal(567, await Ws.Scalar(db, "select max(version) from schema_migrations", ct));
        Assert.Equal(true, await Ws.Scalar(db, """
            select pg_get_userbyid(relowner)='adlog_storage_owner'
                and not has_table_privilege('adlog_user',oid,'SELECT')
                and not has_table_privilege('sli_job_publisher_light',oid,'SELECT,INSERT,UPDATE,DELETE')
            from pg_class where oid='public.workstation_program_backfill567'::regclass
            """, ct));
        await Ws.Exec(db, "set session authorization sli_job_publisher_light", ct);
        var denied = await Assert.ThrowsAsync<PostgresException>(
            () => Ws.Scalar(db, "select public.backfill_workstation_program_day562(90)", ct));
        Assert.Equal("workstation_program_backfill_denied", denied.MessageText);
        await Ws.Exec(db, "reset session authorization", ct);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(up, ".rollback.sql"), null, ct);
        Assert.Equal(566, await Ws.Scalar(db, "select max(version) from schema_migrations", ct));
        Assert.Equal(1L, await Ws.Scalar(db, "select count(*) from workstation_program_days562 where day=current_date-1 and generation=1", ct));
        Assert.Equal(true, await Ws.Scalar(db, "select to_regclass('public.workstation_program_backfill567') is null", ct));
        await fixture.Pg.ApplyFileAsync(up, null, ct);
        await Ws.Exec(db, """
            insert into workstation_program_backfill567 values(current_date-2,2,now(),1);
            select public.trim_workstation_program_days562(1);
            """, ct);
        Assert.Equal(0L, await Ws.Scalar(db, "select count(*) from workstation_program_backfill567", ct));
        Assert.Equal(1L, await Ws.Scalar(db, "select count(*) from workstation_program_days562", ct));
    }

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
