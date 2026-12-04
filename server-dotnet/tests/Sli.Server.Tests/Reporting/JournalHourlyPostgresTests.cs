using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Reporting;

public sealed class JournalHourlyPostgresTests
{
    [Fact]
    public async Task Closed_outcomes_match_storage_and_late_changes_refresh_the_hour()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        var migration = MigrationDirectory.Read(550).Single(item => item.Version == 550);
        await fixture.StartAsync(ct, throughVersion: 544);
        await fixture.Pg.ApplyFileAsync(migration.Path, null, ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            select public.create_event_storage_partitions(current_date-1,current_date-1);
            select public.create_failed_logon_partitions535(current_date-1);
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select id,date_trunc('day',now(),'UTC')-interval '2 hours',code,domain,'dc.example.test',
                   jsonb_build_object('$server_id',domain,'$channel','Security','$provider',provider),outcome::jsonb,'{}'
            from (values (1,4624,101,'Microsoft-Windows-Security-Auditing','{}'),
                         (2,4776,101,'Microsoft-Windows-Security-Auditing','{"Status":"0x0"}'),
                         (3,4776,101,'Microsoft-Windows-Security-Auditing','{"Status":"0xc000006d"}'),
                         (4,4625,102,'Microsoft-Windows-Security-Auditing','{}'),
                         (5,4672,102,'Microsoft-Windows-Security-Auditing','{}'),
                         (6,4625,102,'Other','{}')) rows(id,code,domain,provider,outcome);
            insert into failed_logon_counts(hour,domain_id,server_id,computer,event_kind,source,attempts,first_at,last_at,samples)
            select hour,101,101,'dc.example.test',4625,'192.0.2.1',25,hour,hour,'[]'
            from (select date_trunc('day',now(),'UTC')-interval '2 hours' as hour) bucket;
            select public.refresh_journal_hour550(hour) from (select distinct hour from public.journal_hourly_dirty550) pending;
            do $$ begin
                if (select sum(attempts) from journal_hourly_outcomes550 where domain_id=101 and outcome='success') is distinct from 2::numeric
                   or (select sum(attempts) from journal_hourly_outcomes550 where domain_id=101 and outcome='failure') is distinct from 26::numeric
                   or (select sum(attempts) from journal_hourly_outcomes550 where domain_id=102) is distinct from 1::numeric then
                    raise exception 'unexpected closed-hour totals';
                end if;
            end $$;
            update failed_logon_counts set attempts=attempts+3 where domain_id=101;
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields)
            select 7,time_created_utc+interval '10 minutes',4624,domain_id,computer,method,outcome,fields
            from event_hot where event_id=1;
            select public.refresh_journal_hour550(hour) from (select distinct hour from public.journal_hourly_dirty550) pending;
            do $$ begin
                if (select sum(attempts) from journal_hourly_outcomes550 where domain_id=101 and outcome='failure') is distinct from 29::numeric
                   or (select sum(attempts) from journal_hourly_outcomes550 where domain_id=101 and outcome='success') is distinct from 3::numeric
                   or exists (select 1 from journal_hourly_dirty550) then
                    raise exception 'late attempts were not refreshed';
                end if;
                if not has_table_privilege('adlog_user','public.journal_hourly_outcomes550','SELECT')
                   or has_table_privilege('adlog_user','public.journal_hourly_outcomes550','INSERT,UPDATE,DELETE')
                   or has_function_privilege('adlog_user','public.refresh_journal_hour550(timestamptz)','EXECUTE') then
                    raise exception 'incorrect summary grants';
                end if;
            end $$;
            select public.prune_journal_hours550(date_trunc('day',now(),'UTC'));
            do $$ begin
                if exists(select 1 from journal_hourly_ready550) or exists(select 1 from journal_hourly_outcomes550) then
                    raise exception 'expired journal summaries were retained';
                end if;
            end $$;
            """, ct);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration.Path, ".rollback.sql"), null, ct);
        await fixture.Pg.ApplyFileAsync(migration.Path, null, ct);
    }
}
