begin;
select pg_advisory_xact_lock(hashtext('sli_journal_hourly550'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=544 and name='sigma_process_live')
       or exists(select 1 from public.schema_migrations where version>=550) then
        raise exception 'journal_hourly_outcomes550_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create table public.journal_hourly_outcomes550(
    hour timestamptz not null,
    domain_id bigint not null,
    server_id bigint not null,
    outcome text not null check(outcome in ('success','failure')),
    source text not null check(source in ('exact','counted')),
    workstation boolean not null,
    attempts numeric not null check(attempts>0),
    primary key(hour,server_id,domain_id,outcome,source,workstation)
);
create table public.journal_hourly_ready550(hour timestamptz primary key);
create table public.journal_hourly_dirty550(hour timestamptz not null, changed xid8 not null, primary key(hour,changed));
revoke all on public.journal_hourly_outcomes550, public.journal_hourly_ready550,
    public.journal_hourly_dirty550 from public;
grant select on public.journal_hourly_outcomes550,public.journal_hourly_ready550 to adlog_user;

-- Keep an indexable set of event keys for the Domain changes count. The
-- journal still reads the original row to apply its access and report filters.
create function public.journal_domain_change_kind550(kind integer) returns boolean
language sql immutable strict parallel safe as $$
    select kind in (4719,4720,4722,4723,4724,4725,4726,4727,4728,4729,4730,4731,4732,4733,
        4734,4735,4737,4738,4739,4740,4754,4755,4756,4757,4758,4764,4767,4781,5136,5137,5139,5141)
$$;
create table public.journal_domain_changes550(
    time_created_utc timestamptz not null,
    event_id bigint not null,
    domain_id bigint not null,
    primary key(time_created_utc,event_id)
);
create index journal_domain_changes_domain550 on public.journal_domain_changes550(domain_id,time_created_utc);
create index journal_cold_fact_changes550 on public.event_cold_facts(domain_id,time_created_utc)
    where public.journal_domain_change_kind550(event_kind) and method->>'$channel'='Security'
      and method->>'$provider'='Microsoft-Windows-Security-Auditing';
create index journal_cold_daily_changes550 on public.event_cold_daily(domain_id,day)
    where public.journal_domain_change_kind550(event_kind) and method->>'$channel'='Security'
      and method->>'$provider'='Microsoft-Windows-Security-Auditing';
create index journal_counted_cursor550 on public.failed_logon_counts(last_at desc);
revoke all on public.journal_domain_changes550 from public;
grant select on public.journal_domain_changes550 to adlog_user;

insert into public.journal_domain_changes550
select time_created_utc,event_id,domain_id from public.event_hot
where public.journal_domain_change_kind550(event_kind) and method->>'$channel'='Security'
  and method->>'$provider'='Microsoft-Windows-Security-Auditing';

-- The storage statement publishes dirty hours in the same transaction as its rows.
-- Transition tables collapse a packet into a single marker per affected hour.
create function public.mark_journal_hour550() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare clock_column text := tg_argv[0];
    changes text;
begin
    if tg_table_name='event_hot' then
        if tg_op<>'INSERT' then
            delete from public.journal_domain_changes550 change using old_rows row
            where public.journal_domain_change_kind550(row.event_kind)
              and (change.time_created_utc,change.event_id)=(row.time_created_utc,row.event_id);
        end if;
        if tg_op<>'DELETE' then
            insert into public.journal_domain_changes550
            select time_created_utc,event_id,domain_id from new_rows
            where public.journal_domain_change_kind550(event_kind) and method->>'$channel'='Security'
              and method->>'$provider'='Microsoft-Windows-Security-Auditing'
            on conflict do nothing;
        end if;
    end if;
    changes := case tg_op
        when 'INSERT' then format('select %I as stamp from new_rows',clock_column)
        when 'DELETE' then format('select %I as stamp from old_rows',clock_column)
        else format('select %I as stamp from new_rows union all select %I from old_rows',clock_column,clock_column)
    end;
    execute 'insert into public.journal_hourly_dirty550(hour,changed)
        select distinct date_trunc(''hour'',stamp,''UTC''),pg_current_xact_id() from ('||changes||') rows order by 1
        on conflict do nothing';
    return null;
end $$;
revoke all on function public.mark_journal_hour550() from public;

create trigger journal_hot_insert550 after insert on public.event_hot
    referencing new table as new_rows for each statement execute function public.mark_journal_hour550('time_created_utc');
create trigger journal_hot_update550 after update on public.event_hot
    referencing old table as old_rows new table as new_rows for each statement execute function public.mark_journal_hour550('time_created_utc');
create trigger journal_hot_delete550 after delete on public.event_hot
    referencing old table as old_rows for each statement execute function public.mark_journal_hour550('time_created_utc');
create trigger journal_counted_insert550 after insert on public.failed_logon_counts
    referencing new table as new_rows for each statement execute function public.mark_journal_hour550('hour');
create trigger journal_counted_update550 after update on public.failed_logon_counts
    referencing old table as old_rows new table as new_rows for each statement execute function public.mark_journal_hour550('hour');
create trigger journal_counted_delete550 after delete on public.failed_logon_counts
    referencing old table as old_rows for each statement execute function public.mark_journal_hour550('hour');

-- JournalPage uses the same native event kinds and outcome rules for open
-- and partial hours, which cannot be answered by a whole-hour summary.
create function public.refresh_journal_hour550(p_hour timestamptz) returns boolean
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare revisions xid8[];
begin
    if p_hour>=date_trunc('hour',statement_timestamp(),'UTC')
       or not pg_try_advisory_xact_lock(hashtext('sli_journal_hourly550')) then
        return false;
    end if;
    select array_agg(changed) into revisions from public.journal_hourly_dirty550 where hour=p_hour;
    if revisions is null then return false; end if;

    delete from public.journal_hourly_outcomes550 where hour=p_hour;
    insert into public.journal_hourly_outcomes550 (hour,domain_id,server_id,outcome,source,workstation,attempts)
    select p_hour,domain_id,server_id,result,'exact',workstation,count(*)
    from (
        select domain_id,(method->>'$server_id')::bigint as server_id,
               coalesce(method#>>'{$origin,plugin_id}'='sli.workstations',false) as workstation,
               case when event_kind in (4625,4771) then 'failure'
                    when event_kind=4624 then 'success'
                    when event_kind=4776 and nullif(btrim(outcome->>'Status'),'') is not null
                        then case when lower(btrim(outcome->>'Status')) in ('0','0x0','0x00000000','00000000')
                                  then 'success' else 'failure' end
                    when lower(replace(btrim(outcome->>'keywords'),' ','')) in
                        ('auditfailure','4503599627370496','0x10000000000000','0x8010000000000000','-9218868437227405312') then 'failure'
                    when lower(replace(btrim(outcome->>'keywords'),' ','')) in
                        ('auditsuccess','9007199254740992','0x20000000000000','0x8020000000000000','-9214364837600034816') then 'success'
               end as result
        from public.event_hot
        where time_created_utc>=p_hour and time_created_utc<p_hour+interval '1 hour'
          and method->>'$channel'='Security' and method->>'$provider'='Microsoft-Windows-Security-Auditing'
          and event_kind in (4624,4625,4634,4648,4768,4769,4771,4776)
    ) attempts
    where result is not null and server_id is not null
    group by domain_id,server_id,result,workstation
    union all
    select p_hour,domain_id,server_id,'failure','counted',false,sum(attempts)
    from public.failed_logon_counts where hour=p_hour
    group by domain_id,server_id;

    insert into public.journal_hourly_ready550 values(p_hour) on conflict do nothing;
    -- Keep a marker for any packet that committed while the scan was running.
    delete from public.journal_hourly_dirty550 where hour=p_hour and changed=any(revisions);
    return true;
end $$;
revoke all on function public.refresh_journal_hour550(timestamptz) from public;
grant execute on function public.refresh_journal_hour550(timestamptz) to adlog_storage_lifecycle_worker;
grant select on public.journal_hourly_dirty550 to adlog_storage_lifecycle_worker;

create function public.prune_journal_hours550(p_cutoff timestamptz) returns void
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    perform pg_advisory_xact_lock(hashtext('sli_journal_hourly550'));
    delete from public.journal_hourly_outcomes550 where hour<p_cutoff;
    delete from public.journal_hourly_ready550 where hour<p_cutoff;
    delete from public.journal_hourly_dirty550 where hour<p_cutoff;
    delete from public.journal_domain_changes550 where time_created_utc<p_cutoff;
end $$;
revoke all on function public.prune_journal_hours550(timestamptz) from public;
grant execute on function public.prune_journal_hours550(timestamptz) to adlog_storage_lifecycle_delete;

-- Queue existing hours without reading their event payloads during upgrade.
insert into public.journal_hourly_dirty550
select hour,pg_current_xact_id()
from generate_series(
    date_trunc('hour',least((select min(time_created_utc) from public.event_hot),
                          (select min(hour) from public.failed_logon_counts)),'UTC'),
    date_trunc('hour',statement_timestamp(),'UTC'),interval '1 hour','UTC') hour;

insert into public.schema_migrations(version,name) values(550,'journal_hourly_outcomes');
reset role;
commit;
