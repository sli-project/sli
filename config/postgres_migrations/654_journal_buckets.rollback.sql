begin;
select pg_advisory_xact_lock(hashtext('sli_journal_hourly550'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select from public.schema_migrations where version=654 and name='journal_buckets')
       or exists(select from public.schema_migrations where version>654) then
        raise exception 'journal_buckets654_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create or replace function public.mark_journal_hour550() returns trigger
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
drop view public.journal_clean_buckets654;
alter table public.journal_hourly_dirty550 drop column hot_buckets;
delete from public.schema_migrations where version=654 and name='journal_buckets';
reset role;
commit;
