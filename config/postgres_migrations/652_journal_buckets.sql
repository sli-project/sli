begin;
select pg_advisory_xact_lock(hashtext('sli_journal_hourly550'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select from public.schema_migrations where version=629 and name='journal_codes')
       or exists(select from public.schema_migrations where version>=652) then
        raise exception 'journal_buckets652_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- A pre-upgrade revision has no finer information. Keep all six buckets dirty
-- until the existing refresh worker retires that revision.
alter table public.journal_hourly_dirty550 add column hot_buckets integer not null default 63;
create view public.journal_clean_buckets652 as
select ready.hour, ready.hour + slot.n * interval '10 minutes' as bucket
from public.journal_hourly_ready550 ready
left join (
    select hour,bit_or(hot_buckets) as mask from public.journal_hourly_dirty550 group by hour
) dirty using(hour)
cross join generate_series(0,5) slot(n)
where (coalesce(dirty.mask,0) & (1 << slot.n))=0;
revoke all on public.journal_clean_buckets652 from public;
grant select on public.journal_clean_buckets652 to adlog_user;

-- Preserve the change index and the worker's (hour, transaction) queue.
-- Counted attempts never enter journal_codes629. They still invalidate the
-- hourly outcomes, but need no scan of event_hot.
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
    execute 'insert into public.journal_hourly_dirty550 as dirty(hour,changed,hot_buckets)
        select date_trunc(''hour'',stamp,''UTC''),pg_current_xact_id(),
               bit_or(case when $1 then 1 << (extract(minute from stamp at time zone ''UTC'')::integer / 10) else 0 end)
        from ('||changes||') rows group by 1 order by 1
        on conflict (hour,changed) do update
        set hot_buckets=dirty.hot_buckets | excluded.hot_buckets'
        using tg_table_name='event_hot';
    return null;
end $$;
revoke all on function public.mark_journal_hour550() from public;

insert into public.schema_migrations(version,name) values(652,'journal_buckets');
reset role;
commit;
