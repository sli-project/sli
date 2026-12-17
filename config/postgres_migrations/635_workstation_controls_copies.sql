-- A day covers every source binding. Only exception keys are materialized.
-- Install the write barrier before releasing writers for the online backfill.
select pg_advisory_lock(hashtext('sli_workstation_controls_copies635'));
begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=633 and name='directory_defaults')
       or exists(select 1 from public.schema_migrations where version>=635) then
        raise exception 'workstation_controls_copies635_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
set local time zone 'UTC';

create table if not exists public.ws_controls_days635 (
    day date primary key,
    hot oid not null,
    cold oid not null,
    complete boolean not null,
    last_time timestamptz not null default '-infinity',
    last_id bigint not null default 0
);
create table if not exists public.ws_controls_exceptions635 (
    time_created_utc timestamptz not null,
    event_id bigint not null,
    primary key(time_created_utc,event_id)
);
revoke all on public.ws_controls_days635,public.ws_controls_exceptions635 from public,adlog_user;
grant select on public.ws_controls_days635,public.ws_controls_exceptions635 to adlog_user;

-- The physical key includes creation time. Bound even the generic plan to
-- one hot leaf and use the primary key for both admission and legacy probes.
create or replace function public.ws_controls_hot635(p_id bigint,p_time timestamptz)
returns oid language plpgsql stable strict security invoker
set search_path=pg_catalog,pg_temp set plan_cache_mode=force_generic_plan as $$
begin
    return (select h.tableoid from public.event_hot h
            where h.time_created_utc=p_time and h.event_id=p_id);
end $$;
revoke all on function public.ws_controls_hot635(bigint,timestamptz) from public;
grant execute on function public.ws_controls_hot635(bigint,timestamptz) to adlog_user;

-- AFTER sees the hot INSERT ... RETURNING in write_short_events349. A late
-- import without a twin stays a candidate even if a hash was supplied.
create or replace function public.ws_controls_track635() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare
    d date := (new.time_created_utc at time zone 'UTC')::date;
    leaf oid := public.ws_controls_hot635(new.event_id,new.time_created_utc);
begin
    if leaf is null or exists(select from public.ws_controls_days635
                              where day=d and (hot<>leaf or cold<>tg_relid)) then
        insert into public.ws_controls_exceptions635 values(new.time_created_utc,new.event_id)
        on conflict do nothing;
    elsif not exists(select from public.ws_controls_days635 where day=d) then
        -- Only previously empty days can be new after the write barrier.
        insert into public.ws_controls_days635(day,hot,cold,complete)
        values(d,leaf,tg_relid,true) on conflict do nothing;
    end if;
    return null;
end $$;
revoke all on function public.ws_controls_track635() from public;
create or replace trigger ws_controls_track635 after insert or update on public.event_cold_facts
    for each row when (new.method#>>'{$origin,plugin_id}'='sli.workstations')
    execute function public.ws_controls_track635();

-- A row removed independently of partition retirement can leave a lone fact.
create or replace function public.ws_controls_remove635() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    insert into public.ws_controls_exceptions635 values(old.time_created_utc,old.event_id)
    on conflict do nothing;
    return null;
end $$;
revoke all on function public.ws_controls_remove635() from public;
create or replace trigger ws_controls_remove635 after delete or update of time_created_utc,event_id on public.event_hot
    for each row when (old.method#>>'{$origin,plugin_id}'='sli.workstations')
    execute function public.ws_controls_remove635();

-- Reserve old days even when hot is already gone. Never re-certify a
-- replacement under the same name. The upper bound is one backward PK seek.
insert into public.ws_controls_days635(day,hot,cold,complete)
select d::date,coalesce(h.inhrelid,0),c.oid,h.inhrelid is null
from pg_inherits i join pg_class c on c.oid=i.inhrelid
cross join lateral (select to_date(right(c.relname,6),'YYYYMM') as first_day) m
cross join lateral generate_series(m.first_day::timestamp,m.first_day+interval '1 month - 1 day',interval '1 day') d
left join pg_inherits h on h.inhparent='public.event_hot'::regclass
    and h.inhrelid=to_regclass('public.event_hot_d'||to_char(d,'YYYYMMDD'))
where i.inhparent='public.event_cold_facts'::regclass and c.relname ~ '^event_cold_facts_m[0-9]{6}$'
    and d <= (select time_created_utc from public.event_cold_facts order by time_created_utc desc limit 1)
on conflict do nothing;
commit;

-- Keyset batches record exception keys and the cursor together. No COMMIT in
-- the DO body: the native upgrade runs every migration in one fenced
-- transaction, where COMMIT fails. No fact rewrites.
set role adlog_storage_owner;
do $backfill$
declare
    work public.ws_controls_days635%rowtype;
    lo timestamptz;
    hi timestamptz;
    tail record;
begin
    loop
        select * into work from public.ws_controls_days635 where not complete order by day desc limit 1;
        exit when not found;
        lo:=work.day::timestamp at time zone 'UTC';
        hi:=(work.day+1)::timestamp at time zone 'UTC';
        with batch as materialized (
            select f.time_created_utc,f.event_id,f.method#>>'{$origin,plugin_id}'='sli.workstations' as ws
            from public.event_cold_facts f
            where f.time_created_utc>=lo and f.time_created_utc<hi
              and (f.time_created_utc,f.event_id)>(work.last_time,work.last_id)
            order by f.time_created_utc,f.event_id limit 10000
        ), exceptions as (
            insert into public.ws_controls_exceptions635
            select time_created_utc,event_id from batch
            where ws and public.ws_controls_hot635(event_id,time_created_utc) is distinct from work.hot
            on conflict do nothing
        )
        select time_created_utc,event_id into tail from batch order by time_created_utc desc,event_id desc limit 1;
        if found then
            update public.ws_controls_days635 set last_time=tail.time_created_utc,last_id=tail.event_id where day=work.day;
        else
            update public.ws_controls_days635 set complete=true where day=work.day;
        end if;
    end loop;
end $backfill$;
reset role;
begin;
set local role adlog_storage_owner;
insert into public.schema_migrations(version,name) values(635,'workstation_controls_copies');
commit;
select pg_advisory_unlock(hashtext('sli_workstation_controls_copies635'));
