begin;
select pg_advisory_xact_lock(hashtext('sli_short_event_retirement524'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=523 and name='password_queue_historical_projection')
       or exists(select 1 from public.schema_migrations where version>=524) then
        raise exception 'short_event_retirement524_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- A day can reopen for a late delivery. Each physical partition has a new
-- generation, and only observations from a dropped generation are retired.
alter table if exists public.short_event_generation_rollback524 rename to short_event_generation524;
create table if not exists public.short_event_generation524(
    generation bigint generated always as identity primary key,
    day date not null,
    retired boolean not null default false
);
create unique index if not exists short_event_active_day524
    on public.short_event_generation524(day) where not retired;

-- Publication appends ranges for the IDs inserted by this write. Independent
-- transactions must not wait for an update to the same day or ID block.
alter table if exists public.short_event_retirement_rollback524 rename to short_event_retirement524;
create table if not exists public.short_event_retirement524(
    generation bigint not null references public.short_event_generation524(generation) on delete cascade,
    event_ids int8multirange not null check (not isempty(event_ids))
);
create index if not exists short_event_publication_generation524
    on public.short_event_retirement524(generation);
create index if not exists short_event_publication_membership524
    on public.short_event_retirement524 using gist(event_ids);
revoke all on public.short_event_generation524,public.short_event_retirement524 from public,adlog_user,adlog_storage_worker;
grant select on public.short_event_generation524,public.short_event_retirement524 to adlog_storage_worker;

create function public.register_short_event_partition524(p_day date,p_child regclass) returns void
language plpgsql set search_path=pg_catalog,pg_temp as $$
declare new_generation bigint; marker text;
begin
    insert into public.short_event_generation524(day) values(p_day)
    on conflict(day) where not retired do nothing
    returning generation into new_generation;
    if not found then return; end if;
    marker:='SLI short-event generation 524: '||new_generation;
    execute format('comment on table %s is %L',p_child,
        concat_ws(chr(10),obj_description(p_child,'pg_class'),marker));
end $$;
revoke all on function public.register_short_event_partition524(date,regclass) from public;

-- A SQL downgrade restores the old writer and expiry functions, but leaves
-- the partition markers and publication history dormant. The marker is
-- included in logical backups and disappears if the partition is dropped.
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
lock table only public.event_hot in share row exclusive mode;
update public.short_event_generation524 g set retired=true
where not g.retired and not exists(
    select 1 from pg_inherits inheritance
    join pg_class child on child.oid=inheritance.inhrelid
    where inheritance.inhparent='public.event_hot'::regclass
      and child.relnamespace='public'::regnamespace
      and child.relname='event_hot_d'||to_char(g.day,'YYYYMMDD')
      and strpos(chr(10)||coalesce(obj_description(child.oid,'pg_class'),'')||chr(10),
                 chr(10)||'SLI short-event generation 524: '||g.generation||chr(10))>0
);
select public.register_short_event_partition524(to_date(right(child.relname,8),'YYYYMMDD'),child.oid::regclass)
from pg_inherits inheritance
join pg_class child on child.oid=inheritance.inhrelid
where inheritance.inhparent='public.event_hot'::regclass
  and child.relnamespace='public'::regnamespace and child.relname~'^event_hot_d[0-9]{8}$'
order by child.relname;

-- Include events published before the upgrade or while the old writer was active.
insert into public.short_event_retirement524(generation,event_ids)
select g.generation,
       range_agg(int8range(h.event_id,nullif(h.event_id,9223372036854775807)+1,'[)'))
from public.event_hot h
join public.storage_v2_event_identity_allocations a on a.id=h.event_id and a.time_created_utc=h.time_created_utc
left join public.short_event_generation524 g on g.day=(h.time_created_utc at time zone 'UTC')::date and not g.retired
where not exists(select 1 from public.short_event_retirement524 published
                 where published.generation=g.generation and published.event_ids @> h.event_id)
group by g.generation,h.event_id>>12;

create function public.verify_short_event_retirement524(p_rows jsonb,p_expected_retired boolean) returns void
language plpgsql set search_path=pg_catalog,pg_temp as $$
begin
    if exists(
        select 1
        from jsonb_to_recordset(p_rows) as incoming(event_id bigint,time_created_utc timestamptz)
        left join public.storage_v2_event_identity_allocations allocation
          on allocation.id=incoming.event_id and allocation.time_created_utc=incoming.time_created_utc
        where (case when exists(
            select 1 from public.short_event_retirement524 published
            join public.short_event_generation524 g using(generation)
            where published.event_ids @> allocation.id and g.retired
              and g.day=(incoming.time_created_utc at time zone 'UTC')::date
        ) then
            not exists(select 1 from public.event_hot h
                       where h.time_created_utc=incoming.time_created_utc and h.event_id=incoming.event_id)
            else false end) is distinct from p_expected_retired
    ) then
        -- An importer prepared before retirement must retry its identity read.
        raise exception 'short_event_retired_retry' using errcode='40001';
    end if;
end $$;
revoke all on function public.verify_short_event_retirement524(jsonb,boolean) from public;

do $patch$
declare
    definition text;
    anchor text;
begin
    select pg_get_functiondef('public.create_event_storage_partitions(date,date)'::regprocedure)
    into strict definition;
    anchor:=$anchor$            execute format('revoke all on public.%I from public,adlog_user',child);
        end if;
        exit when d=last_day;$anchor$;
    if length(definition)-length(replace(definition,anchor,''))<>length(anchor) then
        raise exception 'short_event_retirement524_partition_creation_shape' using errcode='55000';
    end if;
    execute replace(definition,anchor,$addition$            execute format('revoke all on public.%I from public,adlog_user',child);
            perform public.register_short_event_partition524(d,format('public.%I',child)::regclass);
        end if;
        exit when d=last_day;$addition$);

    select pg_get_functiondef('public.expire_short_storage_partitions342(timestamptz,timestamptz,timestamptz)'::regprocedure)
    into strict definition;
    anchor:=$anchor$            if child.parent='event_hot' then hot_partitions:=hot_partitions+1;$anchor$;
    if length(definition)-length(replace(definition,anchor,''))<>length(anchor) then
        raise exception 'short_event_retirement524_expiry_shape' using errcode='55000';
    end if;
    execute replace(definition,anchor,$addition$            if child.parent='event_hot' then
                update public.short_event_generation524 set retired=true where day=upper_day-1 and not retired;
                hot_partitions:=hot_partitions+1;$addition$);

    select pg_get_functiondef('public.write_short_events349(jsonb)'::regprocedure) into strict definition;
    anchor:=$anchor$    ) days order by d;
    -- Only a byte-for-byte equivalent short event may acquire missing proof.$anchor$;
    if length(definition)-length(replace(definition,anchor,''))<>length(anchor) then
        raise exception 'short_event_retirement524_writer_shape' using errcode='55000';
    end if;
    definition:=replace(definition,anchor,$addition$    ) days order by d;
    lock table only public.event_hot in row exclusive mode;
    perform public.verify_short_event_retirement524(p_rows,false);
    -- Only a byte-for-byte equivalent short event may acquire missing proof.$addition$);
    anchor:=$anchor$                returning day
            )
            select (select count(*) from daily),(select count(*) from summaries),$anchor$;
    if length(definition)-length(replace(definition,anchor,''))<>length(anchor) then
        raise exception 'short_event_retirement524_publication_shape' using errcode='55000';
    end if;
    execute replace(definition,anchor,$addition$                returning day
            ), publications as (
                insert into public.short_event_retirement524(generation,event_ids)
                select g.generation,range_agg(int8range(h.event_id,nullif(h.event_id,9223372036854775807)+1,'[)'))
                from inserted h
                left join public.short_event_generation524 g on g.day=(h.time_created_utc at time zone 'UTC')::date and not g.retired
                group by g.generation,h.event_id>>12
            )
            select (select count(*) from daily),(select count(*) from summaries),$addition$);

    select pg_get_functiondef('public.write_workstation_journal412(uuid,jsonb)'::regprocedure) into strict definition;
    anchor:=$anchor$declare packet public.sli_agent_packet_inbox%rowtype; incoming record; evidence record; written record;$anchor$;
    if length(definition)-length(replace(definition,anchor,''))<>length(anchor) then
        raise exception 'short_event_retirement524_workstation_declare_shape' using errcode='55000';
    end if;
    definition:=replace(definition,anchor,anchor||' retired_rows jsonb;');
    anchor:=$anchor$    select * into strict written from public.write_short_events349(p_rows);$anchor$;
    if length(definition)-length(replace(definition,anchor,''))<>length(anchor) then
        raise exception 'short_event_retirement524_workstation_writer_shape' using errcode='55000';
    end if;
    definition:=replace(definition,anchor,$addition$    -- The preceding loop already verified the complete authenticated packet.
    select coalesce(jsonb_agg(value order by ordinal) filter (where retired_candidate),'[]'::jsonb),
           coalesce(jsonb_agg(value order by ordinal) filter (where not retired_candidate),'[]'::jsonb)
    into retired_rows,p_rows
    from (
        select value,ordinal,value->'retired_candidate' is not distinct from 'true'::jsonb as retired_candidate
        from jsonb_array_elements(p_rows) with ordinality j(value,ordinal)
    ) candidates;
    -- The active writer can create partitions. Run it before acquiring any
    -- hot-relation lock to verify the worker's retirement hints.
    if jsonb_array_length(p_rows)>0 then
        select * into strict written from public.write_short_events349(p_rows);
    end if;
    perform public.verify_short_event_retirement524(retired_rows,true);
    if jsonb_array_length(p_rows)=0 then return; end if;$addition$);
    anchor:=$anchor$    for incoming in select r.*,j.ordinal-1 as packet_ordinal from jsonb_array_elements(p_rows)$anchor$;
    if length(definition)-length(replace(definition,anchor,''))<>length(anchor) then
        raise exception 'short_event_retirement524_workstation_ordinal_shape' using errcode='55000';
    end if;
    execute replace(definition,anchor,$addition$    for incoming in select r.*,(r.method->>'$packet_ordinal')::integer as packet_ordinal from jsonb_array_elements(p_rows)$addition$);
end $patch$;

insert into public.schema_migrations(version,name) values(524,'short_event_retirement');
reset role;
commit;
