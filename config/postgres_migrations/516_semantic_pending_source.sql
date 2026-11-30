begin;
select pg_advisory_xact_lock(hashtext('sli_semantic_pending_source516'));
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=507 and name='file_audit_report_reads')
       or exists(select 1 from public.schema_migrations where version>=516) then
        raise exception 'semantic_pending_source516_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Keep the existing decisions for the live lane, retention and rollback.
-- Materialize the search mask for every existing and future coverage row.
alter table public.semantic_producer_coverage add column undecided_ids516 int8multirange
    generated always as (int8multirange(int8range(1,null,'[)'))-decided_ids) stored;

-- Source presence is independent of mode/version. Group IDs by physical
-- partition and by ID block to keep each ingest update small.
create table public.semantic_source_ids516 (
    id_block bigint not null,
    partition_name text not null,
    writer_xid xid8 not null default pg_current_xact_id(),
    ids int8multirange not null,
    primary key(id_block,partition_name,writer_xid)
);
revoke all on public.semantic_source_ids516 from public;

create function public.semantic_source_partition516(p_parent text,p_time timestamptz) returns text
language sql stable set search_path=pg_catalog,pg_temp as $$
    select case p_parent when 'event_hot' then 'event_hot_d'||to_char(p_time at time zone 'UTC','YYYYMMDD')
        else 'event_cold_facts_m'||to_char(p_time at time zone 'UTC','YYYYMM') end
$$;
revoke all on function public.semantic_source_partition516(text,timestamptz) from public;

create function public.track_semantic_source516() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    if tg_op='TRUNCATE' then
        delete from public.semantic_source_ids516
        where partition_name like case tg_table_name when 'event_hot' then 'event_hot_d%' else 'event_cold_facts_m%' end;
        return null;
    end if;
    -- Separate writers can publish out of ID order in the same block. Their
    -- directory entries must commit independently, just like the source rows.
    insert into public.semantic_source_ids516 as source(id_block,partition_name,ids)
    select e.event_id/65536,public.semantic_source_partition516(tg_table_name,e.time_created_utc),
        range_agg(int8range(e.event_id,e.event_id,'[]'))
    from new_rows e
    where e.event_id>0 and e.source_sha256 is not null and e.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
    group by 1,2
    on conflict (id_block,partition_name,writer_xid) do update set ids=source.ids+excluded.ids;
    return null;
end $$;
revoke all on function public.track_semantic_source516() from public;

do $$ declare parent text; begin
    foreach parent in array array['event_hot','event_cold_facts'] loop
        execute format('create trigger semantic_source_insert516 after insert on public.%I
            referencing new table as new_rows for each statement execute function public.track_semantic_source516()',parent);
        execute format('create trigger semantic_source_update516 after update on public.%I
            referencing new table as new_rows for each statement execute function public.track_semantic_source516()',parent);
        execute format('create trigger semantic_source_truncate516 after truncate on public.%I
            for each statement execute function public.track_semantic_source516()',parent);
    end loop;
end $$;

-- CREATE TRIGGER fences concurrent parent writes until the seed commits.
-- Use both physical layers so expiry of the hot copy cannot hide cold facts.
insert into public.semantic_source_ids516(id_block,partition_name,writer_xid,ids)
select e.event_id/65536,c.relname,'0',range_agg(int8range(e.event_id,e.event_id,'[]'))
from (
    select tableoid as partition_oid,event_id,time_created_utc from public.event_hot
        where source_sha256 is not null and method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
    union all
    select tableoid,event_id,time_created_utc from public.event_cold_facts
        where source_sha256 is not null and method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
) e join pg_class c on c.oid=e.partition_oid
where e.event_id>0 group by 1,2;

create view public.semantic_source_partitions516 as
select c.relname::text as partition_name from pg_inherits i
join pg_class c on c.oid=i.inhrelid
where i.inhparent in ('public.event_hot'::regclass,'public.event_cold_facts'::regclass)
  and c.relnamespace='public'::regnamespace and not i.inhdetachpending;
revoke all on public.semantic_source_partitions516 from public;

create function public.semantic_pending_ids516(p_undecided int8multirange,p_limit integer) returns setof bigint
language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
declare available int8multirange; span int8range; event bigint; remaining integer:=p_limit;
begin
    if remaining not between 1 and 500 then
        raise exception 'semantic_pending_ids516_limit' using errcode='22023';
    end if;
    for available in
        select range_agg(s.ids) from public.semantic_source_ids516 s
        join public.semantic_source_partitions516 p using(partition_name)
        group by s.id_block order by s.id_block
    loop
        -- Expand only IDs observed in this source block. The exact view
        -- recheck handles rows removed or superseded within a live partition.
        for span in select r from unnest(available*p_undecided) r order by lower(r) loop
            for event in
                select e.id from public.semantic_event_source355 e
                where e.id>=lower(span) and e.id<=coalesce(upper(span)-1,9223372036854775807)
                order by e.id limit remaining
            loop
                return next event;
                remaining:=remaining-1;
            end loop;
            if remaining=0 then return; end if;
        end loop;
    end loop;
end $$;
revoke all on function public.semantic_pending_ids516(int8multirange,integer) from public;
grant execute on function public.semantic_pending_ids516(int8multirange,integer) to adlog_semantic_worker,adlog_storage_worker;

-- Expiry already holds the partition DDL fence. Consolidate committed writer
-- entries and reclaim dropped partitions. Concurrent publications add their
-- own rows, which are either moved in this pass or left for the next one.
create function public.compact_semantic_source516() returns void
language sql set search_path=pg_catalog,pg_temp as $$
    delete from public.semantic_source_ids516 s
    where not exists(select 1 from public.semantic_source_partitions516 p where p.partition_name=s.partition_name);
    with published as (
        delete from public.semantic_source_ids516 where writer_xid<>'0' returning id_block,partition_name,ids
    )
    insert into public.semantic_source_ids516 as source(id_block,partition_name,writer_xid,ids)
    select id_block,partition_name,'0',range_agg(ids) from published group by 1,2
    on conflict(id_block,partition_name,writer_xid) do update set ids=source.ids+excluded.ids;
$$;
revoke all on function public.compact_semantic_source516() from public;

do $$ declare definition text; patched text; begin
    select pg_get_functiondef('public.expire_short_storage_partitions342(timestamptz,timestamptz,timestamptz)'::regprocedure) into strict definition;
    patched:=replace(definition,$old$    return next;$old$,$new$    perform public.compact_semantic_source516(); -- semantic_pending_source516
    return next;$new$);
    if patched=definition then raise exception 'semantic_pending_source516_expiry_shape' using errcode='55000'; end if;
    execute patched;
end $$;

insert into public.schema_migrations(version,name) values(516,'semantic_pending_source');
reset role;
commit;
