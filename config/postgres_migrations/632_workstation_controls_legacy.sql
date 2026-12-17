-- Build the leaf indexes using the same autocommit pattern as migration 357.
select pg_advisory_lock(hashtext('sli_workstation_controls_legacy632'));
begin;
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=629 and name='journal_codes')
       or exists(select 1 from public.schema_migrations where version>=632) then
        raise exception 'workstation_controls_legacy632_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Admitted facts have a hot twin until its daily partition expires. Keep the
-- fallback for legacy facts without provenance independent of launch volume.
create index if not exists ws_controls_legacy632 on only public.event_cold_facts
    (domain_id,(method#>>'{$origin,source_instance_id}'),(method->>'$server_id'),event_kind,time_created_utc,event_id)
    where method#>>'{$origin,plugin_id}'='sli.workstations' and source_sha256 is null;
commit;
set role adlog_storage_owner;
-- An interrupted concurrent build may leave an invalid unattached leaf index.
select format('drop index concurrently %s',leaf.indexrelid::regclass)
from pg_index i join pg_class parent_idx on parent_idx.oid=i.indexrelid
join pg_inherits t on t.inhparent=i.indrelid
join pg_class child on child.oid=t.inhrelid
join pg_class child_idx on child_idx.relnamespace=child.relnamespace
    and child_idx.relname='ws632_'||parent_idx.relname||'_'||child.relname
join pg_index leaf on leaf.indexrelid=child_idx.oid and leaf.indrelid=child.oid
where i.indexrelid = 'public.ws_controls_legacy632'::regclass
    and not (leaf.indisvalid and leaf.indisready)
    and not exists(select 1 from pg_inherits a where a.inhrelid=leaf.indexrelid)
order by child.oid,parent_idx.oid
\gexec

select format('create index concurrently if not exists %I on %s%s',
    'ws632_'||parent_idx.relname||'_'||child.relname,child.oid::regclass,
    substring(pg_get_indexdef(i.indexrelid) from ' USING .*$'))
from pg_index i join pg_class parent_idx on parent_idx.oid=i.indexrelid
join pg_inherits t on t.inhparent=i.indrelid
join pg_class child on child.oid=t.inhrelid
where i.indexrelid = 'public.ws_controls_legacy632'::regclass
    and not exists(select 1 from pg_inherits a join pg_index leaf on leaf.indexrelid=a.inhrelid
                   where a.inhparent=i.indexrelid and leaf.indrelid=child.oid)
order by child.oid,parent_idx.oid
\gexec
reset role;

begin;
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
set local role adlog_storage_owner;
do $$
declare pair record;
begin
    for pair in
        select i.indexrelid, child.relnamespace, 'ws632_'||parent_idx.relname||'_'||child.relname as leaf_name
        from pg_index i join pg_class parent_idx on parent_idx.oid=i.indexrelid
        join pg_inherits t on t.inhparent=i.indrelid
        join pg_class child on child.oid=t.inhrelid
        where i.indexrelid = 'public.ws_controls_legacy632'::regclass
            and not exists(select 1 from pg_inherits a join pg_index leaf on leaf.indexrelid=a.inhrelid
                           where a.inhparent=i.indexrelid and leaf.indrelid=child.oid)
        order by child.oid,parent_idx.oid
    loop
        execute format('alter index %s attach partition %I.%I',pair.indexrelid::regclass,
            pair.relnamespace::regnamespace::text,pair.leaf_name);
    end loop;
    if exists(select 1 from pg_index i where (i.indexrelid = 'public.ws_controls_legacy632'::regclass) and not (i.indisvalid and i.indisready)) then
        raise exception 'workstation_controls_legacy632_invalid' using errcode='55000';
    end if;
end $$;
-- Plan the id lookup only when a fallback row actually needs it. Expanding
-- all hot partitions twice during planning is costly even with zero candidates.
create function public.ws_controls_has_hot632(p_id bigint, p_boundary timestamptz)
returns boolean language plpgsql stable strict security invoker
set search_path=pg_catalog,pg_temp
-- Avoid a fresh partition plan for each of the first five candidates.
set plan_cache_mode=force_generic_plan as $$
begin
    return exists(select 1 from public.event_hot h
                  where h.event_id=p_id and h.time_created_utc>=p_boundary);
end $$;
revoke all on function public.ws_controls_has_hot632(bigint,timestamptz) from public;
grant execute on function public.ws_controls_has_hot632(bigint,timestamptz) to adlog_user;

insert into public.schema_migrations(version,name) values(632,'workstation_controls_legacy');
reset role;
commit;
select pg_advisory_unlock(hashtext('sli_workstation_controls_legacy632'));
