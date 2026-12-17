-- Build the leaf indexes using the same autocommit pattern as migration 357.
select pg_advisory_lock(hashtext('sli_workstation_event_time641'));
begin;
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=638 and name='file_audit_root_receipts')
       or exists(select 1 from public.schema_migrations where version>=641) then
        raise exception 'workstation_event_time641_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- The fleet indexes put event_kind before time. The all-events page
-- needs ordered timestamps without constraining the event kind.
-- Only the per-channel seek explicitly tests for the channel key. Keep
-- these indexes out of kind-filtered plans that would scan every launch.
create index if not exists ws_hot_latest641 on only public.event_hot
    (domain_id,(method#>>'{$origin,source_instance_id}'),(method->>'$server_id'),(method->>'$channel'),time_created_utc desc)
    where method#>>'{$origin,plugin_id}'='sli.workstations' and method ? '$channel';
create index if not exists ws_cold_latest641 on only public.event_cold_facts
    (domain_id,(method#>>'{$origin,source_instance_id}'),(method->>'$server_id'),(method->>'$channel'),time_created_utc desc)
    where method#>>'{$origin,plugin_id}'='sli.workstations' and method ? '$channel';
commit;
set role adlog_storage_owner;
-- An interrupted concurrent build may leave an invalid unattached leaf index.
select format('drop index concurrently %s',leaf.indexrelid::regclass)
from pg_index i join pg_class parent_idx on parent_idx.oid=i.indexrelid
join pg_inherits t on t.inhparent=i.indrelid
join pg_class child on child.oid=t.inhrelid
join pg_class child_idx on child_idx.relnamespace=child.relnamespace
    and child_idx.relname='ws641_'||parent_idx.relname||'_'||child.relname
join pg_index leaf on leaf.indexrelid=child_idx.oid and leaf.indrelid=child.oid
where i.indexrelid in ('public.ws_hot_latest641'::regclass,'public.ws_cold_latest641'::regclass)
    and not (leaf.indisvalid and leaf.indisready)
    and not exists(select 1 from pg_inherits a where a.inhrelid=leaf.indexrelid)
order by child.oid,parent_idx.oid
\gexec

select format('create index concurrently if not exists %I on %s%s',
    'ws641_'||parent_idx.relname||'_'||child.relname,child.oid::regclass,
    substring(pg_get_indexdef(i.indexrelid) from ' USING .*$'))
from pg_index i join pg_class parent_idx on parent_idx.oid=i.indexrelid
join pg_inherits t on t.inhparent=i.indrelid
join pg_class child on child.oid=t.inhrelid
where i.indexrelid in ('public.ws_hot_latest641'::regclass,'public.ws_cold_latest641'::regclass)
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
        select i.indexrelid, child.relnamespace, 'ws641_'||parent_idx.relname||'_'||child.relname as leaf_name
        from pg_index i join pg_class parent_idx on parent_idx.oid=i.indexrelid
        join pg_inherits t on t.inhparent=i.indrelid
        join pg_class child on child.oid=t.inhrelid
        where i.indexrelid in ('public.ws_hot_latest641'::regclass,'public.ws_cold_latest641'::regclass)
            and not exists(select 1 from pg_inherits a join pg_index leaf on leaf.indexrelid=a.inhrelid
                           where a.inhparent=i.indexrelid and leaf.indrelid=child.oid)
        order by child.oid,parent_idx.oid
    loop
        execute format('alter index %s attach partition %I.%I',pair.indexrelid::regclass,
            pair.relnamespace::regnamespace::text,pair.leaf_name);
    end loop;
    if exists(select 1 from pg_index i where (i.indexrelid in ('public.ws_hot_latest641'::regclass,'public.ws_cold_latest641'::regclass)) and not (i.indisvalid and i.indisready)) then
        raise exception 'workstation_event_time641_invalid' using errcode='55000';
    end if;
end $$;
insert into public.schema_migrations(version,name) values(641,'workstation_event_time');
reset role;
commit;
select pg_advisory_unlock(hashtext('sli_workstation_event_time641'));
