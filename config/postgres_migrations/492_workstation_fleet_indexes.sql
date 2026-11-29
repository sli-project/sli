-- Build the leaf indexes using the same autocommit pattern as migration 357.
select pg_advisory_lock(hashtext('sli_workstation_fleet_indexes492'));
begin;
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=467 and name='problem_notification_freshness')
       or exists(select 1 from public.schema_migrations where version>=492) then
        raise exception 'workstation_fleet_indexes492_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Bucket by executable name. The reader still checks the full program key and
-- applies the existing ranking rules. Folding can add candidates to a bucket.
create or replace function public.workstation_program_bucket492(path text) returns text
language sql immutable strict parallel safe set search_path=pg_catalog,pg_temp as $$
    select md5(translate(
        casefold(reverse(split_part(reverse(replace(
            btrim(path,U&'\0009\000A\000B\000C\000D\0020\0085\00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000'),
            chr(92),'/')),'/',1)) collate pg_catalog.pg_unicode_fast),
        U&'\0131\0307','i'))
$$;

create index if not exists ws_fleet_hot_event492 on only public.event_hot
    (domain_id,(method#>>'{$origin,source_instance_id}'),(method->>'$server_id'),(method->>'$channel'),event_kind,time_created_utc,event_id)
    where method#>>'{$origin,plugin_id}'='sli.workstations';
create index if not exists ws_fleet_hot_unsigned492 on only public.event_hot
    (domain_id,(method#>>'{$origin,source_instance_id}'),(method->>'$server_id'),(method->>'$channel'),time_created_utc)
    where method#>>'{$origin,plugin_id}'='sli.workstations' and event_kind=4688 and fields->>'ProcessSignatureStatus'='unsigned';
create index if not exists ws_fleet_hot_program492 on only public.event_hot
    (domain_id,(method#>>'{$origin,source_instance_id}'),(method->>'$server_id'),(method->>'$channel'),(public.workstation_program_bucket492(fields->>'NewProcessName')),time_created_utc)
    where method#>>'{$origin,plugin_id}'='sli.workstations' and event_kind=4688;
create index if not exists ws_fleet_cold_event492 on only public.event_cold_facts
    (domain_id,(method#>>'{$origin,source_instance_id}'),(method->>'$server_id'),(method->>'$channel'),event_kind,time_created_utc,event_id)
    where method#>>'{$origin,plugin_id}'='sli.workstations';
create index if not exists ws_fleet_cold_unsigned492 on only public.event_cold_facts
    (domain_id,(method#>>'{$origin,source_instance_id}'),(method->>'$server_id'),(method->>'$channel'),time_created_utc)
    where method#>>'{$origin,plugin_id}'='sli.workstations' and event_kind=4688 and fields->>'ProcessSignatureStatus'='unsigned';
create index if not exists ws_fleet_cold_program492 on only public.event_cold_facts
    (domain_id,(method#>>'{$origin,source_instance_id}'),(method->>'$server_id'),(method->>'$channel'),(public.workstation_program_bucket492(fields->>'NewProcessName')),time_created_utc)
    where method#>>'{$origin,plugin_id}'='sli.workstations' and event_kind=4688;
create index if not exists ws_fleet_daily_event492 on only public.event_cold_daily
    (domain_id,(method#>>'{$origin,source_instance_id}'),(method->>'$server_id'),(method->>'$channel'),event_kind,last_seen_utc)
    where method#>>'{$origin,plugin_id}'='sli.workstations';
commit;
set role adlog_storage_owner;

select format('drop index concurrently %s',i.indexrelid::regclass)
from pg_index i where i.indexrelid=to_regclass('public.ws_fleet_issue492') and not (i.indisvalid and i.indisready)
\gexec
create index concurrently if not exists ws_fleet_issue492 on public.sli_agent_audit(target,id desc)
    include(actor,occurred_at) where action='issue';

-- An interrupted concurrent build may leave an invalid unattached leaf index.
select format('drop index concurrently %s',leaf.indexrelid::regclass)
from pg_index i join pg_class parent_idx on parent_idx.oid=i.indexrelid
join pg_inherits t on t.inhparent=i.indrelid
join pg_class child on child.oid=t.inhrelid
join pg_class child_idx on child_idx.relnamespace=child.relnamespace
    and child_idx.relname='ws492_'||parent_idx.relname||'_'||child.relname
join pg_index leaf on leaf.indexrelid=child_idx.oid and leaf.indrelid=child.oid
where i.indexrelid in (
        'public.ws_fleet_hot_event492'::regclass,
        'public.ws_fleet_hot_unsigned492'::regclass,
        'public.ws_fleet_hot_program492'::regclass,
        'public.ws_fleet_cold_event492'::regclass,
        'public.ws_fleet_cold_unsigned492'::regclass,
        'public.ws_fleet_cold_program492'::regclass,
        'public.ws_fleet_daily_event492'::regclass)
    and not (leaf.indisvalid and leaf.indisready)
    and not exists(select 1 from pg_inherits a where a.inhrelid=leaf.indexrelid)
order by child.oid,parent_idx.oid
\gexec

select format('create index concurrently if not exists %I on %s%s',
    'ws492_'||parent_idx.relname||'_'||child.relname,child.oid::regclass,
    substring(pg_get_indexdef(i.indexrelid) from ' USING .*$'))
from pg_index i join pg_class parent_idx on parent_idx.oid=i.indexrelid
join pg_inherits t on t.inhparent=i.indrelid
join pg_class child on child.oid=t.inhrelid
where i.indexrelid in (
        'public.ws_fleet_hot_event492'::regclass,
        'public.ws_fleet_hot_unsigned492'::regclass,
        'public.ws_fleet_hot_program492'::regclass,
        'public.ws_fleet_cold_event492'::regclass,
        'public.ws_fleet_cold_unsigned492'::regclass,
        'public.ws_fleet_cold_program492'::regclass,
        'public.ws_fleet_daily_event492'::regclass)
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
        select i.indexrelid, child.relnamespace, 'ws492_'||parent_idx.relname||'_'||child.relname as leaf_name
        from pg_index i join pg_class parent_idx on parent_idx.oid=i.indexrelid
        join pg_inherits t on t.inhparent=i.indrelid
        join pg_class child on child.oid=t.inhrelid
        where i.indexrelid in (
        'public.ws_fleet_hot_event492'::regclass,
        'public.ws_fleet_hot_unsigned492'::regclass,
        'public.ws_fleet_hot_program492'::regclass,
        'public.ws_fleet_cold_event492'::regclass,
        'public.ws_fleet_cold_unsigned492'::regclass,
        'public.ws_fleet_cold_program492'::regclass,
        'public.ws_fleet_daily_event492'::regclass)
            and not exists(select 1 from pg_inherits a join pg_index leaf on leaf.indexrelid=a.inhrelid
                           where a.inhparent=i.indexrelid and leaf.indrelid=child.oid)
        order by child.oid,parent_idx.oid
    loop
        execute format('alter index %s attach partition %I.%I',pair.indexrelid::regclass,
            pair.relnamespace::regnamespace::text,pair.leaf_name);
    end loop;
    if exists(select 1 from pg_index i where (i.indexrelid in (
        'public.ws_fleet_hot_event492'::regclass,
        'public.ws_fleet_hot_unsigned492'::regclass,
        'public.ws_fleet_hot_program492'::regclass,
        'public.ws_fleet_cold_event492'::regclass,
        'public.ws_fleet_cold_unsigned492'::regclass,
        'public.ws_fleet_cold_program492'::regclass,
        'public.ws_fleet_daily_event492'::regclass)
        or i.indexrelid='public.ws_fleet_issue492'::regclass) and not (i.indisvalid and i.indisready)) then
        raise exception 'workstation_fleet_indexes492_invalid' using errcode='55000';
    end if;
end $$;
insert into public.schema_migrations(version,name) values(492,'workstation_fleet_indexes');
reset role;
commit;
select pg_advisory_unlock(hashtext('sli_workstation_fleet_indexes492'));
