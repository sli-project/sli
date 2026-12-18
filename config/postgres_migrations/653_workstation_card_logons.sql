-- Build the leaf indexes using the same autocommit pattern as migration 357.
select pg_advisory_lock(hashtext('sli_workstation_card_logons653'));
begin;
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=647 and name='password_freeze_page')
       or exists(select 1 from public.schema_migrations where version>=653) then
        raise exception 'workstation_card_logons653_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Ordinary interactive and service logons with complete native identities
-- can be read from the compact key. Everything else uses the original fields.
-- Bound the uncompressed method and the extra keys to protect B-tree inserts.
create or replace function public.ws_card_local653(k integer,m jsonb,f jsonb,o jsonb,s text)
returns boolean language sql immutable parallel safe set search_path=pg_catalog,pg_temp as $$
    select coalesce(k=4624 and m->>'$provider'='Microsoft-Windows-Security-Auditing'
        and coalesce(o->>'LogonType',m->>'LogonType',f->>'LogonType') in ('2','5')
        and (f->>'TargetLogonId' is null or f->>'TargetLinkedLogonId' in ('','-','0','0x0'))
        and btrim(m#>>'{$principals,TargetUserSid}') not in ('','-','—','S-1-0-0')
        and btrim(m#>>'{$principals,TargetUserName}') not in ('','-','—')
        and btrim(m#>>'{$principals,TargetDomainName}') not in ('','-','—')
        and (btrim(m#>>'{$principals,IpAddress}') not in ('','-','—')
            or s is null and not ((m->'$principals') ?| array['IpAddress','ClientAddress','SourceNetworkAddress','WorkstationName','Workstation'])
                and not (m ?| array['IpAddress','ClientAddress','SourceNetworkAddress','WorkstationName','Workstation'])
                and not (f ?| array['IpAddress','ClientAddress','SourceNetworkAddress','WorkstationName','Workstation']))
        and pg_column_size(jsonb_build_array(m,f,o))::bigint
            + octet_length(m#>>'{$principals,TargetUserSid}')
            + octet_length(m#>>'{$principals,TargetUserName}')
            + octet_length(m#>>'{$principals,TargetDomainName}')
            + coalesce(octet_length(m#>>'{$principals,IpAddress}'),0)
            + coalesce(octet_length(m#>>'{$origin,source_instance_id}'),0)
            + coalesce(octet_length(m->>'$server_id'),0) <= 2304,false)
$$;
revoke all on function public.ws_card_local653(integer,jsonb,jsonb,jsonb,text) from public;
grant execute on function public.ws_card_local653(integer,jsonb,jsonb,jsonb,text) to adlog_user;

create index if not exists ws_card_logon653 on only public.event_hot
    (domain_id,(method#>>'{$origin,source_instance_id}'),(method->>'$server_id'),time_created_utc,
        (coalesce(outcome->>'LogonType',method->>'LogonType',fields->>'LogonType')),
        (btrim(method#>>'{$principals,TargetUserName}')),(btrim(method#>>'{$principals,TargetDomainName}')),
        (btrim(method#>>'{$principals,TargetUserSid}')),(btrim(method#>>'{$principals,IpAddress}')))
    include(event_id,method,fields,outcome)
    where method#>>'{$origin,plugin_id}'='sli.workstations' and method->>'$channel'='Security'
        and event_kind in (4624,4625) and public.ws_card_local653(event_kind,method,fields,outcome,source);
create index if not exists ws_card_other653 on only public.event_hot
    (domain_id,(method#>>'{$origin,source_instance_id}'),(method->>'$server_id'),time_created_utc)
    where method#>>'{$origin,plugin_id}'='sli.workstations' and method->>'$channel'='Security'
        and event_kind in (4624,4625) and not public.ws_card_local653(event_kind,method,fields,outcome,source);
commit;
set role adlog_storage_owner;
-- An interrupted concurrent build may leave an invalid unattached leaf index.
select format('drop index concurrently %s',leaf.indexrelid::regclass)
from pg_index i join pg_class parent_idx on parent_idx.oid=i.indexrelid
join pg_inherits t on t.inhparent=i.indrelid
join pg_class child on child.oid=t.inhrelid
join pg_class child_idx on child_idx.relnamespace=child.relnamespace
    and child_idx.relname='ws653_'||parent_idx.relname||'_'||child.relname
join pg_index leaf on leaf.indexrelid=child_idx.oid and leaf.indrelid=child.oid
where i.indexrelid in ('public.ws_card_logon653'::regclass,'public.ws_card_other653'::regclass)
    and not (leaf.indisvalid and leaf.indisready)
    and not exists(select 1 from pg_inherits a where a.inhrelid=leaf.indexrelid)
order by child.oid,parent_idx.oid
\gexec

select format('create index concurrently if not exists %I on %s%s',
    'ws653_'||parent_idx.relname||'_'||child.relname,child.oid::regclass,
    substring(pg_get_indexdef(i.indexrelid) from ' USING .*$'))
from pg_index i join pg_class parent_idx on parent_idx.oid=i.indexrelid
join pg_inherits t on t.inhparent=i.indrelid
join pg_class child on child.oid=t.inhrelid
where i.indexrelid in ('public.ws_card_logon653'::regclass,'public.ws_card_other653'::regclass)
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
        select i.indexrelid, child.relnamespace, 'ws653_'||parent_idx.relname||'_'||child.relname as leaf_name
        from pg_index i join pg_class parent_idx on parent_idx.oid=i.indexrelid
        join pg_inherits t on t.inhparent=i.indrelid
        join pg_class child on child.oid=t.inhrelid
        where i.indexrelid in ('public.ws_card_logon653'::regclass,'public.ws_card_other653'::regclass)
            and not exists(select 1 from pg_inherits a join pg_index leaf on leaf.indexrelid=a.inhrelid
                           where a.inhparent=i.indexrelid and leaf.indrelid=child.oid)
        order by child.oid,parent_idx.oid
    loop
        execute format('alter index %s attach partition %I.%I',pair.indexrelid::regclass,
            pair.relnamespace::regnamespace::text,pair.leaf_name);
    end loop;
    if exists(select 1 from pg_index i where (i.indexrelid in ('public.ws_card_logon653'::regclass,'public.ws_card_other653'::regclass)) and not (i.indisvalid and i.indisready)) then
        raise exception 'workstation_card_logons653_invalid' using errcode='55000';
    end if;
end $$;
insert into public.schema_migrations(version,name) values(653,'workstation_card_logons');
reset role;
commit;
select pg_advisory_unlock(hashtext('sli_workstation_card_logons653'));
