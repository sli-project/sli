-- Add composite cold-event indexes for AdAccountEvents reads and replace
-- semantic_finding_in_domains_v265 packet-inbox scans with a trigger-maintained
-- file-audit source host lookup.
select pg_advisory_lock(hashtext('sli_cold_idx_and_domain_cache624'));
begin;
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=623 and name='qw_signal_prune_fixes')
       or exists(select 1 from public.schema_migrations where version>=624)
       or to_regprocedure('public.semantic_finding_in_domains_v265(bigint,bigint[])') is null
       or to_regclass('public.file_audit_receipt_sources624') is not null then
        raise exception 'cold_idx_and_domain_cache624_preflight' using errcode='55070';
    end if;
end $$;
set local role adlog_storage_owner;
set local lock_timeout='2s';

create index if not exists event_cold_facts_domain_kind_time624
    on only public.event_cold_facts(domain_id,event_kind,time_created_utc desc);
create index if not exists event_cold_daily_domain_kind_day624
    on only public.event_cold_daily(domain_id,event_kind,day desc);
set local lock_timeout to default;
commit;

set role adlog_storage_owner;
set lock_timeout='2s';

-- A cancelled concurrent build leaves an invalid index. Rebuild only unattached leaves.
select format('drop index concurrently %s',leaf.indexrelid::regclass)
from pg_index i
join pg_inherits t on t.inhparent=i.indrelid
join pg_class child on child.oid=t.inhrelid
join pg_class leaf_cls on leaf_cls.relnamespace=child.relnamespace
    and leaf_cls.relname=case i.indexrelid
        when 'public.event_cold_facts_domain_kind_time624'::regclass then 'ecf624_'||child.relname
        else 'ecd624_'||child.relname end
join pg_index leaf on leaf.indexrelid=leaf_cls.oid and leaf.indrelid=child.oid
where i.indexrelid in (
        'public.event_cold_facts_domain_kind_time624'::regclass,
        'public.event_cold_daily_domain_kind_day624'::regclass)
  and not (leaf.indisvalid and leaf.indisready)
  and not exists(select 1 from pg_inherits a where a.inhrelid=leaf.indexrelid)
order by i.indexrelid,child.oid
\gexec

select format('create index concurrently if not exists %I on %s%s',
    case i.indexrelid
        when 'public.event_cold_facts_domain_kind_time624'::regclass then 'ecf624_'||child.relname
        else 'ecd624_'||child.relname end,
    child.oid::regclass,
    substring(pg_get_indexdef(i.indexrelid) from ' USING .*$'))
from pg_index i
join pg_inherits t on t.inhparent=i.indrelid
join pg_class child on child.oid=t.inhrelid
where i.indexrelid in (
        'public.event_cold_facts_domain_kind_time624'::regclass,
        'public.event_cold_daily_domain_kind_day624'::regclass)
  and not exists(select 1 from pg_inherits a join pg_index leaf on leaf.indexrelid=a.inhrelid
      where a.inhparent=i.indexrelid and leaf.indrelid=child.oid)
order by i.indexrelid,child.oid
\gexec
reset role;
reset lock_timeout;

begin;
set local role adlog_storage_owner;
set local lock_timeout='2s';
set local statement_timeout='10s';
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
do $$
declare pair record;
begin
    for pair in
        select i.indexrelid,child.relnamespace,
            case i.indexrelid
                when 'public.event_cold_facts_domain_kind_time624'::regclass then 'ecf624_'||child.relname
                else 'ecd624_'||child.relname end as leaf_name
        from pg_index i
        join pg_inherits t on t.inhparent=i.indrelid
        join pg_class child on child.oid=t.inhrelid
        where i.indexrelid in (
                'public.event_cold_facts_domain_kind_time624'::regclass,
                'public.event_cold_daily_domain_kind_day624'::regclass)
          and not exists(select 1 from pg_inherits a join pg_index leaf on leaf.indexrelid=a.inhrelid
              where a.inhparent=i.indexrelid and leaf.indrelid=child.oid)
        order by i.indexrelid,child.oid
    loop
        execute format('alter index %s attach partition %I.%I',
            pair.indexrelid::regclass,pair.relnamespace::regnamespace::text,pair.leaf_name);
    end loop;
    if exists(
        select 1 from pg_index i
        where i.indexrelid in (
                'public.event_cold_facts_domain_kind_time624'::regclass,
                'public.event_cold_daily_domain_kind_day624'::regclass)
          and not (i.indisvalid and i.indisready)
    ) then
        raise exception 'cold_idx_and_domain_cache624_index_invalid' using errcode='55070';
    end if;
end $$;
set local statement_timeout to default;
set local lock_timeout='5s';

-- Match ReceiptRetention's lock order before backfilling and attaching triggers.
lock table public.sli_agent_packet_inbox,public.sli_agent_receipts in share row exclusive mode;

create table public.domain_cache_restore624(
    definition text not null,
    owner_oid oid not null,
    acl aclitem[],
    security_definer boolean not null,
    settings text[],
    installed_definition text
);
revoke all on public.domain_cache_restore624 from public,adlog_user,adlog_semantic_worker,adlog_storage_worker;
insert into public.domain_cache_restore624(definition,owner_oid,acl,security_definer,settings)
select pg_get_functiondef(oid),proowner,proacl,prosecdef,proconfig
from pg_proc
where oid='public.semantic_finding_in_domains_v265(bigint,bigint[])'::regprocedure;

-- Keep only committed, imported file-audit packet header sources in a narrow
-- indexable table without FKs so retention deletes never block on this cache.
create table public.file_audit_receipt_sources624 (
    packet_id uuid primary key,
    agent_id uuid not null,
    source_instance_id text not null,
    source_generation text not null,
    source_host text
);
revoke all on public.file_audit_receipt_sources624 from public,adlog_user,adlog_semantic_worker,adlog_storage_worker;

insert into public.file_audit_receipt_sources624(packet_id,agent_id,source_instance_id,source_generation,source_host)
select receipt.packet_id,receipt.agent_id,
       receipt.envelope->>'source_instance_id',receipt.envelope->>'generation',
       lower(inbox.packet#>>'{header,source}')
from public.sli_agent_receipts receipt
join public.sli_agent_packet_inbox inbox on inbox.packet_id=receipt.packet_id
where receipt.module_id='sli.file-audit'
  and receipt.receipt->>'status'='committed'
  and inbox.imported_at is not null
  and inbox.envelope=receipt.envelope
  and receipt.envelope->>'source_instance_id' is not null
  and receipt.envelope->>'generation' is not null;

create index file_audit_receipt_sources_lookup624
    on public.file_audit_receipt_sources624(agent_id,source_instance_id,source_generation,source_host asc nulls first);
analyze public.file_audit_receipt_sources624;

create table public.file_audit_source_hosts624 (
    agent_id uuid not null,
    source_instance_id text not null,
    source_generation text not null,
    source_host text,
    packet_count bigint not null check(packet_count>0),
    constraint file_audit_source_hosts_key624
        unique nulls not distinct (agent_id,source_instance_id,source_generation,source_host)
);
revoke all on public.file_audit_source_hosts624 from public,adlog_user,adlog_semantic_worker,adlog_storage_worker;

insert into public.file_audit_source_hosts624(agent_id,source_instance_id,source_generation,source_host,packet_count)
select agent_id,source_instance_id,source_generation,source_host,count(*)
from public.file_audit_receipt_sources624
group by agent_id,source_instance_id,source_generation,source_host;
analyze public.file_audit_source_hosts624;

create index finding_evidence_source_bindings_scope624
    on public.finding_evidence_source_bindings(installation_id,plugin_id,source_instance_id,source_generation,collection_scope_id,storage_kind);

create function public.sync_file_audit_source_host624() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    if tg_op='TRUNCATE' then
        truncate public.file_audit_source_hosts624;
        return null;
    end if;
    if tg_op='UPDATE' and (old.agent_id,old.source_instance_id,old.source_generation,old.source_host)
        is not distinct from (new.agent_id,new.source_instance_id,new.source_generation,new.source_host) then
        return null;
    end if;
    if tg_op in ('DELETE','UPDATE') then
        delete from public.file_audit_source_hosts624
        where agent_id=old.agent_id and source_instance_id=old.source_instance_id
          and source_generation=old.source_generation and source_host is not distinct from old.source_host
          and packet_count<=1;
        if not found then
            update public.file_audit_source_hosts624
            set packet_count=packet_count-1
            where agent_id=old.agent_id and source_instance_id=old.source_instance_id
              and source_generation=old.source_generation and source_host is not distinct from old.source_host;
        end if;
    end if;
    if tg_op in ('INSERT','UPDATE') then
        insert into public.file_audit_source_hosts624(agent_id,source_instance_id,source_generation,source_host,packet_count)
        values(new.agent_id,new.source_instance_id,new.source_generation,new.source_host,1)
        on conflict on constraint file_audit_source_hosts_key624
        do update set packet_count=file_audit_source_hosts624.packet_count+1;
    end if;
    return null;
end $$;
revoke all on function public.sync_file_audit_source_host624() from public,adlog_user,adlog_semantic_worker,adlog_storage_worker;
create trigger sync_file_audit_source_host_row624
    after insert or update or delete on public.file_audit_receipt_sources624
    for each row execute function public.sync_file_audit_source_host624();
create trigger truncate_file_audit_source_host624
    after truncate on public.file_audit_receipt_sources624
    for each statement execute function public.sync_file_audit_source_host624();

create function public.sync_file_audit_receipt_source624() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare
    r record;
    v_imported timestamptz;
    v_inbox_envelope jsonb;
    v_host text;
begin
    if tg_op='TRUNCATE' then
        truncate public.file_audit_receipt_sources624;
    elsif tg_op='DELETE' then
        delete from public.file_audit_receipt_sources624 where packet_id=old.packet_id;
    elsif tg_table_name='sli_agent_receipts' then
        if tg_op='UPDATE' and old.packet_id is distinct from new.packet_id then
            delete from public.file_audit_receipt_sources624 where packet_id=old.packet_id;
        end if;
        if new.module_id='sli.file-audit'
           and new.receipt->>'status'='committed'
           and new.envelope->>'source_instance_id' is not null
           and new.envelope->>'generation' is not null then
            select i.imported_at,i.envelope,lower(i.packet#>>'{header,source}')
            into v_imported,v_inbox_envelope,v_host
            from public.sli_agent_packet_inbox i where i.packet_id=new.packet_id;
            if found and v_imported is not null and v_inbox_envelope=new.envelope then
                insert into public.file_audit_receipt_sources624(
                    packet_id,agent_id,source_instance_id,source_generation,source_host)
                values(new.packet_id,new.agent_id,
                    new.envelope->>'source_instance_id',new.envelope->>'generation',v_host)
                on conflict(packet_id) do update set
                    agent_id=excluded.agent_id,
                    source_instance_id=excluded.source_instance_id,
                    source_generation=excluded.source_generation,
                    source_host=excluded.source_host;
            else
                delete from public.file_audit_receipt_sources624 where packet_id=new.packet_id;
            end if;
        else
            delete from public.file_audit_receipt_sources624 where packet_id=new.packet_id;
        end if;
    else
        if tg_op='UPDATE' and old.packet_id is distinct from new.packet_id then
            delete from public.file_audit_receipt_sources624 where packet_id=old.packet_id;
        end if;
        if new.imported_at is null or new.envelope->>'module_id' is distinct from 'sli.file-audit' then
            delete from public.file_audit_receipt_sources624 where packet_id=new.packet_id;
        else
            select rcpt.agent_id,rcpt.module_id,rcpt.envelope,rcpt.receipt
            into r
            from public.sli_agent_receipts rcpt where rcpt.packet_id=new.packet_id for share;
            if found and r.module_id='sli.file-audit'
               and r.receipt->>'status'='committed'
               and r.envelope=new.envelope
               and r.envelope->>'source_instance_id' is not null
               and r.envelope->>'generation' is not null then
                insert into public.file_audit_receipt_sources624(
                    packet_id,agent_id,source_instance_id,source_generation,source_host)
                values(new.packet_id,r.agent_id,
                    r.envelope->>'source_instance_id',r.envelope->>'generation',
                    lower(new.packet#>>'{header,source}'))
                on conflict(packet_id) do update set
                    agent_id=excluded.agent_id,
                    source_instance_id=excluded.source_instance_id,
                    source_generation=excluded.source_generation,
                    source_host=excluded.source_host;
            else
                delete from public.file_audit_receipt_sources624 where packet_id=new.packet_id;
            end if;
        end if;
    end if;
    return null;
end $$;
revoke all on function public.sync_file_audit_receipt_source624() from public,adlog_user,adlog_semantic_worker,adlog_storage_worker;

create trigger sync_file_audit_receipt_source_inbox_ins624
    after insert on public.sli_agent_packet_inbox
    for each row when (new.imported_at is not null and new.envelope->>'module_id'='sli.file-audit')
    execute function public.sync_file_audit_receipt_source624();
create trigger sync_file_audit_receipt_source_inbox_upd624
    after update of imported_at,packet_id,envelope,packet on public.sli_agent_packet_inbox
    for each row when (new.envelope->>'module_id'='sli.file-audit' or old.envelope->>'module_id'='sli.file-audit')
    execute function public.sync_file_audit_receipt_source624();
create trigger sync_file_audit_receipt_source_inbox_del624
    after delete on public.sli_agent_packet_inbox
    for each row when (old.envelope->>'module_id'='sli.file-audit')
    execute function public.sync_file_audit_receipt_source624();
create trigger truncate_file_audit_receipt_source_inbox624
    after truncate on public.sli_agent_packet_inbox
    for each statement execute function public.sync_file_audit_receipt_source624();

create trigger sync_file_audit_receipt_source_rcpt_ins624
    after insert on public.sli_agent_receipts
    for each row when (new.module_id='sli.file-audit')
    execute function public.sync_file_audit_receipt_source624();
create trigger sync_file_audit_receipt_source_rcpt_upd624
    after update of agent_id,module_id,packet_id,envelope,receipt on public.sli_agent_receipts
    for each row when (new.module_id='sli.file-audit' or old.module_id='sli.file-audit')
    execute function public.sync_file_audit_receipt_source624();
create trigger sync_file_audit_receipt_source_rcpt_del624
    after delete on public.sli_agent_receipts
    for each row when (old.module_id='sli.file-audit')
    execute function public.sync_file_audit_receipt_source624();
create trigger truncate_file_audit_receipt_source_rcpt624
    after truncate on public.sli_agent_receipts
    for each statement execute function public.sync_file_audit_receipt_source624();

create or replace function public.semantic_finding_in_domains_v265(p_finding bigint,p_domains bigint[]) returns boolean
language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
declare
    allowed boolean;
    has_native boolean;
    has_snapshot boolean;
    has_directory boolean;
begin
    if p_finding is null then
        return false;
    end if;

    select
        coalesce(bool_or(storage_kind not in ('core_event','file_audit_snapshot','ad_directory_observation')),false),
        coalesce(bool_or(storage_kind='file_audit_snapshot'),false),
        coalesce(bool_or(storage_kind='ad_directory_observation'),false)
    into has_native,has_snapshot,has_directory
    from public.finding_evidence_refs
    where finding_id=p_finding and storage_kind is distinct from 'core_event';

    if not has_native and not has_snapshot and not has_directory then
        if cardinality(p_domains)=1 and array_lower(p_domains,1)=1 and p_domains[1] is not null then
            return exists(select 1 from public.finding_event_copies337 where finding_id=p_finding)
                and not exists(select 1 from public.finding_event_copies337 where finding_id=p_finding and domain_id<p_domains[1])
                and not exists(select 1 from public.finding_event_copies337 where finding_id=p_finding and domain_id>p_domains[1]);
        end if;
        return exists(select 1 from public.finding_event_copies337 where finding_id=p_finding)
            and not exists(
                select 1 from public.finding_event_copies337
                where finding_id=p_finding
                  and (domain_id is null or (p_domains is not null and coalesce(domain_id=any(p_domains),false) is not true)));
    end if;

    if not has_native and not has_snapshot and has_directory then
        select count(*)>0 and coalesce(bool_and(domain_id is not null and (p_domains is null or domain_id=any(p_domains))),false)
        into allowed
        from (
            select c.domain_id from public.finding_event_copies337 c where c.finding_id=p_finding
            union all
            select case when proof.sha256=ref.sha256 then run.domain_id end
            from public.finding_evidence_refs ref
            left join public.ad_context_evidence evidence on evidence.id=ref.native_id::bigint
            left join public.ad_context_runs run on run.run_id=evidence.source_run_id
            left join lateral public.identity_snapshot_rows_v301(jsonb_build_object('plugin_id',ref.plugin_id,
                'source_instance_id',ref.source_instance_id,'source_generation',ref.source_generation,
                'collection_scope_id',ref.collection_scope_id),array[ref.native_id::bigint]) proof on true
            where ref.finding_id=p_finding and ref.storage_kind='ad_directory_observation'
        ) evidence_domains;
        return allowed;
    end if;

    if has_native and not has_snapshot and not has_directory then
        with native_domains as materialized (
            select scopes.*,
                case when count(distinct b.agent_id)=1 then min(b.agent_id::text)::uuid end as agent_id,
                case when count(distinct server.domain_id)=1 and bool_and(server.domain_id is not null) then min(server.domain_id) end as domain_id
            from (
                select distinct installation_id,plugin_id,source_instance_id,source_generation,collection_scope_id,storage_kind
                from public.finding_evidence_refs
                where finding_id=p_finding
                  and storage_kind not in ('core_event','file_audit_snapshot','ad_directory_observation')
            ) scopes
            left join public.finding_evidence_source_bindings b
              on b.installation_id=scopes.installation_id and b.plugin_id=scopes.plugin_id
             and b.source_instance_id=scopes.source_instance_id and b.source_generation=scopes.source_generation
             and b.collection_scope_id=scopes.collection_scope_id and b.storage_kind=scopes.storage_kind
            left join public.file_audit_source_hosts624 receipt_hosts
              on b.agent_id is not null and b.plugin_id='sli.file-audit'
             and receipt_hosts.agent_id=b.agent_id and receipt_hosts.source_instance_id=b.source_instance_id
             and receipt_hosts.source_generation=b.source_generation
            left join public.servers server
              on (lower(server.hostname)=receipt_hosts.source_host or lower(server.fqdn)=receipt_hosts.source_host)
            group by scopes.installation_id,scopes.plugin_id,scopes.source_instance_id,scopes.source_generation,scopes.collection_scope_id,scopes.storage_kind
        ), evidence_domains as (
            select c.domain_id from public.finding_event_copies337 c where c.finding_id=p_finding
            union all
            select case when o.evidence_key is not null then domains.domain_id end
            from public.finding_evidence_refs ref
            left join native_domains domains on domains.installation_id=ref.installation_id
              and domains.plugin_id=ref.plugin_id and domains.source_instance_id=ref.source_instance_id
              and domains.source_generation=ref.source_generation and domains.collection_scope_id=ref.collection_scope_id
              and domains.storage_kind=ref.storage_kind
            left join sli_plugin_file_audit.observations o on o.evidence_key=ref.native_id and o.agent_id=domains.agent_id
              and o.source_instance_id=ref.source_instance_id and o.generation=ref.source_generation and o.payload_sha256=ref.sha256
            where ref.finding_id=p_finding
              and ref.storage_kind not in ('core_event','file_audit_snapshot','ad_directory_observation')
        )
        select count(*)>0 and coalesce(bool_and(domain_id is not null and (p_domains is null or domain_id=any(p_domains))),false)
          into allowed from evidence_domains;
        return allowed;
    end if;

    with native_domains as materialized (
        select scopes.*,
            case when count(distinct b.agent_id)=1 then min(b.agent_id::text)::uuid end as agent_id,
            case when count(distinct server.domain_id)=1 and bool_and(server.domain_id is not null) then min(server.domain_id) end as domain_id
        from (
            select distinct installation_id,plugin_id,source_instance_id,source_generation,collection_scope_id,storage_kind
            from public.finding_evidence_refs
            where has_native and finding_id=p_finding
              and storage_kind not in ('core_event','file_audit_snapshot','ad_directory_observation')
        ) scopes
        left join public.finding_evidence_source_bindings b
          on b.installation_id=scopes.installation_id and b.plugin_id=scopes.plugin_id
         and b.source_instance_id=scopes.source_instance_id and b.source_generation=scopes.source_generation
         and b.collection_scope_id=scopes.collection_scope_id and b.storage_kind=scopes.storage_kind
        left join public.file_audit_source_hosts624 receipt_hosts
          on b.agent_id is not null and b.plugin_id='sli.file-audit'
         and receipt_hosts.agent_id=b.agent_id and receipt_hosts.source_instance_id=b.source_instance_id
         and receipt_hosts.source_generation=b.source_generation
        left join public.servers server
          on (lower(server.hostname)=receipt_hosts.source_host or lower(server.fqdn)=receipt_hosts.source_host)
        group by scopes.installation_id,scopes.plugin_id,scopes.source_instance_id,scopes.source_generation,scopes.collection_scope_id,scopes.storage_kind
    ), evidence_domains as (
        select c.domain_id from public.finding_event_copies337 c where c.finding_id=p_finding
        union all
        select case when o.evidence_key is not null then domains.domain_id end
        from public.finding_evidence_refs ref
        left join native_domains domains on domains.installation_id=ref.installation_id
          and domains.plugin_id=ref.plugin_id and domains.source_instance_id=ref.source_instance_id
          and domains.source_generation=ref.source_generation and domains.collection_scope_id=ref.collection_scope_id
          and domains.storage_kind=ref.storage_kind
        left join sli_plugin_file_audit.observations o on o.evidence_key=ref.native_id and o.agent_id=domains.agent_id
          and o.source_instance_id=ref.source_instance_id and o.generation=ref.source_generation and o.payload_sha256=ref.sha256
        where has_native and ref.finding_id=p_finding
          and ref.storage_kind not in ('core_event','file_audit_snapshot','ad_directory_observation')
        union all
        select (public.file_acl_link_binding_v265(p_finding,ref.installation_id,ref.source_instance_id,ref.source_generation,
            ref.collection_scope_id,ref.native_id,ref.sha256)->>'domain_id')::bigint
        from public.finding_evidence_refs ref
        where has_snapshot and ref.finding_id=p_finding and ref.storage_kind='file_audit_snapshot'
        union all
        select case when proof.sha256=ref.sha256 then run.domain_id end
        from public.finding_evidence_refs ref
        left join public.ad_context_evidence evidence on evidence.id=case when ref.storage_kind='ad_directory_observation' then ref.native_id::bigint end
        left join public.ad_context_runs run on run.run_id=evidence.source_run_id
        left join lateral public.identity_snapshot_rows_v301(jsonb_build_object('plugin_id',ref.plugin_id,
            'source_instance_id',ref.source_instance_id,'source_generation',ref.source_generation,
            'collection_scope_id',ref.collection_scope_id),array[case when ref.storage_kind='ad_directory_observation' then ref.native_id::bigint end]) proof on true
        where has_directory and ref.finding_id=p_finding and ref.storage_kind='ad_directory_observation'
    )
    select count(*)>0 and coalesce(bool_and(domain_id is not null and (p_domains is null or domain_id=any(p_domains))),false)
      into allowed from evidence_domains;
    return allowed;
end $$;

do $$ begin
    if exists(select 1 from pg_proc p cross join public.domain_cache_restore624 old
        where p.oid='public.semantic_finding_in_domains_v265(bigint,bigint[])'::regprocedure
          and (p.proowner is distinct from old.owner_oid or p.proacl is distinct from old.acl
              or p.prosecdef is distinct from old.security_definer or p.proconfig is distinct from old.settings)) then
        raise exception 'cold_idx_and_domain_cache624_scope_grants' using errcode='55070';
    end if;
end $$;
update public.domain_cache_restore624
set installed_definition=pg_get_functiondef('public.semantic_finding_in_domains_v265(bigint,bigint[])'::regprocedure);

insert into public.schema_migrations(version,name) values(624,'cold_idx_and_domain_cache');
set local lock_timeout to default;
reset role;
commit;
select pg_advisory_unlock(hashtext('sli_cold_idx_and_domain_cache624'));
