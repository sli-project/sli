begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_file_audit_root_receipts638'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not pg_has_role(session_user,'adlog_file_audit_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=635 and name='workstation_controls_copies')
       or exists(select 1 from public.schema_migrations where version>=638) then
        raise exception 'file_audit_root_receipts638_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Only the winning observation per configured path. The agent's last_event is
-- a separate, revocable reference and is checked directly at read time.
create table public.file_audit_root_receipts638 (
    agent_id uuid not null,
    source_instance_id text not null,
    collection_scope_id text not null,
    root_path text not null,
    path_sha256 bytea not null,
    packet_id uuid not null,
    sequence bigint not null,
    received_at timestamptz not null
);
create unique index file_audit_root_lookup638 on public.file_audit_root_receipts638
    (agent_id,source_instance_id,collection_scope_id,path_sha256);
create index file_audit_root_packet638 on public.file_audit_root_receipts638(packet_id);
revoke all on public.file_audit_root_receipts638 from public,adlog_user,adlog_semantic_worker,adlog_storage_worker;
grant select on public.file_audit_root_receipts638 to adlog_user;

-- A null packet rebuilds one source after a policy change or removal of
-- winning evidence. Plan the single-packet import as a primary key lookup.
create function public.refresh_file_audit_roots638(p_agent uuid,p_source text,p_packet uuid)
returns void language plpgsql set search_path=pg_catalog,pg_temp set plan_cache_mode=force_custom_plan as $$
begin
    perform pg_advisory_xact_lock(hashtextextended('file_audit638:'||p_agent::text,0));
    if p_packet is null then
        delete from public.file_audit_root_receipts638
        where agent_id=p_agent and source_instance_id=p_source;
    end if;

    with roots as materialized (
        select c->>'collection_scope_id' as scope,lower(c->>'path') as path
        from (select policy from sli_plugin_file_audit.policy_revisions
              where agent_id=p_agent and source_instance_id=p_source order by revision desc limit 1) p
        cross join lateral jsonb_array_elements(p.policy->'roots') c
    )
    insert into public.file_audit_root_receipts638 as current_root
    select distinct on (root.scope,root.path) p_agent,p_source,root.scope,root.path,
           sha256(convert_to(root.path,'UTF8')),r.packet_id,r.sequence,r.received_at
    from public.sli_agent_receipts r
    join public.sli_agent_packet_inbox i using(packet_id)
    cross join lateral jsonb_array_elements(i.event_rows) e
    join roots root on root.scope=e->>'collection_scope_id'
        and (lower(e->>'path')=root.path
             or starts_with(lower(e->>'path'),rtrim(root.path,chr(92))||chr(92)))
    where r.agent_id=p_agent and r.module_id='sli.file-audit'
      and r.envelope->>'source_instance_id'=p_source and i.imported_at is not null
      and (p_packet is null or r.packet_id=p_packet)
    order by root.scope,root.path,r.sequence desc
    on conflict (agent_id,source_instance_id,collection_scope_id,path_sha256)
    do update set packet_id=excluded.packet_id,sequence=excluded.sequence,received_at=excluded.received_at
        where excluded.sequence>current_root.sequence;
end $$;
revoke all on function public.refresh_file_audit_roots638(uuid,text,uuid) from public;

create function public.sync_file_audit_roots638() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare
    agent uuid;
    source text;
begin
    if tg_op='TRUNCATE' then
        truncate public.file_audit_root_receipts638;
        return null;
    end if;
    if tg_table_name='policy_revisions' then
        if tg_op='INSERT' and exists (
            select 1 from (select policy from sli_plugin_file_audit.policy_revisions
                where agent_id=new.agent_id and source_instance_id=new.source_instance_id
                  and revision<>new.revision order by revision desc limit 1) previous
            where previous.policy->'roots'=new.policy->'roots') then
            return null;
        end if;
        if tg_op='DELETE' or (tg_op='UPDATE' and (old.agent_id,old.source_instance_id)
            is distinct from (new.agent_id,new.source_instance_id)) then
            perform public.refresh_file_audit_roots638(old.agent_id,old.source_instance_id,null);
        end if;
        if tg_op<>'DELETE' then
            perform public.refresh_file_audit_roots638(new.agent_id,new.source_instance_id,null);
        end if;
        return null;
    end if;

    if tg_op<>'INSERT' and old.imported_at is not null then
        select agent_id,source_instance_id into agent,source
        from public.file_audit_root_receipts638 where packet_id=old.packet_id limit 1;
        if found then
            perform public.refresh_file_audit_roots638(agent,source,null);
        end if;
    end if;
    if tg_op<>'DELETE' and new.imported_at is not null then
        select r.agent_id,r.envelope->>'source_instance_id' into agent,source
        from public.sli_agent_receipts r where r.packet_id=new.packet_id and r.module_id='sli.file-audit';
        if source is not null then
            perform public.refresh_file_audit_roots638(agent,source,new.packet_id);
        end if;
    end if;
    return null;
end $$;
revoke all on function public.sync_file_audit_roots638() from public;
grant execute on function public.sync_file_audit_roots638() to adlog_file_audit_owner;

-- Install both write barriers before reading history.
create trigger file_audit_root_import638 after insert on public.sli_agent_packet_inbox
    for each row when (new.imported_at is not null and coalesce(new.envelope->>'module_id','sli.file-audit')='sli.file-audit')
    execute function public.sync_file_audit_roots638();
create trigger file_audit_root_change638 after update of imported_at,event_rows,packet_id on public.sli_agent_packet_inbox
    for each row when ((old.imported_at is not null or new.imported_at is not null)
        and (coalesce(old.envelope->>'module_id','sli.file-audit')='sli.file-audit'
          or coalesce(new.envelope->>'module_id','sli.file-audit')='sli.file-audit'))
    execute function public.sync_file_audit_roots638();
create trigger file_audit_root_delete638 after delete on public.sli_agent_packet_inbox
    for each row when (old.imported_at is not null and coalesce(old.envelope->>'module_id','sli.file-audit')='sli.file-audit')
    execute function public.sync_file_audit_roots638();
create trigger file_audit_root_clear638 after truncate on public.sli_agent_packet_inbox
    execute function public.sync_file_audit_roots638();

set local role adlog_file_audit_owner;
create trigger file_audit_root_policy638 after insert or update or delete on sli_plugin_file_audit.policy_revisions
    for each row execute function public.sync_file_audit_roots638();
create trigger file_audit_root_reset638 after truncate on sli_plugin_file_audit.policy_revisions
    execute function public.sync_file_audit_roots638();

set local role adlog_storage_owner;
select public.refresh_file_audit_roots638(agent_id,source_instance_id,null)
from (select distinct agent_id,source_instance_id from sli_plugin_file_audit.policy_revisions) sources;
analyze public.file_audit_root_receipts638;
insert into public.schema_migrations(version,name) values(638,'file_audit_root_receipts');
commit;
