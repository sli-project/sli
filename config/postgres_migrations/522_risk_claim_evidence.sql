begin;
select pg_advisory_xact_lock(hashtext('sli_risk_claim_evidence522'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=521 and name='password_live_lane_locks')
       or exists(select 1 from public.schema_migrations where version>=522) then
        raise exception 'risk_claim_evidence522_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create index semantic_risk_claim522 on public.semantic_risk_evaluation_jobs
    (evaluation_status,available_at,created_at,job_id)
    where attempt_count<max_attempts and evaluation_status in ('queued','failed','leased');

-- Across all statuses, preserve availability order and lock only selected rows.
create index semantic_risk_claim_order522 on public.semantic_risk_evaluation_jobs (available_at,created_at,job_id)
    where attempt_count<max_attempts and evaluation_status in ('queued','failed','leased');

-- Retain the QW gate and its ACL. Resolve each distinct binding once per
-- document, then match core references to indexed hot events as one set.
create or replace function public.qw_signal_evidence_allowed_v228(document jsonb,verify boolean) returns boolean
language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    with refs as materialized (
        select position, (ref#>>'{scope,installation_id}')::uuid as installation_id,
               ref#>>'{scope,plugin_id}' as plugin_id, ref#>>'{scope,source_instance_id}' as source_instance_id,
               ref#>>'{scope,source_generation}' as source_generation,
               ref#>>'{scope,collection_scope_id}' as collection_scope_id,
               ref->>'storage_kind' as storage_kind, ref->>'native_id' as native_id, ref->>'sha256' as sha256
        from jsonb_array_elements(document->'evidence_refs') with ordinality as input(ref,position)
    ), bindings as materialized (
        select b.installation_id,b.plugin_id,b.source_instance_id,b.source_generation,
               b.collection_scope_id,b.storage_kind,b.agent_id,b.principal_oid
        from (select distinct installation_id,plugin_id,source_instance_id,source_generation,
                              collection_scope_id,storage_kind from refs
              where verify is not true or storage_kind='core_event') s
        join public.finding_evidence_source_bindings b using
             (installation_id,plugin_id,source_instance_id,source_generation,collection_scope_id,storage_kind)
        join pg_roles r on r.oid=b.principal_oid and r.rolname=b.principal_name and r.rolname=session_user
    ), core_matches as materialized (
        select ref.position,b.agent_id,b.plugin_id,h.method->>'$channel' as channel
        from refs ref
        join bindings b using (installation_id,plugin_id,source_instance_id,source_generation,collection_scope_id,storage_kind)
        join public.event_hot h on h.event_id=case
                when ref.native_id ~ '^[1-9][0-9]{0,18}$' and pg_input_is_valid(ref.native_id,'bigint')
                then ref.native_id::bigint end
            and h.source_sha256=case when ref.sha256 ~ '^[a-f0-9]{64}$' then decode(ref.sha256,'hex') end
            and h.method#>>'{$origin,agent_id}'=b.agent_id::text
            and (h.method->'$origin')-'agent_id'-'log_source_id'=jsonb_build_object(
                'installation_id',ref.installation_id::text,'plugin_id',ref.plugin_id,
                'source_instance_id',ref.source_instance_id,'source_generation',ref.source_generation,
                'collection_scope_id',ref.collection_scope_id)
        where verify and ref.storage_kind='core_event' and b.plugin_id='sli.windows.ad-dc' and b.collection_scope_id=''
    ), channels as materialized (
        select agent_id,plugin_id,channel,public.semantic_source_active320(agent_id,plugin_id,channel) as active
        from (select distinct agent_id,plugin_id,channel from core_matches) observed
    ), verified_core as (
        select distinct m.position from core_matches m join channels c
          on c.agent_id=m.agent_id and c.plugin_id=m.plugin_id and c.channel is not distinct from m.channel
        where c.active
    )
    select coalesce(bool_and(coalesce(case
        when verify is not true then b.principal_oid is not null
        when ref.storage_kind='core_event' then core.position is not null
        else public.resolve_finding_evidence_ref(ref.installation_id,ref.plugin_id,ref.source_instance_id,
             ref.source_generation,ref.collection_scope_id,ref.storage_kind,ref.native_id,ref.sha256)
        end,false)),false)
    from refs ref
    left join bindings b using (installation_id,plugin_id,source_instance_id,source_generation,collection_scope_id,storage_kind)
    left join verified_core core using (position)
$$;

insert into public.schema_migrations(version,name) values(522,'risk_claim_evidence');
reset role;
commit;
