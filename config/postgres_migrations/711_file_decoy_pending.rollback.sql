begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_file_decoy_pending711'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=711 and name='file_decoy_pending')
       or exists(select 1 from public.schema_migrations where version>711) then
        raise exception 'file_decoy_pending711_preflight' using errcode='55000';
    end if;
end $$;

set local role adlog_storage_owner;
create or replace function public.read_file_decoy_observations(s jsonb,p_agent uuid,p_checkpoint text,p_native text)
returns table(observation jsonb,contexts jsonb,labels jsonb)
language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
begin
    if public.file_ransom_scope_allowed(s,p_agent) is not true or p_checkpoint is null
       or p_checkpoint !~ '^[a-f0-9]{64}$' then
        raise exception 'file_decoy_source_denied' using errcode='42501';
    end if;
    return query
    select o.normalized,public.file_decoy_contexts(p_agent,o.source_instance_id,o.generation,o.evidence_key),
        coalesce((select jsonb_agg(to_jsonb(label)) from (
            select d.id,d.revision,d.kind,d.identity,d.active,d.active_from,d.active_to
            from public.decoy_label_versions d where d.kind='file' and d.active and d.plugin_id='sli.file-audit'
              and d.device_id=p_agent::text and d.source_instance_id=o.source_instance_id
              and d.collection_scope_id=s->>'collection_scope_id'
              and d.active_from<=o.observed_at and (d.active_to is null or o.observed_at<d.active_to)
            order by d.id,d.revision limit 129
        ) label),'[]'::jsonb)
    from sli_plugin_file_audit.observations o
    join sli_plugin_file_audit.policy_revisions p on p.agent_id=o.agent_id
      and p.source_instance_id=o.source_instance_id and p.revision=o.policy_revision
    where o.agent_id=p_agent and o.source_instance_id=s->>'source_instance_id'
      and o.generation=s->>'source_generation' and o.observed_at<=statement_timestamp()
      and o.event_id in (4656,5145,4663,4660,4670)
      and coalesce(p.policy->>'source_kind','server')='server'
      and o.normalized->>'evidence_key'=o.evidence_key and o.normalized->>'payload_sha256'=o.payload_sha256
      and public.file_decoy_evidence_in_root(p_agent,o.source_instance_id,o.generation,s->>'collection_scope_id',o.evidence_key)
      and public.resolve_finding_evidence_ref((s->>'installation_id')::uuid,'sli.file-audit',o.source_instance_id,
          o.generation,s->>'collection_scope_id','file_audit_observation',o.evidence_key,o.payload_sha256)
      and ((p_native is not null and o.evidence_key=p_native) or (p_native is null and not exists(
          select 1 from public.semantic_file_decoy_checks c where c.checkpoint_key=p_checkpoint and c.observation_key=o.evidence_key)))
    order by o.observed_at,o.evidence_key limit 128;
end $$;
revoke all on function public.read_file_decoy_observations(jsonb,uuid,text,text) from public;
grant execute on function public.read_file_decoy_observations(jsonb,uuid,text,text) to adlog_semantic_worker;
reset role;
delete from public.schema_migrations where version=711 and name='file_decoy_pending';
commit;
