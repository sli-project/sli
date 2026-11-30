begin;
select pg_advisory_xact_lock(hashtext('sli_risk_claim_evidence522'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=522 and name='risk_claim_evidence')
       or exists(select 1 from public.schema_migrations where version>522) then
        raise exception 'risk_claim_evidence522_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create or replace function public.qw_signal_evidence_allowed_v228(document jsonb, verify boolean) returns boolean
language sql stable security invoker set search_path=pg_catalog,pg_temp as $$
    select coalesce(bool_and(coalesce(case when verify then
        public.resolve_finding_evidence_ref(
            (ref#>>'{scope,installation_id}')::uuid,ref#>>'{scope,plugin_id}',
            ref#>>'{scope,source_instance_id}',ref#>>'{scope,source_generation}',
            ref#>>'{scope,collection_scope_id}',ref->>'storage_kind',ref->>'native_id',ref->>'sha256')
        else public.finding_evidence_scope_allowed(
            (ref#>>'{scope,installation_id}')::uuid,ref#>>'{scope,plugin_id}',
            ref#>>'{scope,source_instance_id}',ref#>>'{scope,source_generation}',
            ref#>>'{scope,collection_scope_id}',ref->>'storage_kind') end,false)),false)
    from jsonb_array_elements(document->'evidence_refs') ref
$$;

drop index public.semantic_risk_claim522,public.semantic_risk_claim_order522;
delete from public.schema_migrations where version=522;
reset role;
commit;
