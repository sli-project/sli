begin;
select pg_advisory_xact_lock(hashtext('sli_risk_lease_recovery538'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=538 and name='risk_lease_recovery')
       or exists(select 1 from public.schema_migrations where version>538) then
        raise exception 'risk_lease_recovery538_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create index semantic_risk_claim522 on public.semantic_risk_evaluation_jobs
    (evaluation_status,available_at,created_at,job_id)
    where attempt_count<max_attempts and evaluation_status in ('queued','failed','leased');
create index semantic_risk_claim_order522 on public.semantic_risk_evaluation_jobs
    (available_at,created_at,job_id)
    where attempt_count<max_attempts and evaluation_status in ('queued','failed','leased');
drop index public.semantic_risk_claim538,public.semantic_risk_claim_order538;

delete from public.schema_migrations where version=538;
reset role;
commit;
