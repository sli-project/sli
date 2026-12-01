begin;
select pg_advisory_xact_lock(hashtext('sli_risk_lease_recovery525'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=524 and name='short_event_retirement')
       or exists(select 1 from public.schema_migrations where version>=525) then
        raise exception 'risk_lease_recovery525_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- A process can disappear after committing its final lease. Such a lease is
-- still work to recover; actual exhausted failures remain outside the queue.
create index semantic_risk_claim525 on public.semantic_risk_evaluation_jobs
    (evaluation_status,available_at,created_at,job_id)
    where (attempt_count<max_attempts or evaluation_status='leased')
      and evaluation_status in ('queued','failed','leased');
create index semantic_risk_claim_order525 on public.semantic_risk_evaluation_jobs
    (available_at,created_at,job_id)
    where (attempt_count<max_attempts or evaluation_status='leased')
      and evaluation_status in ('queued','failed','leased');
drop index public.semantic_risk_claim522,public.semantic_risk_claim_order522;

insert into public.schema_migrations(version,name) values(525,'risk_lease_recovery');
reset role;
commit;
