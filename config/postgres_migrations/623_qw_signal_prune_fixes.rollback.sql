begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_qw_signal_prune_fixes623'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=623 and name='qw_signal_prune_fixes')
       or exists(select 1 from public.schema_migrations where version>623) then
        raise exception 'qw_signal_prune_fixes623_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Restore pre-623 policy and trigger definitions. Previously pruned signals cannot be recreated.
do $$
declare original text;
begin
    for original in select definition from public.qw_signal_retention_restore623 order by signature::text loop
        execute original;
    end loop;
end $$;
drop function public.qw_finding_proven623(bigint,uuid,jsonb);
drop table public.qw_signal_retention_restore623;

-- Restore strict qw_signal_id NOT NULL constraint and drop the detach guard
-- only when no already-detached historical anchor jobs exist.
do $$ begin
    if not exists(
        select 1 from public.semantic_risk_evaluation_jobs
        where source_kind='qw_signal' and qw_signal_id is null
    ) then
        drop trigger qw_job_signal_detach_guard623 on public.semantic_risk_evaluation_jobs;
        drop function public.guard_qw_job_signal_detach623();
        alter table public.semantic_risk_evaluation_jobs
            drop constraint semantic_risk_evaluation_source,
            add constraint semantic_risk_evaluation_source check (
                (source_kind='canonical_action' and canonical_action_id is not null
                    and correlation_candidate_id is null and control_health_id is null and detection_match_id is null
                    and qw_signal_id is null and source_reference=canonical_action_id::text)
                or (source_kind='correlation_candidate' and correlation_candidate_id is not null
                    and canonical_action_id is null and control_health_id is null and detection_match_id is null
                    and qw_signal_id is null and source_reference=correlation_candidate_id::text)
                or (source_kind='control_health' and control_health_id is not null
                    and canonical_action_id is null and correlation_candidate_id is null and detection_match_id is null
                    and qw_signal_id is null and source_reference=control_health_id::text)
                or (source_kind='detection_match' and detection_match_id is not null
                    and canonical_action_id is null and correlation_candidate_id is null and control_health_id is null
                    and qw_signal_id is null and source_reference=detection_match_id)
                or (source_kind='qw_signal' and qw_signal_id is not null
                    and canonical_action_id is null and correlation_candidate_id is null
                    and control_health_id is null and detection_match_id is null and source_reference=qw_signal_id)
            );
    end if;
end $$;

delete from public.schema_migrations where version=623 and name='qw_signal_prune_fixes';
reset role;
commit;
