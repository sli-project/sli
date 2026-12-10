begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_problem_repeat_notifications575'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=573 and name='password_kerberos_failures')
       or exists(select 1 from public.schema_migrations where version>=575) then
        raise exception 'problem_repeat_notifications575_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

alter table public.notification_outbox drop constraint notification_outbox_delivery_reason_check;
alter table public.notification_outbox add constraint notification_outbox_delivery_reason_check
    check(delivery_reason in ('live','pipeline_delay','historical_replay','history_import','repeat'));

-- Reuse the live admission function, including subscription and severity checks,
-- and the deferred-intent trigger. Keep the existing age handling for transitions.
create table public.problem_repeat_restore575(definition text not null);
revoke all on public.problem_repeat_restore575 from public;
insert into public.problem_repeat_restore575
select pg_get_functiondef('public.insert_problem_notification423(uuid,text,text,text,timestamptz)'::regprocedure);
do $$
declare original text; patched text;
begin
    select definition into strict original from public.problem_repeat_restore575;
    if strpos(original,$old$if reason='live' and p_at<at_now-interval '24 hours' then$old$)=0
       or strpos(original,$old$case when reason in ('live','pipeline_delay') then 'pending'$old$)=0
       or strpos(original,$old$case when reason not in ('live','pipeline_delay') then reason end$old$)=0 then
        raise exception 'problem_repeat_notifications575_admission_shape';
    end if;
    patched:=replace(original,$old$if reason='live' and p_at<at_now-interval '24 hours' then$old$,
        $new$if reason in ('live','repeat') and p_at<at_now-interval '24 hours' then$new$);
    patched:=replace(patched,$old$('live','pipeline_delay')$old$,$new$('live','pipeline_delay','repeat')$new$);
    execute patched;
end $$;

-- The publisher supplies newly linked evidence from the locked finding.
-- Resolve the triggering record and its time from the admitted job's proof.
create function public.enqueue_problem_repeat575(
    p_scenario uuid,p_job uuid,p_added_events bigint[],p_previous_activity timestamptz
) returns boolean language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare current_job record; event_id bigint; event_at timestamptz; reason text;
begin
    select f.id as finding_id,f.severity,s.scenario_kind as rule,j.source_kind,j.qw_signal_id,j.canonical_action_id
    into current_job
    from public.semantic_finding_publications p
    join public.findings f on f.id=p.finding_id
    join public.semantic_security_scenarios s using(scenario_id)
    join public.semantic_risk_evaluation_results r using(scenario_id)
    join public.semantic_risk_evaluation_jobs j using(job_id)
    join public.semantic_risk_policies policy using(policy_id,policy_version)
    join public.semantic_policy_admission admission using(policy_id,policy_version)
    where p.scenario_id=p_scenario and j.job_id=p_job and s.evidence_state='ready'
      and f.rule_code='semantic.'||s.scenario_kind and f.status in ('new','confirmed','repeated','active','review')
      and r.evaluation_mode='enabled' and r.conclusion_state='observed' and admission.enabled
      and public.semantic_policy_mode_v160(policy.policy_id,policy.policy_version,policy.lifecycle_status)='enabled'
      and exists(select 1 from public.semantic_finding_publications prior
                 where prior.finding_id=f.id and prior.first_job_id<>p_job);
    if not found then return false; end if;

    if current_job.source_kind='qw_signal' then
        select c.event_id,c.time_created_utc,
               case when coalesce(q.document_json->>'processing_mode','live')='live' then 'repeat'
                    else 'historical_replay' end
        into event_id,event_at,reason
        from public.semantic_scenario_steps step
        join public.semantic_qw_signals q on q.signal_id=step.qw_signal_id
        cross join lateral jsonb_array_elements(q.document_json->'evidence_refs') ref
        join public.finding_event_copies337 c on c.finding_id=current_job.finding_id
            and c.event_id::text=ref->>'native_id' and c.source_sha256=decode(ref->>'sha256','hex')
            and c.time_created_utc=step.occurred_at_utc and c.evidence_role='semantic_scenario'
        where step.scenario_id=p_scenario and q.signal_id=current_job.qw_signal_id
          and c.event_id=any(p_added_events) and ref->>'storage_kind'='core_event'
          and q.evaluation_mode='enabled' and q.document_json->>'conclusion_state'='observed'
          and q.document_json->>'rule_id'=current_job.rule
          and public.qw_signal_evidence_allowed(q.document_json,true)
          and case current_job.rule
              when 'qw.audit-disabled' then c.event_kind=4719
              when 'qw.security-log-cleared' then c.event_kind in (104,1102)
              when 'qw.agent-tamper' then c.event_kind in (7036,7040,7045,4688,4104)
              when 'qw.ransom-precursor' then c.event_kind in (4688,4104)
              when 'qw.privileged-group-addition' then c.event_kind in (4728,4732,4756)
              -- A later matching endpoint is a new burst after a full quiet window.
              when 'qw.kerberoasting' then c.event_kind=4769 and
                  step.occurred_at_utc>p_previous_activity+
                      (q.document_json#>>'{identity_context,policy,kerberoast_seconds}')::integer*interval '1 second'
              when 'qw.asrep-roasting' then c.event_kind=4768 and
                  step.occurred_at_utc>p_previous_activity+
                      (q.document_json#>>'{identity_context,policy,kerberoast_seconds}')::integer*interval '1 second'
              else false end
        order by c.event_id desc limit 1;
    elsif current_job.source_kind='canonical_action' then
        if not public.dc_catalog_finding401(current_job.finding_id,p_scenario) then return false; end if;
        select c.event_id,c.time_created_utc,
               case when origin.module_id='sli.windows.ad-dc'
                    and exists(select 1 from public.semantic_processing_outbox normal
                        where normal.source_event_id=c.event_id and normal.job_kind='normalize_event'
                          and normal.status='completed' and normal.processor_version=n.normalizer_version)
                    then 'repeat' else 'historical_replay' end
        into event_id,event_at,reason
        from public.canonical_action_evidence e join public.normalized_events n using(normalized_event_id)
        join public.finding_event_copies337 c on c.finding_id=current_job.finding_id and c.event_id=n.source_event_id
            and c.time_created_utc=n.occurred_at_utc and c.source_sha256=n.source_event_sha256 and c.evidence_role='semantic_scenario'
        left join public.dc_catalog_event_origins401 origin on origin.event_id=c.event_id and origin.source_sha256=c.source_sha256
        where e.canonical_action_id=current_job.canonical_action_id and c.event_id=any(p_added_events);
    end if;
    if event_id is null then return false; end if;

    -- Keep the existing change-key format and use a distinct key for each
    -- triggering native record, stable across retries of its evaluation job.
    perform public.insert_problem_notification423(p_scenario,
        'problem:'||md5('repeat:'||p_scenario||':'||event_id)::uuid,current_job.severity,reason,event_at);
    return true;
end $$;
revoke all on function public.enqueue_problem_repeat575(uuid,uuid,bigint[],timestamptz) from public;
grant execute on function public.enqueue_problem_repeat575(uuid,uuid,bigint[],timestamptz) to adlog_semantic_worker;

insert into public.schema_migrations(version,name) values(575,'problem_repeat_notifications');
commit;
