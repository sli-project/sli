begin;
select pg_advisory_xact_lock(hashtext('sli_live_kerberos_problem_resumption530'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=524 and name='short_event_retirement')
       or exists(select 1 from public.schema_migrations where version>=530) then
        raise exception 'live_kerberos_problem_resumption530_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create index event_hot_kerberos530 on public.event_hot
    ((method#>>'{$origin,source_instance_id}'),time_created_utc,event_id)
    where source_sha256 is not null and method->>'$channel'='Security' and event_kind in (4768,4769);

create function public.read_live_kerberos530(s jsonb,p_from timestamptz,p_through timestamptz)
returns table(source_event_id bigint,event_id integer,occurred_at_utc timestamptz,sha256 text,source_xml text)
language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
declare b public.finding_evidence_source_bindings;
begin
    if p_from is null or p_through is null or p_through<p_from or p_through-p_from>interval '15 minutes' then
        raise exception 'live_kerberos530_range_invalid' using errcode='22023';
    end if;
    b:=public.password_v2_source_binding(s);
    if public.semantic_source_active320(b.agent_id,b.plugin_id,'Security') is not true then return; end if;
    return query select h.event_id,h.event_kind,h.time_created_utc,encode(h.source_sha256,'hex'),
        public.short_event_document337(h)::text
    from public.event_hot h
    where h.event_kind in (4768,4769) and h.source_sha256 is not null and h.method->>'$channel'='Security'
      and h.time_created_utc between p_from and least(p_through,statement_timestamp())
      and h.method#>>'{$origin,source_instance_id}'=b.source_instance_id
      and (h.method->'$origin')-'agent_id'-'log_source_id'=s
      and h.method#>>'{$origin,agent_id}'=b.agent_id::text
      and h.method#>>'{$origin,log_source_id}'=b.log_source_id::text
      and (h.event_kind=4769 and lower(btrim(h.method->>'TicketEncryptionType')) ~ '^(0x0*17|[+]?0*23)$'
           and split_part(btrim(h.method#>>'{$principals,TargetUserName}'),'@',1) not like '%$'
           or h.event_kind=4768 and lower(btrim(h.method->>'PreAuthType')) ~ '^(0x0+|[+-]?0+)$')
    order by h.time_created_utc,h.event_id limit 10001;
end $$;
revoke all on function public.read_live_kerberos530(jsonb,timestamptz,timestamptz) from public;
grant execute on function public.read_live_kerberos530(jsonb,timestamptz,timestamptz) to adlog_semantic_worker;

create index semantic_kerberos_account530 on public.semantic_security_scenarios
    (scenario_kind,partition_key,(strict_keys_json->>'entity'),last_seen_utc desc)
    where scenario_kind in ('qw.kerberoasting','qw.asrep-roasting');

create table public.live_kerberos_restore530(signature regprocedure primary key, definition text not null);
insert into public.live_kerberos_restore530
select signature,pg_get_functiondef(signature)
from (values ('public.enqueue_problem_notification423(uuid,uuid)'::regprocedure)) targets(signature);
revoke all on public.live_kerberos_restore530 from public;

-- The DC publication checks the completed normalization of each retained event
-- by event ID and version, even if the processing outbox contains a backlog.
create index semantic_outbox_completed_normalization530 on public.semantic_processing_outbox(source_event_id,processor_version)
    where job_kind='normalize_event' and status='completed';

alter table public.notification_outbox add column resumed boolean not null default false;

create function public.enqueue_problem_notification530(p_scenario uuid,p_job uuid,p_resumed boolean) returns integer
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare current_job record; event_at timestamptz; latest_event timestamptz; reason text; finding bigint; severity text; added integer; change text:='problem:'||p_job;
begin
    select f.id,f.severity into finding,severity
    from public.semantic_finding_publications p
    join public.findings f on f.id=p.finding_id
    join public.semantic_security_scenarios scenario on scenario.scenario_id=p.scenario_id
    join public.semantic_risk_evaluation_results first_result on first_result.job_id=p.first_job_id
        and first_result.scenario_id=p.scenario_id
    where p.scenario_id=p_scenario and scenario.evidence_state='ready'
        and first_result.evaluation_mode='enabled' and first_result.conclusion_state='observed';
    if not found then raise exception 'problem_notification_publication_unavailable'; end if;

    select job.source_kind,job.qw_signal_id,policy.definition_json into current_job
    from public.semantic_risk_evaluation_results result
    join public.semantic_risk_evaluation_jobs job on job.job_id=result.job_id
    join public.semantic_risk_policies policy using(policy_id,policy_version)
    join public.semantic_policy_admission admission using(policy_id,policy_version)
    where result.job_id=p_job and result.scenario_id=p_scenario
      and result.evaluation_mode='enabled' and result.conclusion_state='observed' and admission.enabled
      and public.semantic_policy_mode_v160(policy.policy_id,policy.policy_version,policy.lifecycle_status)='enabled';
    if not found then raise exception 'problem_notification_publication_unavailable'; end if;

    if current_job.source_kind='qw_signal' then
        -- Keep native proof admission for every contributing step. Provenance
        -- and age belong to the contribution that caused this transition.
        if not exists (
            select 1 from public.semantic_finding_publications p
            join public.semantic_risk_evaluation_jobs job on job.job_id=p.first_job_id
            join public.semantic_risk_policies policy using(policy_id,policy_version)
            join public.semantic_policy_admission admission using(policy_id,policy_version)
            where p.scenario_id=p_scenario and job.source_kind='qw_signal' and admission.enabled
                and public.semantic_policy_mode_v160(policy.policy_id,policy.policy_version,policy.lifecycle_status)='enabled'
        ) or exists (
            select 1 from public.semantic_scenario_steps step
            left join public.semantic_qw_signals signal on signal.signal_id=step.qw_signal_id
            where step.scenario_id=p_scenario and (step.source_kind<>'qw_signal'
                or signal.evaluation_mode is distinct from 'enabled'
                or signal.document_json->>'conclusion_state' is distinct from 'observed'
                or public.qw_signal_evidence_allowed(signal.document_json,true) is not true)
        ) then raise exception 'qw_publication_unavailable'; end if;

        select (signal.document_json->>'occurred_at_utc')::timestamptz,
               coalesce(signal.document_json->>'processing_mode','live')
        into event_at,reason
        from public.semantic_scenario_steps step
        join public.semantic_qw_signals signal on signal.signal_id=step.qw_signal_id
        where step.scenario_id=p_scenario and step.qw_signal_id=current_job.qw_signal_id;
        if not found or event_at is null then raise exception 'qw_publication_unavailable'; end if;
    else
        if not public.dc_catalog_finding401(finding,p_scenario)
           or not public.semantic_finding_in_domains_v265(finding,array[(
                select (s.strict_keys_json->>'domain_id')::bigint
                from public.semantic_security_scenarios s where s.scenario_id=p_scenario)])
           or exists (
                select 1 from public.semantic_scenario_evidence e
                join public.normalized_events n using(normalized_event_id)
                where e.scenario_id=p_scenario and not exists (
                    select 1 from public.finding_event_copies337 c
                    where c.finding_id=finding and c.event_id=n.source_event_id
                      and c.time_created_utc=n.occurred_at_utc and c.source_sha256=n.source_event_sha256
                      and c.evidence_role='semantic_scenario'))
        then
            raise exception 'dc_task_service401_publication_unavailable';
        end if;
        select max(c.time_created_utc) filter(where origin.module_id='sli.windows.ad-dc'
                    and exists(select 1 from public.semantic_processing_outbox normal
                        where normal.source_event_id=c.event_id and normal.job_kind='normalize_event' and normal.status='completed'
                        and normal.processor_version=n.normalizer_version)),
               max(c.time_created_utc),case when bool_and(origin.module_id is not distinct from 'sli.windows.ad-dc-history')
                    then 'history_import' else 'historical_replay' end
        into event_at,latest_event,reason
        from public.semantic_scenario_evidence e join public.normalized_events n using(normalized_event_id)
        join public.finding_event_copies337 c on c.finding_id=finding and c.event_id=n.source_event_id
            and c.time_created_utc=n.occurred_at_utc and c.source_sha256=n.source_event_sha256 and c.evidence_role='semantic_scenario'
        left join public.dc_catalog_event_origins401 origin on origin.event_id=c.event_id and origin.source_sha256=c.source_sha256
        where e.scenario_id=p_scenario;
        if event_at is not null then reason:='live';
        else event_at:=latest_event; end if;
    end if;

    if p_resumed and (reason is distinct from 'live' or event_at < clock_timestamp()-interval '24 hours') then
        return 0;
    end if;
    added:=public.insert_problem_notification423(p_scenario,change,severity,reason,event_at);
    if p_resumed and added>0 then
        update public.notification_outbox set resumed=true
        where object_kind='semantic_finding' and object_id=p_scenario and change_key=change;
    end if;
    return added;
end $$;
revoke all on function public.enqueue_problem_notification530(uuid,uuid,boolean) from public;
grant execute on function public.enqueue_problem_notification530(uuid,uuid,boolean) to adlog_semantic_worker;

create or replace function public.enqueue_problem_notification423(p_scenario uuid,p_job uuid)
returns integer language sql security definer set search_path=pg_catalog,pg_temp as $$
    select public.enqueue_problem_notification530(p_scenario,p_job,false)
$$;

insert into public.schema_migrations(version,name) values(530,'live_kerberos_problem_resumption');
commit;
