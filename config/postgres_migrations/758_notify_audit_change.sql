begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_notify_audit_change758'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=757 and name='file_audit_partial_folder')
       or exists(select 1 from public.schema_migrations where version>=758)
       or to_regprocedure('public.enqueue_problem_notification530(uuid,uuid,boolean)') is null
       or to_regprocedure('public.enqueue_problem_repeat575(uuid,uuid,bigint[],timestamptz)') is null
       or to_regprocedure('public.insert_problem_notification423(uuid,text,text,text,timestamptz)') is null
       or to_regprocedure('public.notification_route681(uuid,bigint,jsonb,text,text,text,integer,timestamptz,timestamptz,boolean)') is null
       or to_regprocedure('public.audit_change723(bigint,timestamptz)') is null
       or to_regprocedure('public.write_short_events349(jsonb)') is null
       or to_regprocedure('public.attest_short_event_input535(public.event_hot,public.event_hot,text)') is null
       or to_regprocedure('public.semantic_finding_in_domains_v265(bigint,bigint[])') is null then
        raise exception 'notify_audit_change758_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create table public.canonical_restore758(signature regprocedure primary key,definition text not null);
revoke all on public.canonical_restore758 from public;
insert into public.canonical_restore758
select signature,pg_get_functiondef(signature) from (values
    ('public.attest_short_event_input535(public.event_hot,public.event_hot,text)'::regprocedure),
    ('public.write_short_events349(jsonb)'::regprocedure),
    ('public.enqueue_problem_notification530(uuid,uuid,boolean)'::regprocedure),
    ('public.enqueue_problem_repeat575(uuid,uuid,bigint[],timestamptz)'::regprocedure),
    ('public.insert_problem_notification423(uuid,text,text,text,timestamptz)'::regprocedure),
    ('public.notification_route681(uuid,bigint,jsonb,text,text,text,integer,timestamptz,timestamptz,boolean)'::regprocedure)
) targets(signature);

-- Server-owned pins of the approved version 2 definitions. An installed policy
-- is never trusted by its own hash.
create table public.canonical_policies758(
    policy_id text primary key,
    policy_version integer not null,
    action_kind text not null unique,
    scenario_kind text not null unique,
    evidence_type text not null,
    definition_json jsonb not null,
    definition_sha256 bytea not null
);
revoke all on public.canonical_policies758 from public;
insert into public.canonical_policies758
select policy_id,2,action_kind,scenario_kind,evidence_type,document::jsonb,sha256(convert_to(document,'UTF8'))
from (values
    ('l1-audit-policy-changed','audit.policy.changed','security.audit_controls_changed','audit.policy.changed',
     $policy${"allowed_lateness_seconds":60,"expected_evidence_count":1,"explanation":"Exact named EventData from Event 4719 was observed","merge_window_seconds":300,"required_controls":[],"result_class":"security_incident","risk":{"class":"high","display_points":75,"hard_critical":false,"rationale":"Bounded Stage-8 L1 SHADOW policy match","raw_score":"75"},"scenario_kind":"security.audit_controls_changed","source_selector":{"action_kind":"audit.policy.changed"},"strict_roles":["source_host","actor"],"title":"Audit policy was changed","type":"scenario_policy"}$policy$),
    ('l1-privileged-group-member-added','group.member.added','security.privileged_group_member_added','group.member.added',
     $policy${"allowed_lateness_seconds":60,"expected_evidence_count":1,"explanation":"Exact group and member identities were observed","merge_window_seconds":300,"required_controls":[],"result_class":"security_incident","risk":{"class":"high","display_points":85,"hard_critical":false,"rationale":"Bounded Stage-8 L1 SHADOW policy match","raw_score":"85"},"scenario_kind":"security.privileged_group_member_added","source_selector":{"action_kind":"group.member.added"},"strict_roles":["source_host","container_entity","target_entity"],"title":"Member was added to a privileged group","type":"scenario_policy"}$policy$),
    ('l1-scheduled-task-created','scheduled_task.created','security.scheduled_task_created','scheduled_task.created.fragment',
     $policy${"allowed_lateness_seconds":60,"expected_evidence_count":1,"explanation":"Exact Task Scheduler Event 106 action was observed","merge_window_seconds":300,"required_controls":[],"result_class":"security_incident","risk":{"class":"medium","display_points":65,"hard_critical":false,"rationale":"Bounded Stage-8 L1 SHADOW policy match","raw_score":"65"},"scenario_kind":"security.scheduled_task_created","source_selector":{"action_kind":"scheduled_task.created"},"strict_roles":["source_host","target_entity"],"title":"Scheduled task was registered","type":"scenario_policy"}$policy$)
) pins(policy_id,action_kind,scenario_kind,evidence_type,document);

-- Admission already attests the live or history module of a packet. Keep it for
-- these event kinds too, as migration 401 does for tasks and services.
do $patch$
declare target record; patched text;
begin
    for target in select signature,definition from public.canonical_restore758
        where signature in ('public.attest_short_event_input535(public.event_hot,public.event_hot,text)'::regprocedure,'public.write_short_events349(jsonb)'::regprocedure)
    loop
        patched:=regexp_replace(target.definition,'in ?\(4697,4698,7045\)','in (106,4697,4698,4719,4728,4732,4756,7045)','g');
        if patched=target.definition then raise exception 'notify_audit758_origin_shape'; end if;
        execute patched;
    end loop;
end $patch$;

-- Returns the triggering record of this job only when every contribution and
-- every evidence record of the published problem proves the pinned action.
create function public.canonical_problem_proof758(p_scenario uuid,p_job uuid)
returns table(event_id bigint,event_at timestamptz,reason text,domain_id bigint)
language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    with subject as materialized (
        select f.id as finding_id,s.strict_keys_json as strict,pin.policy_id,pin.policy_version,pin.action_kind,
               pin.evidence_type,pin.definition_sha256,job.canonical_action_id,admission.updated_at as switched_on_at
        from public.semantic_risk_evaluation_jobs job
        join public.canonical_policies758 pin on pin.policy_id=job.policy_id and pin.policy_version=job.policy_version
        join public.semantic_risk_policies policy on policy.policy_id=pin.policy_id
            and policy.policy_version=pin.policy_version and policy.source_kind='canonical_action'
            and policy.definition_sha256=pin.definition_sha256 and policy.definition_json=pin.definition_json
        join public.semantic_policy_admission admission on admission.policy_id=pin.policy_id
            and admission.policy_version=pin.policy_version and admission.enabled
        join public.semantic_risk_policy_subscriptions subscription on subscription.policy_id=pin.policy_id
            and subscription.policy_version=pin.policy_version and subscription.source_kind='canonical_action'
            and subscription.selector_value=pin.action_kind and subscription.definition_sha256=pin.definition_sha256
        join public.semantic_risk_evaluation_results result on result.job_id=job.job_id and result.scenario_id=p_scenario
            and result.evaluation_mode='enabled' and result.conclusion_state='observed'
        join public.semantic_security_scenarios s on s.scenario_id=p_scenario
            and s.scenario_kind=pin.scenario_kind and s.evidence_state='ready'
        join public.semantic_finding_publications publication on publication.scenario_id=s.scenario_id
        join public.findings f on f.id=publication.finding_id
            and f.fingerprint='semantic:'||encode(s.scenario_key,'hex') and f.rule_code='semantic.'||pin.scenario_kind
        where job.job_id=p_job and job.source_kind='canonical_action' and job.evaluation_mode='enabled'
          and public.semantic_policy_mode_v160(pin.policy_id,pin.policy_version,policy.lifecycle_status)='enabled'
    ), proven as materialized (
        select evidence.normalized_event_id,step.canonical_action_id,copy.event_id,copy.time_created_utc,
               copy.domain_id,copy.source_sha256,n.normalizer_version
        from subject
        join public.semantic_scenario_evidence evidence on evidence.scenario_id=p_scenario
        join public.normalized_events n on n.normalized_event_id=evidence.normalized_event_id
        join public.semantic_scenario_steps step on step.scenario_id=p_scenario and step.source_kind='canonical_action'
        join public.canonical_action_evidence link on link.canonical_action_id=step.canonical_action_id
            and link.normalized_event_id=evidence.normalized_event_id
        join public.canonical_actions action on action.canonical_action_id=step.canonical_action_id
            and action.action_kind=subject.action_kind and action.assembler_id='semantic-action-assembler'
            and action.semantic_contract_version=1
            and action.action_status not in('contradicted','superseded','quarantined')
            and action.attributes_json#>>'{material_identity,source_event_id}'=n.source_event_id::text
        join public.finding_event_copies337 copy on copy.finding_id=subject.finding_id
            and copy.event_id=n.source_event_id and copy.time_created_utc=n.occurred_at_utc
            and copy.source_sha256=n.source_event_sha256 and copy.evidence_role='semantic_scenario'
        cross join lateral (
            select coalesce(copy.method->'$principals','{}'::jsonb)||copy.method||copy.outcome||copy.fields as data
        ) native
        join public.servers host on host.id::text=copy.method->>'$server_id' and host.domain_id=copy.domain_id
            and host.is_active and host.role='domain_controller'
        where copy.domain_id>0 and copy.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
          and n.processing_status='normalized' and n.semantic_type=subject.evidence_type
          and n.facts_json->>'domain_id'=copy.domain_id::text
          and n.roles_json->>'source_host'=copy.method->>'$server_id'
          and subject.strict->>'source_host'=copy.method->>'$server_id'
          and not exists(select 1 from jsonb_each_text(subject.strict) key
              where n.roles_json->>key.key is distinct from key.value)
          and case subject.action_kind
              when 'audit.policy.changed' then copy.event_kind=4719
                  and copy.method->>'$channel'='Security'
                  and copy.method->>'$provider'='Microsoft-Windows-Security-Auditing'
                  and n.facts_json->>'audit_subcategory_guid'=btrim(native.data->>'SubcategoryGuid',E' \t\r\n')
                  and n.facts_json->>'audit_policy_changes'=btrim(native.data->>'AuditPolicyChanges',E' \t\r\n')
              when 'group.member.added' then copy.event_kind in (4728,4732,4756)
                  and copy.method->>'$channel'='Security'
                  and copy.method->>'$provider'='Microsoft-Windows-Security-Auditing'
                  and n.facts_json->>'group'=coalesce(
                      nullif(btrim(native.data->>'TargetSid',E' \t\r\n'),''),
                      nullif(btrim(native.data->>'TargetUserName',E' \t\r\n'),''),
                      nullif(btrim(native.data->>'GroupName',E' \t\r\n'),''))
                  and n.facts_json->>'member'=coalesce(
                      nullif(btrim(native.data->>'MemberSid',E' \t\r\n'),''),
                      nullif(btrim(native.data->>'MemberName',E' \t\r\n'),''))
              when 'scheduled_task.created' then
                  (copy.event_kind=4698 and copy.method->>'$channel'='Security'
                      and copy.method->>'$provider'='Microsoft-Windows-Security-Auditing'
                   or copy.event_kind=106 and copy.method->>'$channel'='Microsoft-Windows-TaskScheduler/Operational'
                      and copy.method->>'$provider'='Microsoft-Windows-TaskScheduler')
                  and n.facts_json->>'task_name'=coalesce(
                      nullif(btrim(native.data->>'TaskName',E' \t\r\n'),''),
                      nullif(btrim(native.data->>'TaskNamePath',E' \t\r\n'),''))
              else false end
    ), complete as materialized (
        select subject.finding_id,subject.canonical_action_id,subject.switched_on_at,(select min(p.domain_id) from proven p) as domain_id
        from subject
        where exists(select 1 from proven p where p.canonical_action_id=subject.canonical_action_id)
          and (select count(distinct p.domain_id) from proven p)=1
          and not exists(select 1 from public.semantic_scenario_evidence e
              where e.scenario_id=p_scenario
                and not exists(select 1 from proven p where p.normalized_event_id=e.normalized_event_id))
          and not exists(select 1 from public.semantic_scenario_steps step
              where step.scenario_id=p_scenario and step.source_kind<>'canonical_action')
          and exists(select 1 from public.semantic_risk_contributions c
              where c.scenario_id=p_scenario and c.canonical_action_id=subject.canonical_action_id)
          and not exists(select 1 from public.semantic_risk_contributions c
              where c.scenario_id=p_scenario and (c.source_kind<>'canonical_action'
                  or c.policy_id<>subject.policy_id or c.policy_version<>subject.policy_version
                  or c.policy_sha256<>subject.definition_sha256))
    )
    select t.event_id,t.time_created_utc,
           -- What happened before the check was switched on is shown, not sent.
           -- The controller's clock may differ by the Kerberos tolerance.
           case when origin.module_id='sli.windows.ad-dc' and t.time_created_utc>=complete.switched_on_at-interval '5 minutes' and exists(
                    select 1 from public.semantic_processing_outbox normal
                    where normal.source_event_id=t.event_id and normal.job_kind='normalize_event'
                      and normal.status='completed' and normal.processor_version=t.normalizer_version)
                then 'live'
                when origin.module_id='sli.windows.ad-dc-history' then 'history_import'
                else 'historical_replay' end,
           complete.domain_id
    from complete
    join proven t on t.canonical_action_id=complete.canonical_action_id
    left join public.dc_catalog_event_origins401 origin on origin.event_id=t.event_id
        and origin.source_sha256=t.source_sha256
    where public.semantic_finding_in_domains_v265(complete.finding_id,array[complete.domain_id])
$$;
revoke all on function public.canonical_problem_proof758(uuid,uuid) from public;
grant execute on function public.canonical_problem_proof758(uuid,uuid) to adlog_semantic_worker;

create function public.notification_canonical_domain758(p_job uuid,p_lease uuid,p_domains bigint[])
returns boolean language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    select exists (
        select 1 from public.notification_outbox job
        join public.semantic_finding_publications publication on publication.scenario_id=job.publication_scenario_id
        where job.id=p_job and job.lease_token=p_lease and job.state='sending'
          and job.lease_until>statement_timestamp() and job.object_kind='semantic_finding'
          and exists(select 1 from public.canonical_problem_proof758(publication.scenario_id,publication.first_job_id))
          and public.semantic_finding_in_domains_v265(publication.finding_id,p_domains)
    )
$$;
revoke all on function public.notification_canonical_domain758(uuid,uuid,bigint[]) from public;
grant execute on function public.notification_canonical_domain758(uuid,uuid,bigint[]) to adlog_notification_worker;

-- One operation is the 723 chain (gaps of at most 15 seconds) of audit records
-- of one server, across the weakening check and the audit change problem. Each
-- recipient gets one message per channel: a sent one stays, otherwise an
-- immediate one goes before a digest, and then the weakening check wins.
create function public.audit_dedupe758(fid bigint,stamp timestamptz) returns void
language plpgsql set search_path=pg_catalog,pg_temp as $$
declare server text; peers bigint[]; lo timestamptz:=stamp; hi timestamptz:=stamp; edge timestamptz; moved boolean;
begin
    select c.method->>'$server_id' into server
    from public.findings f join public.finding_event_copies337 c on c.finding_id=f.id
    where f.id=fid and f.rule_code in ('semantic.qw.audit-disabled','semantic.security.audit_controls_changed')
      and c.event_kind=4719 and c.evidence_role='semantic_scenario'
    limit 1;
    if server is null then return; end if;
    select array_agg(f.id) into peers from public.findings f
    where f.rule_code in ('semantic.qw.audit-disabled','semantic.security.audit_controls_changed')
      and exists(select 1 from public.finding_event_copies337 c where c.finding_id=f.id
          and c.event_kind=4719 and c.method->>'$server_id'=server);
    loop
        moved:=false;
        select min(c.time_created_utc) into edge
        from unnest(peers) peer(id) join public.finding_event_copies337 c on c.finding_id=peer.id
            and c.time_created_utc>=lo-interval '15 seconds' and c.time_created_utc<lo
        where c.event_kind=4719 and c.evidence_role='semantic_scenario' and c.method->>'$server_id'=server;
        if edge is not null then lo:=edge; moved:=true; end if;
        select max(c.time_created_utc) into edge
        from unnest(peers) peer(id) join public.finding_event_copies337 c on c.finding_id=peer.id
            and c.time_created_utc<=hi+interval '15 seconds' and c.time_created_utc>hi
        where c.event_kind=4719 and c.evidence_role='semantic_scenario' and c.method->>'$server_id'=server;
        if edge is not null then hi:=edge; moved:=true; end if;
        exit when not moved;
    end loop;

    -- A claim must not slip between the ranking and the cancellation.
    perform 1 from public.notification_outbox j
    join public.semantic_finding_publications p on p.scenario_id=j.object_id
    where p.finding_id=any(peers) and j.object_kind='semantic_finding' and j.evidence_at between lo and hi
    order by j.id for update of j;

    with intents as (
        select j.id,j.channel,j.recipient_user_id,j.rule_stage,j.created_at,j.state,p.finding_id
        from public.notification_outbox j join public.semantic_finding_publications p on p.scenario_id=j.object_id
        where p.finding_id=any(peers) and j.evidence_at between lo and hi and j.state<>'cancelled'
          and j.severity_raised is not true and j.object_kind='semantic_finding'
        union all
        select j.id,j.channel,j.recipient_user_id,j.row_json->>'rule_stage',j.created_at,'pending',p.finding_id
        from public.notification_deferred560 j join public.semantic_finding_publications p on p.scenario_id=j.object_id
        where p.finding_id=any(peers) and (j.row_json->>'evidence_at')::timestamptz between lo and hi
          and (j.row_json->>'severity_raised')::boolean is not true and j.object_kind='semantic_finding'
    ), ranked as (
        select i.id,row_number() over(
            partition by i.channel,case when i.channel in ('syslog','webhook') then 0 else i.recipient_user_id end,
                case when i.rule_stage in ('reminder','escalation') then i.rule_stage else 'initial' end
            order by case when i.state in ('accepted','sending','delivery_unknown') then 0
                          when i.state in ('pending','retry') then 1
                          else 2 end,
                i.rule_stage is not distinct from 'digest',
                f.rule_code<>'semantic.qw.audit-disabled',i.created_at,i.id) as position
        from intents i join public.findings f on f.id=i.finding_id
    ), duplicates as (select id from ranked where position>1),
    parked as (delete from public.notification_deferred560 where id in(select id from duplicates))
    update public.notification_outbox set state='cancelled',updated_at=clock_timestamp()
    where id in(select id from duplicates) and state in ('pending','retry');
end $$;
revoke all on function public.audit_dedupe758(bigint,timestamptz) from public;

do $patch$
declare original text; patched text; anchor text;
begin
    select definition into strict original from public.canonical_restore758
        where signature='public.enqueue_problem_notification530(uuid,uuid,boolean)'::regprocedure;
    anchor:='if current_job.source_kind=''qw_signal'' then';
    if strpos(original,anchor)=0 then raise exception 'notify_audit758_problem_shape'; end if;
    execute replace(original,anchor,
        $new$select proven.event_at,proven.reason into event_at,reason
    from public.canonical_problem_proof758(p_scenario,p_job) proven;
    if found then null;
    elsif current_job.source_kind='qw_signal' then$new$);

    select definition into strict original from public.canonical_restore758
        where signature='public.enqueue_problem_repeat575(uuid,uuid,bigint[],timestamptz)'::regprocedure;
    anchor:='elsif current_job.source_kind=''canonical_action'' then';
    if strpos(original,anchor)=0 then raise exception 'notify_audit758_repeat_shape'; end if;
    execute replace(original,anchor,
        $new$elsif current_job.source_kind='canonical_action'
          and exists(select 1 from public.canonical_problem_proof758(p_scenario,p_job)) then
        select proven.event_id,proven.event_at,case when proven.reason='live' then 'repeat' else proven.reason end
        into event_id,event_at,reason
        from public.canonical_problem_proof758(p_scenario,p_job) proven
        where proven.event_id=any(p_added_events);
    elsif current_job.source_kind='canonical_action' then$new$);

    select definition into strict original from public.canonical_restore758
        where signature='public.insert_problem_notification423(uuid,text,text,text,timestamptz)'::regprocedure;
    -- Separate audit operations are separate messages. The operation itself is
    -- deduplicated below, so the 24-hour incident clock does not apply.
    anchor:='if not raised and reason=''repeat'' and exists(';
    if strpos(original,anchor)=0 then raise exception 'notify_audit758_admission_shape'; end if;
    patched:=replace(original,anchor,
        $new$if not raised and reason='repeat' and exists(select from public.findings
                    where id=finding and rule_code='semantic.security.audit_controls_changed') then
                null;
            elsif not raised and reason='repeat' and exists($new$);
    -- Late evidence can join two operations even when nothing new is admitted.
    anchor:='if live and finding is not null and p_key not like ''reopen:%'' then';
    if strpos(patched,anchor)=0 then raise exception 'notify_audit758_join_shape'; end if;
    patched:=replace(patched,anchor,'perform public.audit_dedupe758(finding,p_at);'||E'\n    '||anchor);
    anchor:='added:=public.notification_route681(p_scenario,finding,null,p_key,p_severity,reason,minutes,p_at,at_now,raised);';
    if strpos(patched,anchor)=0 then raise exception 'notify_audit758_route_shape'; end if;
    execute replace(patched,anchor,anchor||E'\n    perform public.audit_dedupe758(finding,p_at);');

    select definition into strict original from public.canonical_restore758
        where signature='public.notification_route681(uuid,bigint,jsonb,text,text,text,integer,timestamptz,timestamptz,boolean)'::regprocedure;
    anchor:='rule_code=''semantic.qw.audit-disabled''';
    if strpos(original,anchor)=0 then raise exception 'notify_audit758_match_shape'; end if;
    execute replace(original,anchor,'rule_code in (''semantic.qw.audit-disabled'',''semantic.security.audit_controls_changed'')');
end $patch$;

insert into public.schema_migrations(version,name) values(758,'notify_audit_change');
reset role;
commit;
