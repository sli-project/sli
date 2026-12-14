begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_dc_task_proof600'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=599 and name='sigma_cidr_history')
       or exists(select 1 from public.schema_migrations where version>=600)
       or to_regprocedure('public.short_event_document337(public.event_hot)') is null
       or to_regclass('public.dc_task_proof600') is not null then
        raise exception 'dc_task_proof600_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- No grants on the handoff. It belongs to one pending job, not a second event log.
-- Reuse a saved handoff after rollback without replacing it from an untrusted projection.
-- A rollback vault is private, owner-controlled and FK bound. A changed owner,
-- unexpected ACL (including a column grant), rule or user trigger fails closed.
do $guard$
declare
    rel constant regclass:=to_regclass('public.dc_task_proof_saved600');
begin
    if rel is null then return; end if;
    lock table public.dc_task_proof_saved600 in access exclusive mode;
    if not exists(select 1 from pg_class where oid=rel and relkind='r' and relpersistence='p'
           and relowner='adlog_storage_owner'::regrole and not relrowsecurity and not relispartition)
       or exists(select 1 from pg_class c cross join lateral aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
           where c.oid=rel and a.grantee<>c.relowner)
       or exists(select 1 from pg_attribute where attrelid=rel and attacl is not null)
       or exists(select 1 from pg_trigger where tgrelid=rel and not tgisinternal)
       or exists(select 1 from pg_rewrite where ev_class=rel)
       or not exists(select 1 from pg_constraint where conrelid=rel and contype='f' and confdeltype='c'
           and confrelid='public.semantic_risk_evaluation_jobs'::regclass and convalidated)
    then raise exception 'dc_task_proof600_private_state_invalid' using errcode='55000'; end if;
end $guard$;
alter table if exists public.dc_task_proof_saved600 rename to dc_task_proof600;
create table if not exists public.dc_task_proof600 (
    job_id uuid primary key references public.semantic_risk_evaluation_jobs(job_id) on delete cascade,
    signal_id text not null,
    proof public.event_hot,
    signal_digest bytea not null,
    policy_id text not null,
    prior_status text not null,
    prior_attempts integer not null,
    prior_error text,
    prior_detail text,
    recovered_at timestamptz
);
revoke all on public.dc_task_proof600 from public, adlog_user, adlog_storage_worker, adlog_semantic_worker;

-- Only an admitted hot record (or a previously linked, identical protected copy)
-- is a witness. The general cold journal is a projection, not an admission oracle.
create function public.capture_dc_task600(j public.semantic_risk_evaluation_jobs) returns void
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare d jsonb; r jsonb; sc jsonb; stamp timestamptz; native bigint; digest bytea; e public.event_hot;
begin
    if j.source_kind<>'qw_signal' or j.evaluation_mode<>'enabled'
       or j.policy_id not like 'default:qw.dc-task-updated:%' or j.policy_version<>1
       or j.qw_signal_id is distinct from j.source_reference
       or j.evaluation_status not in ('queued','leased','failed','quarantined') then return; end if;
    select s.document_json into d from public.semantic_qw_signals s
    where s.signal_id=j.qw_signal_id and s.evaluation_mode='enabled'
      and s.document_json->>'rule_id'='qw.dc-task-updated'
      and s.document_json->>'conclusion_state'='observed'
      and jsonb_array_length(s.document_json->'evidence_refs')=1;
    if not found then return; end if;
    r:=d#>'{evidence_refs,0}'; sc:=r->'scope';
    if (r->>'storage_kind'='core_event' and sc->>'plugin_id'='sli.windows.ad-dc'
        and sc->>'collection_scope_id'='' and r->>'sha256' ~ '^[0-9a-f]{64}$'
        and r->>'native_id' ~ '^[1-9][0-9]{0,18}$' and pg_input_is_valid(r->>'native_id','bigint')
        and pg_input_is_valid(d->>'occurred_at_utc','timestamptz')) is not true then return; end if;
    stamp:=(d->>'occurred_at_utc')::timestamptz; native:=(r->>'native_id')::bigint; digest:=decode(r->>'sha256','hex');
    select h.* into e from public.event_hot h
    where h.time_created_utc=stamp and h.event_id=native;
    if not found then
        -- Strictly one existing protected finding copy with the original typed link.
        select c.event_id,c.time_created_utc,c.event_kind,c.domain_id,c.actor,c.target,c.source,
               c.computer,c.method,c.outcome,c.fields,c.source_sha256,c.event_record_id into e
        from public.finding_event_copies337 c join public.finding_evidence_refs ref
          on ref.finding_id=c.finding_id and ref.evidence_role=c.evidence_role
        where c.event_id=native and c.time_created_utc=stamp and c.evidence_role='semantic_scenario'
          and ref.installation_id::text=sc->>'installation_id' and ref.plugin_id='sli.windows.ad-dc'
          and ref.source_instance_id=sc->>'source_instance_id' and ref.source_generation=sc->>'source_generation'
          and ref.collection_scope_id='' and ref.storage_kind='core_event'
          and ref.native_id=r->>'native_id' and ref.sha256=r->>'sha256'
          and not exists(select 1 from public.finding_event_copies337 x
                         where x.event_id=native and x.finding_id<>c.finding_id);
    end if;
    if (j.qw_signal_id=encode(sha256(convert_to(public.password_v2_json_compact(d-'received_at_utc'),'UTF8')),'hex')
        and e.event_kind=4702 and e.event_record_id is not null and e.source_sha256=digest
        and e.method->>'$channel'='Security' and e.method->>'$provider'='Microsoft-Windows-Security-Auditing'
        and (e.method->'$origin')-'agent_id'-'log_source_id'=sc
        and e.method#>>'{$origin,agent_id}' is not null) is not true then e:=null; end if;
    insert into public.dc_task_proof600(job_id,signal_id,proof,signal_digest,policy_id,prior_status,prior_attempts,prior_error,prior_detail)
    values(j.job_id,j.qw_signal_id,e,sha256(convert_to(d::text,'UTF8')),j.policy_id,j.evaluation_status,j.attempt_count,
       case when j.last_error_code='semantic_processing_failed' then j.last_error_code end,
       case when j.last_error_detail='{"code":"semantic_processing_failed","step":"risk","sql_state":null}'
            then j.last_error_detail end)
    on conflict do nothing;
end $$;
revoke all on function public.capture_dc_task600(public.semantic_risk_evaluation_jobs) from public;

create function public.on_dc_task600() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    if tg_op='INSERT' then perform public.capture_dc_task600(new);
    elsif new.evaluation_status='completed' then
        delete from public.dc_task_proof600 where job_id=new.job_id and prior_error is null;
        update public.dc_task_proof600 set proof=null where job_id=new.job_id;
    end if;
    return null;
end $$;
revoke all on function public.on_dc_task600() from public;
create trigger dc_task_enqueue600 after insert on public.semantic_risk_evaluation_jobs
    for each row when (new.policy_id like 'default:qw.dc-task-updated:%')
    execute function public.on_dc_task600();
create trigger dc_task_complete600 after update of evaluation_status on public.semantic_risk_evaluation_jobs
    for each row when (new.policy_id like 'default:qw.dc-task-updated:%' and new.evaluation_status='completed')
    execute function public.on_dc_task600();

-- A worker may have completed the job using normal hot proof while at 599.
delete from public.dc_task_proof600 p using public.semantic_risk_evaluation_jobs j
 where p.job_id=j.job_id and j.evaluation_status='completed' and p.prior_error is null;
update public.dc_task_proof600 p set proof=null from public.semantic_risk_evaluation_jobs j
 where p.job_id=j.job_id and j.evaluation_status='completed' and (p.proof).event_id is not null;

-- The DDL lock serializes admission. No replay or publication during migration.
select public.capture_dc_task600(j) from public.semantic_risk_evaluation_jobs j
where j.evaluation_status in ('queued','leased','failed','quarantined')
  and j.evaluation_mode='enabled' and j.policy_id like 'default:qw.dc-task-updated:%';

create function public.dc_task_retired600(p_signal text) returns boolean
language sql stable set search_path=pg_catalog,pg_temp as $$
    select exists(select 1 from public.semantic_qw_signals s
        join public.short_event_generation524 g on g.retired and g.day=(
            case when pg_input_is_valid(s.document_json->>'occurred_at_utc','timestamptz')
                 then (s.document_json->>'occurred_at_utc')::timestamptz end at time zone 'UTC')::date
        join public.short_event_retirement524 r on r.generation=g.generation
          and r.event_ids @> (case when pg_input_is_valid(s.document_json#>>'{evidence_refs,0,native_id}','bigint')
                     then (s.document_json#>>'{evidence_refs,0,native_id}')::bigint end)
        where s.signal_id=p_signal and s.document_json->>'rule_id'='qw.dc-task-updated')
$$;
revoke all on function public.dc_task_retired600(text) from public;

-- Preserve the exact previous machine reason in the protected record. Never
-- reopen unproven work, charge artificial attempts, or claim it was published.
update public.semantic_risk_evaluation_jobs j set evaluation_status='quarantined',
    last_error_code='semantic_retired_evidence_unconfirmed',
    last_error_detail='{"code":"semantic_retired_evidence_unconfirmed","step":"risk"}'
from public.dc_task_proof600 p
where p.job_id=j.job_id and p.signal_id=j.qw_signal_id and (p.proof).event_id is null
  and j.evaluation_status in ('failed','quarantined') and j.last_error_code='semantic_processing_failed'
  and j.last_error_detail='{"code":"semantic_processing_failed","step":"risk","sql_state":null}'
  and public.dc_task_retired600(p.signal_id)
  and not exists(select 1 from public.semantic_risk_evaluation_results x where x.job_id=j.job_id)
  and not exists(select 1 from public.semantic_finding_publications x where x.first_job_id=j.job_id);

-- Match the session login, active assignment and evidence scope on every read.
create function public.checked_dc_task600(p_job uuid,p_token uuid) returns setof public.event_hot
language sql stable set search_path=pg_catalog,pg_temp as $$
    select (p.proof).* from public.dc_task_proof600 p
    join public.semantic_risk_evaluation_jobs j on j.job_id=p.job_id and j.qw_signal_id=p.signal_id
    join public.semantic_qw_signals s on s.signal_id=p.signal_id
    join public.semantic_risk_policies pol on pol.policy_id=j.policy_id and pol.policy_version=j.policy_version
    join public.semantic_policy_admission a on a.policy_id=j.policy_id and a.policy_version=j.policy_version
    join public.finding_evidence_source_bindings b
      on b.installation_id::text=(p.proof).method#>>'{$origin,installation_id}'
      and b.agent_id::text=(p.proof).method#>>'{$origin,agent_id}'
      and b.source_instance_id=(p.proof).method#>>'{$origin,source_instance_id}'
      and b.source_generation=(p.proof).method#>>'{$origin,source_generation}'
      and b.collection_scope_id='' and b.plugin_id='sli.windows.ad-dc' and b.storage_kind='core_event'
    join pg_roles login on login.oid=b.principal_oid and login.rolname=b.principal_name and login.rolname=session_user
    join public.log_sources ls on ls.id::text=(p.proof).method#>>'{$origin,log_source_id}' and ls.name='Security'
    where p.job_id=p_job and (p.proof).event_kind=4702 and j.evaluation_mode='enabled'
      and j.policy_id=p.policy_id and j.policy_id like 'default:qw.dc-task-updated:%' and j.policy_version=1
      and s.evaluation_mode='enabled' and s.document_json->>'rule_id'='qw.dc-task-updated'
      and s.document_json->>'conclusion_state'='observed'
      and p.signal_digest=sha256(convert_to(s.document_json::text,'UTF8'))
      and p.signal_id=encode(sha256(convert_to(public.password_v2_json_compact(s.document_json-'received_at_utc'),'UTF8')),'hex')
      and jsonb_array_length(s.document_json->'evidence_refs')=1
      and s.document_json#>>'{evidence_refs,0,storage_kind}'='core_event'
      and s.document_json#>>'{evidence_refs,0,native_id}'=(p.proof).event_id::text
      and s.document_json#>>'{evidence_refs,0,sha256}'=encode((p.proof).source_sha256,'hex')
      and s.document_json#>'{evidence_refs,0,scope}'=((p.proof).method->'$origin')-'agent_id'-'log_source_id'
      and (s.document_json->>'occurred_at_utc')::timestamptz=(p.proof).time_created_utc
      and (p.proof).event_record_id is not null and (p.proof).method->>'$channel'='Security'
      and (p.proof).method->>'$provider'='Microsoft-Windows-Security-Auditing'
      and j.source_kind='qw_signal' and j.source_reference=p.signal_id
      and a.enabled and public.semantic_policy_mode_v160(pol.policy_id,pol.policy_version,pol.lifecycle_status)='enabled'
      and pol.definition_json#>>'{source_selector,rule_id}'='qw.dc-task-updated'
      and public.semantic_source_active320(b.agent_id,b.plugin_id,'Security')
      and public.dc_task_retired600(p.signal_id)
      and not exists(select 1 from public.event_hot h where h.event_id=(p.proof).event_id)
      and exists(select 1 from public.semantic_t109_seen x
          where x.storage_kind='core_event' and x.native_id=(p.proof).event_id::text
            and x.scope_json=s.document_json#>'{evidence_refs,0,scope}')
      and ((p_token is not null and j.evaluation_status='leased' and j.lease_token=p_token and j.lease_until>statement_timestamp())
        or (p_token is null and p.recovered_at is null and p.prior_status='quarantined'
           and j.evaluation_status='quarantined' and j.attempt_count=j.max_attempts and p.prior_attempts=j.attempt_count
           and j.last_error_code='semantic_processing_failed' and p.prior_error=j.last_error_code
           and p.prior_detail=j.last_error_detail
           and not exists(select 1 from public.semantic_risk_evaluation_results x where x.job_id=j.job_id)
           and not exists(select 1 from public.semantic_finding_publications x where x.first_job_id=j.job_id)))
$$;
revoke all on function public.checked_dc_task600(uuid,uuid) from public;

create function public.read_dc_task600(p_job uuid,p_token uuid,p_signal text) returns jsonb
language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    select public.short_event_document337(h)
    from public.checked_dc_task600(p_job,p_token) h
    where p_token is not null and exists(select 1 from public.dc_task_proof600 p
       where p.job_id=p_job and p.signal_id=p_signal)
$$;
revoke all on function public.read_dc_task600(uuid,uuid,text) from public;
grant execute on function public.read_dc_task600(uuid,uuid,text) to adlog_semantic_worker;

create function public.link_dc_task600(p_job uuid,p_token uuid,p_finding bigint,p_scenario uuid) returns boolean
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare h public.event_hot; sc jsonb; digest text;
begin
    if p_token is null or not exists(
        select 1 from public.semantic_risk_evaluation_results x
        join public.semantic_security_scenarios s on s.scenario_id=x.scenario_id
        join public.semantic_scenario_steps t on t.scenario_id=s.scenario_id and t.source_kind='qw_signal'
        join public.dc_task_proof600 p on p.job_id=x.job_id and p.signal_id=t.qw_signal_id
        join public.findings f on f.fingerprint='semantic:'||encode(s.scenario_key,'hex')
        where x.job_id=p_job and s.scenario_id=p_scenario and x.evaluation_mode='enabled'
          and x.conclusion_state='observed' and s.scenario_kind='qw.dc-task-updated'
          and f.id=p_finding and f.rule_code='semantic.qw.dc-task-updated' and f.severity='high'
          and s.evidence_state='ready' and s.step_count=1)
        then raise exception 'dc_task_publication_denied600' using errcode='42501'; end if;
    select * into strict h from public.checked_dc_task600(p_job,p_token);
    sc:=h.method->'$origin'; digest:=encode(h.source_sha256,'hex');
    insert into public.finding_evidence_refs(finding_id,installation_id,plugin_id,source_instance_id,
        source_generation,collection_scope_id,storage_kind,native_id,sha256)
    values(p_finding,(sc->>'installation_id')::uuid,'sli.windows.ad-dc',sc->>'source_instance_id',
        sc->>'source_generation','','core_event',h.event_id::text,digest);
    insert into public.finding_event_copies337
        select p_finding,h.event_id,h.time_created_utc,h.event_kind,h.domain_id,h.actor,h.target,h.source,h.computer,
               h.method,h.outcome,h.fields,h.source_sha256,'semantic_scenario','enabled semantic scenario evidence',h.event_record_id;
    return true;
end $$;
revoke all on function public.link_dc_task600(uuid,uuid,bigint,uuid) from public;
grant execute on function public.link_dc_task600(uuid,uuid,bigint,uuid) to adlog_semantic_worker;

-- One additional lease for the exact, independently witnessed pre-upgrade
-- terminal failure. No widening of the ordinary retry policy.
create function public.claim_dc_task600(p_token uuid) returns setof public.semantic_risk_evaluation_jobs
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare selected uuid;
begin
    if p_token is null then return; end if;
    select p.job_id into selected from public.dc_task_proof600 p
      join public.semantic_risk_evaluation_jobs j using(job_id)
      where p.prior_status='quarantined' and p.recovered_at is null and (p.proof).event_id is not null
        and exists(select 1 from public.checked_dc_task600(p.job_id,null))
      order by p.job_id for update of j,p skip locked limit 1;
    if not found then return; end if;
    update public.dc_task_proof600 set recovered_at=clock_timestamp() where job_id=selected;
    return query update public.semantic_risk_evaluation_jobs j set evaluation_status='leased',
       attempt_count=attempt_count+1,lease_token=p_token,lease_until=now()+interval '300 seconds',
       heartbeat_at=now(),updated_at=now(),last_error_code=null,last_error_detail=null
       where j.job_id=selected and j.evaluation_status='quarantined' and j.attempt_count=j.max_attempts
       returning j.*;
end $$;
revoke all on function public.claim_dc_task600(uuid) from public;
grant execute on function public.claim_dc_task600(uuid) to adlog_semantic_worker;

-- The notification transaction has already produced its typed copy. Recheck
-- that copy against the same lease for this contribution only. The existing
-- freshness, grouping, admission and recipient checks remain in place.
create table public.dc_task_restore600(definition text not null);
revoke all on public.dc_task_restore600 from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;
do $patch$
declare
    sig constant regprocedure:='public.enqueue_problem_notification530(uuid,uuid,boolean)'::regprocedure;
    src text:=pg_get_functiondef(sig);
    anchor constant text:='or public.qw_signal_evidence_allowed(signal.document_json,true) is not true)';
begin
    if (select proowner from pg_proc where oid=sig)<>'adlog_storage_owner'::regrole
       or length(src)-length(replace(src,anchor,''))<>length(anchor) then
        raise exception 'dc_task_notification_shape600';
    end if;
    insert into public.dc_task_restore600 values(src);
    execute replace(src,anchor,$new$or (public.qw_signal_evidence_allowed(signal.document_json,true) is not true
                    and not exists(
                        select 1 from public.semantic_risk_evaluation_jobs verified
                        join public.semantic_finding_publications linked on linked.first_job_id=verified.job_id
                        cross join lateral public.checked_dc_task600(verified.job_id,verified.lease_token) h
                        join public.finding_event_copies337 c on c.event_id=h.event_id
                          and c.source_sha256=h.source_sha256 and c.time_created_utc=h.time_created_utc
                          and c.event_kind=4702 and c.domain_id=h.domain_id and c.event_record_id=h.event_record_id
                          and c.method=h.method and c.outcome=h.outcome and c.fields=h.fields
                        where verified.job_id=p_job and verified.qw_signal_id=step.qw_signal_id
                          and linked.scenario_id=p_scenario and linked.finding_id=finding
                          and c.finding_id=finding and c.evidence_role='semantic_scenario')))$new$);
end $patch$;

-- Early terminal classification keeps its real attempt counter. Keep 584's
-- age, publication, evidence, notification, transaction and lock checks.
do $patch$
declare
    sig constant regprocedure:='public.prune_qw_signals583(timestamptz,integer,timestamptz,text)'::regprocedure;
    src text:=pg_get_functiondef(sig);
    anchor constant text:='j.evaluation_status=''quarantined'' and j.attempt_count>=j.max_attempts';
begin
    if (select proowner from pg_proc where oid=sig)<>'adlog_storage_owner'::regrole
       or length(src)-length(replace(src,anchor,''))<>length(anchor) then
        raise exception 'dc_task_retention_shape600';
    end if;
    insert into public.dc_task_restore600 values(src);
    execute replace(src,anchor,$new$j.evaluation_status='quarantined' and (j.attempt_count>=j.max_attempts or (
                   j.last_error_code='semantic_retired_evidence_unconfirmed'
                   and exists(select 1 from public.dc_task_proof600 p
                              where p.job_id=j.job_id and p.signal_id=j.qw_signal_id
                                and (p.proof).event_id is null and p.prior_error='semantic_processing_failed'
                                and p.prior_detail is not null and p.prior_status='failed')))$new$);
end $patch$;
reset role;
insert into public.schema_migrations(version,name) values(600,'dc_task_proof');
commit;
