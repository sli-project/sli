begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_detection_shared_policy_lock756'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=755 and name='file_audit_restore_keeps_others')
       or exists(select 1 from public.schema_migrations where version>=756) then
        raise exception 'detection_shared_policy_lock756_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create table public.detection_policy_lock_restore756(signature text primary key,definition text not null);
revoke all on public.detection_policy_lock_restore756 from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;
insert into public.detection_policy_lock_restore756
select s.signature,pg_get_functiondef(s.signature::regprocedure)
from (values ('public.ensure_default_qw_policy_v262(text,integer,text)'),
             ('public.default_qw_policy_effective_id_v340(text,integer,text)')) s(signature);

-- A registered rule is only shared, as the scoring does: reading new events does
-- not wait for it. A new or draft rule is still taken for update at once, so no
-- transaction turns its share lock into an update lock.
do $patch$
declare
    body text := pg_get_functiondef('public.ensure_default_qw_policy_v262(text,integer,text)'::regprocedure);
    previous constant text := E'    perform 1 from public.semantic_risk_policies where policy_id=p_id and policy_version=p_version\n        and definition_sha256=digest and definition_json=d for update;\n';
    shared constant text := E'    perform 1 from public.semantic_risk_policies where policy_id=p_id and policy_version=p_version\n        and definition_sha256=digest and definition_json=d and lifecycle_status<>''draft'' for share;\n    if not found then\n    perform 1 from public.semantic_risk_policies where policy_id=p_id and policy_version=p_version\n        and definition_sha256=digest and definition_json=d for update;\n    end if;\n';
begin
    if length(body)-length(replace(body,previous,''))<>length(previous) then
        raise exception 'detection_shared_policy_lock756_shape' using errcode='55000';
    end if;
    execute replace(body,previous,shared);
end $patch$;

-- Rewording a default rule needs it for update while the scoring shares it.
alter function public.default_qw_policy_effective_id_v340(text,integer,text) set lock_timeout='15s';

-- Events stored up to here may lack the descriptors OldSd/NewSd. Identifiers come
-- from one sequence and nothing writes while migrations are applied.
create table public.folder_audit_legacy_boundary756(
    single boolean primary key default true check(single),
    last_event_id bigint not null);
revoke all on public.folder_audit_legacy_boundary756 from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;
insert into public.folder_audit_legacy_boundary756(last_event_id)
select greatest(coalesce((select max(event_id) from public.event_hot),0),
                coalesce((select max(event_id) from public.event_cold_facts),0));

-- Own changes of an older release: every condition of 752 but the content.
create function public.folder_audit_legacy_own756(p_events bigint[])
returns table(event_id bigint)
language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    select distinct own.event_id from public.folder_audit_own752(array(
        select e.id from public.semantic_event_source355 e
        cross join public.folder_audit_legacy_boundary756 b
        where e.id=any(p_events) and e.id<=b.last_event_id and not e.event_data_json ? 'NewSd')) own
$$;
revoke all on function public.folder_audit_legacy_own756(bigint[]) from public;
grant execute on function public.folder_audit_legacy_own756(bigint[]) to adlog_semantic_worker;

reset role;

-- Jobs already queued for such events only. One foreign or unknown event keeps the job.
with refs as materialized (
    select j.job_id,r->>'storage_kind' as kind,r->>'native_id' as native
    from public.semantic_risk_evaluation_jobs j
    join public.semantic_qw_signals s on s.signal_id=j.qw_signal_id
    cross join lateral jsonb_array_elements(s.document_json->'evidence_refs') r
    where j.source_kind='qw_signal' and j.evaluation_status in ('queued','failed','leased')
      and s.document_json->>'rule_id'='qw.dc-sacl-changed'
), own as materialized (
    select event_id::text as native from public.folder_audit_legacy_own756(array(
        select distinct native::bigint from refs where kind='core_event' and native ~ '^[0-9]{1,18}$'))
), eligible as (
    select refs.job_id from refs left join own on own.native=refs.native and refs.kind='core_event'
    group by refs.job_id having bool_and(own.native is not null)
)
update public.semantic_risk_evaluation_jobs j
set evaluation_status='completed',completed_at=now(),updated_at=now(),
    lease_token=null,lease_until=null,heartbeat_at=null,last_error_code=null,last_error_detail=null
from eligible where j.job_id=eligible.job_id;

insert into public.schema_migrations(version,name) values(756,'detection_shared_policy_lock');
commit;
