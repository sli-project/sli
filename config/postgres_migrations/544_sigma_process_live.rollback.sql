begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_sigma_process_live544'));
select pg_advisory_xact_lock(hashtext('sli_sigma_live433_worker'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=544 and name='sigma_process_live')
       or exists(select 1 from public.schema_migrations where version>544) then
        raise exception 'sigma_process_live544_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Keep catalog revisions, native evidence, published findings and match counts.
-- Preserve the last operator choice for reapplication before stopping new work.
insert into public.semantic_control_audit(action,target,actor,details)
select 'sigma_process_rollback544',rule_id::text,'system:sigma-process-rollback',jsonb_build_object('enabled',enabled)
from public.sigma_live_rules433 where rule_id in (
    'ffa6861c-4461-4f59-8a41-578c39f3f23e','89ca78fd-b37c-4310-b3d3-81a023f83936');
update public.sigma_live_rules433 set enabled=false,enabled_at=clock_timestamp()
where rule_id in ('ffa6861c-4461-4f59-8a41-578c39f3f23e','89ca78fd-b37c-4310-b3d3-81a023f83936');
-- As with an operator disable, purge only these rules' deferred publications.
update public.sigma_live_hits433 set document=null
where rule_id in ('ffa6861c-4461-4f59-8a41-578c39f3f23e','89ca78fd-b37c-4310-b3d3-81a023f83936') and document is not null;
update public.semantic_policy_admission set enabled=false,updated_by='system:sigma-rollback',updated_at=now()
where enabled and (policy_id like 'default:sigma:ffa6861c-4461-4f59-8a41-578c39f3f23e:%'
    or policy_id like 'default:sigma:89ca78fd-b37c-4310-b3d3-81a023f83936:%');
delete from public.sigma_live_inbox433 q using public.event_hot h
where (h.event_id,h.time_created_utc)=(q.event_id,q.occurred_at) and h.event_kind=4688;

-- Retain the compatible per-rule manifest reader and toggle guard. The two
-- dormant rows are hidden and cannot be enabled once the 544 marker is removed.
-- Restoring the former aggregate would invalidate old execution provenance.
create or replace function public.sigma_enqueue433() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    if tg_op='UPDATE' and new.source_sha256 is not distinct from old.source_sha256 then
        return null;
    end if;
    if new.source_sha256 is not null and new.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
       and ((new.event_kind in (1102,4624,4698,4720,4732,4781) and new.method->>'$channel'='Security')
         or (new.event_kind=7045 and new.method->>'$channel'='System')
         or (new.event_kind=4104 and new.method->>'$channel'='Microsoft-Windows-PowerShell/Operational'))
       and exists(select 1 from public.plugin_installations_v1 where plugin_id='sli.sigma'
           and package_lifecycle='registered' and desired_activation='enabled_manual' and component_runtime='running') then
        insert into public.sigma_live_inbox433(event_id,occurred_at) values(new.event_id,new.time_created_utc)
        on conflict do nothing;
    end if;
    return null;
end $$;

-- Cancel only these rules' unsent jobs before removing their delivery reader.
update public.notification_outbox n
set state='cancelled',result_code='rule_rollback',lease_token=null,lease_until=null,updated_at=now()
from public.semantic_finding_publications p join public.findings f on f.id=p.finding_id
where n.publication_scenario_id=p.scenario_id and n.object_kind='semantic_finding'
    and n.state in ('pending','retry','sending')
    and f.rule_code in ('semantic.sigma.ffa6861c-4461-4f59-8a41-578c39f3f23e','semantic.sigma.89ca78fd-b37c-4310-b3d3-81a023f83936');
drop function public.notification_sigma_process_facts544(uuid,uuid,bigint[],boolean);
drop function public.sigma_process_finding_command544(bigint,bigint[]);
drop function public.enqueue_sigma_process_notification544(uuid,uuid);
delete from public.schema_migrations where version=544 and name='sigma_process_live';
reset role;
commit;
