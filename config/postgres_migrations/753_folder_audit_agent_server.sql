begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_folder_audit_agent_server753'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not pg_has_role(session_user,'adlog_user','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=752 and name='own_folder_audit')
       or exists(select 1 from public.schema_migrations where version>=753) then
        raise exception 'folder_audit_agent_server753_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- The stored policy does not have to name the server. The agent is linked to its
-- server by its registered name, as in 709 and 713: the event of another computer
-- is still not ours.
create or replace function public.folder_audit_own752(p_events bigint[])
returns table(event_id bigint,action text,sacl jsonb,important boolean)
language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    select e.id,c.action,root->'sacl',(root->>'important')::boolean
    from public.semantic_event_source355 e
    join public.sli_agents a on a.id=(e.source_origin->>'agent_id')::uuid
    join sli_plugin_file_audit.audit_commands c on c.agent_id=a.id and c.source_instance_id=a.host_id::text
        and c.action in('apply','restore') and c.requested_at<=e.time_created_utc+interval '5 minutes'
    join sli_plugin_file_audit.policy_revisions p on p.agent_id=c.agent_id
        and p.source_instance_id=c.source_instance_id and p.revision=c.policy_revision
    cross join lateral jsonb_array_elements(p.policy->'roots') root
    left join public.sli_agent_module_bindings dc on dc.agent_id=a.id and dc.module_id='sli.windows.ad-dc'
    join public.servers s on s.id=e.server_id and s.domain_id=e.domain_id and s.is_active
        and lower(coalesce(a.registration_host_name,dc.source_name)) in(lower(s.hostname),lower(s.fqdn))
    where e.id=any(p_events) and e.event_id=4907 and e.channel='Security'
        and e.provider_name='Microsoft-Windows-Security-Auditing'
        and e.source_origin->>'plugin_id'='sli.windows.ad-dc'
        and e.subject_user_sid='S-1-5-18'
        and e.event_data_json->>'ObjectType'='File'
        and lower(e.event_data_json->>'ProcessName') in(
            select path from public.sli_maintenance_catalog421 m cross join lateral unnest(m.binary_paths) path
            where m.event_kind=4697 and m.object_name='sliagentnet')
        and root->>'collection_scope_id'=any(c.collection_scope_ids)
        and public.folder_audit_inside752(e.event_data_json->>'ObjectName',root->>'path')
        and not (c.action='restore' and exists(
            select 1 from sli_plugin_file_audit.audit_commands later
            where later.agent_id=c.agent_id and later.source_instance_id=c.source_instance_id
              and later.action='apply' and root->>'collection_scope_id'=any(later.collection_scope_ids)
              and later.requested_at>c.requested_at
              and later.requested_at+interval '5 minutes'<e.time_created_utc))
        and not exists(
            select 1 from sli_plugin_file_audit.audit_commands r
            join sli_plugin_file_audit.audit_receipts done on done.command_id=r.command_id
                and done.agent_id=r.agent_id and done.source_instance_id=r.source_instance_id
            where r.agent_id=c.agent_id and r.source_instance_id=c.source_instance_id and r.action='restore'
              and r.requested_at>=c.requested_at and root->>'collection_scope_id'=any(r.collection_scope_ids)
              and done.collection_scope_id=root->>'collection_scope_id' and done.state='verified'
              and done.observed_at+interval '5 minutes'<e.time_created_utc)
$$;

reset role;

-- Old events carry no descriptors: every other condition must hold for the whole
-- evidence of a problem. Reads only the open problems of this rule, their
-- evidence copies and those events by identifier.
-- A publication attaching evidence updates the problem and its copies reference
-- it, so it cannot pass this lock; the next statement then sees what it wrote.
do $$ begin
    perform 1 from public.findings
    where rule_code='semantic.qw.dc-sacl-changed' and status in('new','confirmed','repeated','active','review')
    order by id for update;
end $$;

with candidates as materialized (
    select id,status,evidence_count from public.findings
    where rule_code='semantic.qw.dc-sacl-changed' and status in('new','confirmed','repeated','active','review')
), evidence as materialized (
    select c.finding_id,c.event_id from public.finding_event_copies337 c join candidates on candidates.id=c.finding_id
    where c.evidence_role='semantic_scenario' and c.time_created_utc<transaction_timestamp()
), own as materialized (
    select distinct event_id from public.folder_audit_own752(array(select event_id from evidence))
), eligible as (
    select f.id,f.status from candidates f join evidence e on e.finding_id=f.id left join own on own.event_id=e.event_id
    group by f.id,f.status,f.evidence_count
    having f.evidence_count>0 and f.evidence_count=count(distinct own.event_id)
        and count(distinct e.event_id)=count(distinct own.event_id)
), closed as (
    update public.findings finding
    set status='closed',closed_at=now()::text,updated_at=now(),status_reason='Действие SLI'
    from eligible where finding.id=eligible.id and finding.status=eligible.status
    returning finding.id,eligible.status as old_status,finding.status_reason
), unsent as (
    select j.id from public.notification_outbox j
    join public.semantic_finding_publications p on p.scenario_id=j.object_id
    join closed on closed.id=p.finding_id
    where j.object_kind='semantic_finding' and j.state in('pending','retry')
), cancelled as (
    update public.notification_outbox set state='cancelled',updated_at=clock_timestamp()
    where id in(select id from unsent)
)
insert into public.finding_status_history(finding_id,old_status,new_status,changed_by,note)
select id,old_status,'closed','migration:753',status_reason from closed;

insert into public.schema_migrations(version,name) values(753,'folder_audit_agent_server');
commit;
