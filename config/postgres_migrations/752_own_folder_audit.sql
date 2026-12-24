begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_own_folder_audit752'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not pg_has_role(session_user,'adlog_user','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=751 and name='file_rules_after_module_off')
       or exists(select 1 from public.schema_migrations where version>=752) then
        raise exception 'own_folder_audit752_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Component-wise containment. Anything that is not plainly inside is not ours.
create function public.folder_audit_inside752(p_object text,p_root text)
returns boolean language sql immutable set search_path=pg_catalog,pg_temp as $$
    select coalesce(
        length(p_object)<512
        and p_object ~ '^[A-Za-z]:\\' and p_root ~ '^[A-Za-z]:\\'
        and position('/' in p_object)=0 and position(':' in substr(p_object,3))=0
        and p_object !~ '\\\\' and p_object !~ '[. ](\\|$)' and p_object !~ '~[0-9]'
        and (rtrim(lower(p_object),'\')=rtrim(lower(p_root),'\')
             or starts_with(lower(p_object),rtrim(lower(p_root),'\')||'\')),false)
$$;
revoke all on function public.folder_audit_inside752(text,text) from public;

-- Folder audit commands that can explain a 4907: everything but the content of
-- the two descriptors, which the detector compares. A command stays in force
-- until a restore of its folder, requested no earlier, is confirmed; a restore
-- also ends when a later apply of the folder exists, confirmed or not. The event
-- time is the controller's clock: allow Kerberos' five minutes.
create function public.folder_audit_own752(p_events bigint[])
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
    join public.servers s on s.id=e.server_id and s.domain_id=e.domain_id and s.is_active
        and lower(s.hostname)=lower(p.policy->>'source_name')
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
revoke all on function public.folder_audit_own752(bigint[]) from public;
grant execute on function public.folder_audit_own752(bigint[]) to adlog_semantic_worker;

-- Objects named by one operation's problem: how many, and which to name. Windows
-- propagation reports nested folders first, so the folder that holds all the
-- others is named when it is among them; otherwise the first changed object.
create function public.folder_audit_objects752(fid bigint)
returns jsonb language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    with o as materialized (
        select fields->>'ObjectName' as name,time_created_utc as at,event_id
        from public.finding_event_copies337
        where finding_id=fid and event_kind=4907 and evidence_role='semantic_scenario'
          and nullif(fields->>'ObjectName','') is not null
    ), top as (
        select rtrim(name,'\') as name from o order by length(rtrim(name,'\')),at,event_id limit 1
    )
    select jsonb_build_object('objects',count(distinct lower(o.name)),'first',
        case when bool_and(rtrim(lower(o.name),'\')=lower(top.name) or starts_with(lower(o.name),lower(top.name)||'\'))
            then min(top.name) else (array_agg(o.name order by o.at,o.event_id))[1] end)
    from o cross join top
$$;
revoke all on function public.folder_audit_objects752(bigint) from public;
grant execute on function public.folder_audit_objects752(bigint) to adlog_user,adlog_semantic_worker;

create function public.notification_sacl752(job uuid,lease uuid)
returns jsonb language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    select public.folder_audit_objects752((brief->>'id')::bigint)
    from public.notification_alert_finding(job,lease) brief
    where brief->>'rule_code'='semantic.qw.dc-sacl-changed'
$$;
revoke all on function public.notification_sacl752(uuid,uuid) from public;
grant execute on function public.notification_sacl752(uuid,uuid) to adlog_notification_worker;

-- The kit and peer upgrade both connect as postgres. Restore that role for
-- the status_reason backfill and history write.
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
select id,old_status,'closed','migration:752',status_reason from closed;

insert into public.schema_migrations(version,name) values(752,'own_folder_audit');
commit;
