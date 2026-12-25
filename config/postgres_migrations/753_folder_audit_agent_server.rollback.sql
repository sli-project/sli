begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_folder_audit_agent_server753'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=753 and name='folder_audit_agent_server')
       or exists(select 1 from public.schema_migrations where version>753) then
        raise exception 'folder_audit_agent_server753_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Decisions recorded on existing problems are retained.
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

reset role;
delete from public.schema_migrations where version=753 and name='folder_audit_agent_server';
commit;
