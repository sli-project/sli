begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('file_inbox_purge719'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not pg_has_role(session_user,'adlog_file_audit_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=715 and name='file_known_paths')
       or exists(select 1 from public.schema_migrations where version>=719) then
        raise exception 'file_inbox_purge719_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
create index inbox_cursor719 on public.sli_agent_packet_inbox(received_at,packet_id);
grant select on public.sli_agent_stream_receipts to adlog_storage_lifecycle_delete;
set local role adlog_file_audit_owner;
create index file_record719 on sli_plugin_file_audit.observations
    (agent_id,source_instance_id,generation,record_id) include(evidence_key);
create index file_evidence_reverse719 on sli_plugin_file_audit.action_evidence(evidence_key,action_id);
create index file_rule_action719 on sli_plugin_file_audit.rule_actions(action_id);
set local role adlog_storage_owner;
insert into public.schema_migrations(version,name) values(719,'file_inbox_purge');
reset role;
commit;
