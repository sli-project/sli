begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('file_inbox_purge719'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not pg_has_role(session_user,'adlog_file_audit_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=719 and name='file_inbox_purge')
       or exists(select 1 from public.schema_migrations where version>=720) then
        raise exception 'file_inbox_purge719_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_file_audit_owner;
drop index sli_plugin_file_audit.file_rule_action719;
drop index sli_plugin_file_audit.file_evidence_reverse719;
drop index sli_plugin_file_audit.file_record719;
set local role adlog_storage_owner;
drop index public.inbox_cursor719;
revoke select on public.sli_agent_stream_receipts from adlog_storage_lifecycle_delete;
delete from public.schema_migrations where version=719 and name='file_inbox_purge';
reset role;
commit;
