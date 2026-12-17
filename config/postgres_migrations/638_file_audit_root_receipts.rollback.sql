begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_file_audit_root_receipts638'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not pg_has_role(session_user,'adlog_file_audit_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=638 and name='file_audit_root_receipts')
       or exists(select 1 from public.schema_migrations where version>638) then
        raise exception 'file_audit_root_receipts638_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
drop trigger file_audit_root_import638 on public.sli_agent_packet_inbox;
drop trigger file_audit_root_change638 on public.sli_agent_packet_inbox;
drop trigger file_audit_root_delete638 on public.sli_agent_packet_inbox;
drop trigger file_audit_root_clear638 on public.sli_agent_packet_inbox;
set local role adlog_file_audit_owner;
drop trigger file_audit_root_policy638 on sli_plugin_file_audit.policy_revisions;
drop trigger file_audit_root_reset638 on sli_plugin_file_audit.policy_revisions;
set local role adlog_storage_owner;
drop function public.sync_file_audit_roots638();
drop function public.refresh_file_audit_roots638(uuid,text,uuid);
drop table public.file_audit_root_receipts638;
delete from public.schema_migrations where version=638 and name='file_audit_root_receipts';
commit;
