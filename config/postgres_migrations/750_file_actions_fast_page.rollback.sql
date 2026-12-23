select pg_advisory_lock(hashtext('file_actions_fast_page750'));
begin;
set local lock_timeout='5s';
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not pg_has_role(session_user,'adlog_file_audit_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=750 and name='file_actions_fast_page')
       or exists(select 1 from public.schema_migrations where version>750) then
        raise exception 'file_actions_fast_page750_rollback_preflight' using errcode='55000';
    end if;
end $$;

set local role adlog_storage_owner;
drop function public.file_mass_candidates750(jsonb,timestamptz,timestamptz,text,jsonb,integer);
drop function public.file_action_fast_page750(jsonb,text,timestamptz,timestamptz,text,boolean,text,text,jsonb,integer);
delete from public.schema_migrations where version=750 and name='file_actions_fast_page';
reset role;
commit;

set role adlog_file_audit_owner;
drop index concurrently if exists sli_plugin_file_audit.file_audit_evidence_handle750;
drop index concurrently if exists sli_plugin_file_audit.file_audit_evidence_primary750;
drop index concurrently if exists sli_plugin_file_audit.file_audit_action_check_root750;
drop index concurrently if exists sli_plugin_file_audit.file_audit_action_mut_root750;
drop index concurrently if exists sli_plugin_file_audit.file_audit_action_root_window750;
reset role;
select pg_advisory_unlock(hashtext('file_actions_fast_page750'));
