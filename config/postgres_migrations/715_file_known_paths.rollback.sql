begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_file_known_paths715'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=715 and name='file_known_paths')
       or exists(select 1 from public.schema_migrations where version>715) then
        raise exception 'file_known_paths715_rollback_preflight' using errcode='55000';
    end if;
end $$;

set local role adlog_file_audit_owner;
drop function sli_plugin_file_audit.rule_known_paths715(uuid,uuid,text,timestamptz,timestamptz,jsonb);
drop index sli_plugin_file_audit.file_audit_finished_snapshot715;
reset role;
set local role adlog_storage_owner;
delete from public.schema_migrations where version=715 and name='file_known_paths';
reset role;
commit;
