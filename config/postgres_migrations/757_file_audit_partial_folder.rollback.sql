begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_file_audit_partial_folder757'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=757 and name='file_audit_partial_folder')
       or exists(select 1 from public.schema_migrations where version>757) then
        raise exception 'file_audit_partial_folder757_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

do $$ declare previous text; begin
    for previous in select definition from public.file_audit_partial_folder_restore757 loop
        execute previous;
    end loop;
end $$;
drop function public.file_audit_folder_covered757(uuid,text,text);
drop table public.file_audit_partial_folder_restore757;
reset role;
set local role adlog_file_audit_owner;
drop index sli_plugin_file_audit.file_audit_first_page757;
reset role;
set local role adlog_storage_owner;

delete from public.schema_migrations where version=757 and name='file_audit_partial_folder';
reset role;
commit;
