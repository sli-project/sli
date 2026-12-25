begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_own_folder_audit752'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=752 and name='own_folder_audit')
       or exists(select 1 from public.schema_migrations where version>752) then
        raise exception 'own_folder_audit752_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Decisions recorded on existing problems are retained.
drop function public.notification_sacl752(uuid,uuid);
drop function public.folder_audit_objects752(bigint);
drop function public.folder_audit_own752(bigint[]);
drop function public.folder_audit_inside752(text,text);

reset role;
delete from public.schema_migrations where version=752 and name='own_folder_audit';
commit;
