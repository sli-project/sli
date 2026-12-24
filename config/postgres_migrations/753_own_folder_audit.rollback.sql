begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_own_folder_audit753'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=753 and name='own_folder_audit')
       or exists(select 1 from public.schema_migrations where version>753) then
        raise exception 'own_folder_audit753_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Decisions recorded on existing problems are retained.
drop function public.notification_sacl753(uuid,uuid);
drop function public.folder_audit_target753(bigint);
drop function public.folder_audit_objects753(bigint);
drop function public.folder_audit_own753(bigint[]);
drop function public.folder_audit_inside753(text,text);

reset role;
delete from public.schema_migrations where version=753 and name='own_folder_audit';
commit;
