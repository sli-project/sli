begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_action_journal673'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=673 and name='action_journal')
       or exists(select 1 from public.schema_migrations where version>673) then
        raise exception 'action_journal673_rollback_preflight';
    end if;
end $$;
set local role adlog_storage_owner;
drop trigger action_restore673 on public.sli_agent_restore_epochs;
drop function public.record_restore673();
drop function public.expire_action_journal673();
drop table public.action_journal673;
reset role;
delete from public.access_package_capabilities where package_id in
    (select id from public.access_packages where package_key='action_auditor');
delete from public.access_packages where package_key='action_auditor';
delete from public.schema_migrations where version=673;
commit;
