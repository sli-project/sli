begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_app_control604'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=603 and name='workstation_firewall_audit')
       or exists(select 1 from public.schema_migrations where version>604)
       or not exists(select 1 from public.schema_migrations where version=604 and name='workstation_app_control') then
        raise exception 'workstation_app_control604_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
lock table public.sli_workstation_app_control604 in access exclusive mode;
do $$ begin
    if exists(select 1 from public.sli_workstation_app_control604 where lease is not null or subscribed) then
        raise exception 'workstation_app_control604_stop_and_restore_first' using errcode='55000';
    end if;
end $$;
drop function public.expire_workstation_app_control604();
drop table public.sli_workstation_app_control604;
reset role;
delete from public.schema_migrations where version=604 and name='workstation_app_control';
commit;
