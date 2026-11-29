begin;
select pg_advisory_xact_lock(hashtext('sli_workstation_fleet_indexes492'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=492 and name='workstation_fleet_indexes')
       or exists(select 1 from public.schema_migrations where version>492) then
        raise exception 'workstation_fleet_indexes492_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
drop index public.ws_fleet_hot_event492;
drop index public.ws_fleet_hot_unsigned492;
drop index public.ws_fleet_hot_program492;
drop index public.ws_fleet_cold_event492;
drop index public.ws_fleet_cold_unsigned492;
drop index public.ws_fleet_cold_program492;
drop index public.ws_fleet_daily_event492;
drop index public.ws_fleet_issue492;
drop function public.workstation_program_bucket492(text);
delete from public.schema_migrations where version=492 and name='workstation_fleet_indexes';
reset role;
commit;
