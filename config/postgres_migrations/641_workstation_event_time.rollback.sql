begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_event_time641'));
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=641 and name='workstation_event_time')
       or exists(select 1 from public.schema_migrations where version>641) then
        raise exception 'workstation_event_time641_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
drop index public.ws_hot_latest641, public.ws_cold_latest641;
delete from public.schema_migrations where version=641 and name='workstation_event_time';
reset role;
commit;
