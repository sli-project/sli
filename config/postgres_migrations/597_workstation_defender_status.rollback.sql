begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_defender_status597'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=596 and name='workstation_host_integrity')
       or exists(select 1 from public.schema_migrations where version>597)
       or not exists(select 1 from public.schema_migrations where version=597 and name='workstation_defender_status') then
        raise exception 'workstation_defender597_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
drop function public.expire_workstation_defender597();
drop table public.sli_workstation_defender597;
reset role;
delete from public.schema_migrations where version=597 and name='workstation_defender_status';
commit;
