begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_sysmon610'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=609 and name='certificate_authority_audit')
       or not exists(select 1 from public.schema_migrations where version=610 and name='workstation_sysmon')
       or exists(select 1 from public.schema_migrations where version>610) then
        raise exception 'workstation_sysmon610_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
lock table public.sli_workstation_sysmon610,public.workstation_sysmon_events610 in access exclusive mode;
-- Roll back the application first. Keep durable events until normal retention has drained them.
do $$ begin
    if exists(select 1 from public.workstation_sysmon_events610) then
        raise exception 'workstation_sysmon610_events_retained' using errcode='55000';
    end if;
end $$;
drop function public.expire_workstation_sysmon610();
drop function public.prune_workstation_sysmon610(timestamptz,integer);
drop table public.workstation_sysmon_events610,public.sli_workstation_sysmon610;
reset role;
delete from public.schema_migrations where version=610 and name='workstation_sysmon';
commit;
