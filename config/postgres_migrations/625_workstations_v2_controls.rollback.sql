begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstations_v2_controls625'));

do $preflight$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=624 and name='cold_idx_and_domain_cache')
       or not exists(select 1 from public.schema_migrations where version=625 and name='workstations_v2_controls')
       or exists(select 1 from public.schema_migrations where version>625) then
        raise exception 'workstations_v2_controls625_rollback_preflight' using errcode='55000';
    end if;
end $preflight$;

set local role adlog_storage_owner;

drop table if exists public.workstation_folder_audit_targets625;
drop table if exists public.workstation_unwanted_software_exceptions625;
drop table if exists public.workstation_unwanted_software_categories625;

reset role;
delete from public.schema_migrations where version=625 and name='workstations_v2_controls';
commit;
