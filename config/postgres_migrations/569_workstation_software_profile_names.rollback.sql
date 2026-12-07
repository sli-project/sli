begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_software_profile_names569'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=569 and name='workstation_software_profile_names')
       or exists(select 1 from public.schema_migrations where version>569) then
        raise exception 'workstation_software_profile_names569_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

alter table public.workstation_software_scopes566 drop column profile_name;

delete from public.schema_migrations where version=569 and name='workstation_software_profile_names';
reset role;
commit;
