begin;
select pg_advisory_xact_lock(hashtext('sli_workstation_software566'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=566 and name='workstation_software')
       or exists(select 1 from public.schema_migrations where version>566) then
        raise exception 'workstation_software566_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
drop function public.prune_workstation_software566(timestamptz,timestamptz,integer);
drop table public.workstation_software_parts566,public.workstation_software_entries566,public.workstation_software_changes566,
    public.workstation_software_scopes566,public.workstation_software_checks566;
delete from public.schema_migrations where version=566 and name='workstation_software';
commit;
