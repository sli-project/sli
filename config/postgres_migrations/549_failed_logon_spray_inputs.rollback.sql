begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_failed_logon_spray_inputs549'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=549 and name='failed_logon_spray_inputs')
       or exists(select 1 from public.schema_migrations where version>549) then
        raise exception 'failed_logon_spray_inputs549_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
do $$ declare saved record; begin
    for saved in select definition from public.failed_logon_restore_functions549 loop
        execute saved.definition;
    end loop;
end $$;
drop table public.failed_logon_restore_functions549;
drop view public.password_threshold_inputs549;
drop function public.compact_failed_logon_representations549(jsonb);
-- Preserve exact observations and hourly counts across a downgrade.
alter table public.failed_logon_spray_inputs549 rename to failed_logon_spray_rollback549;
delete from public.schema_migrations where version=549 and name='failed_logon_spray_inputs';
reset role;
commit;
