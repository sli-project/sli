begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_failed_logon_spray_inputs555'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=555 and name='failed_logon_spray_inputs')
       or exists(select 1 from public.schema_migrations where version>555) then
        raise exception 'failed_logon_spray_inputs555_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
do $$ declare saved record; begin
    for saved in select definition from public.failed_logon_restore_functions555 loop
        execute saved.definition;
    end loop;
end $$;
drop table public.failed_logon_restore_functions555;
drop view public.password_threshold_inputs555;
drop function public.compact_failed_logon_representations555(jsonb);
-- Preserve exact observations and hourly counts across a downgrade.
alter table public.failed_logon_spray_inputs555 rename to failed_logon_spray_rollback555;
delete from public.schema_migrations where version=555 and name='failed_logon_spray_inputs';
reset role;
commit;
