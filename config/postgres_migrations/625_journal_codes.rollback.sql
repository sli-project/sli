begin;
select pg_advisory_xact_lock(hashtext('sli_journal_hourly550'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=625 and name='journal_codes')
       or exists(select 1 from public.schema_migrations where version>625) then
        raise exception 'journal_codes625_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
drop function public.refresh_journal_hour550(timestamptz);
alter function public.refresh_journal_outcomes625(timestamptz) rename to refresh_journal_hour550;
grant execute on function public.refresh_journal_hour550(timestamptz) to adlog_storage_lifecycle_worker;
drop table public.journal_codes625;
drop view public.journal_clean_hours625;
delete from public.schema_migrations where version=625 and name='journal_codes';
reset role;
commit;
