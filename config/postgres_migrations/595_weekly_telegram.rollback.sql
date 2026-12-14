begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_weekly_telegram595'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or exists(select 1 from public.schema_migrations where version>595)
       or not exists(select 1 from public.schema_migrations where version=595 and name='weekly_telegram') then
        raise exception 'weekly_telegram595_rollback_order' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
drop function public.expire_weekly_telegram595();
drop table public.weekly_telegram_jobs;
drop table public.weekly_telegram_schedules;
reset role;
delete from public.schema_migrations where version=595 and name='weekly_telegram';
commit;
