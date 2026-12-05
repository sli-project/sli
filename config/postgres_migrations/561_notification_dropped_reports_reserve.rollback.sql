begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_notification_dropped_reports_reserve561'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=561 and name='notification_dropped_reports_reserve')
       or exists(select 1 from public.schema_migrations where version>561) then
        raise exception 'notification_dropped_reports_reserve561_rollback_preflight' using errcode='55000';
    end if;
end $$;

reset role;
do $$ begin
    execute (select report_publish from public.notification_restore561);
end $$;

set local role adlog_storage_owner;
do $$ begin
    execute (select maintenance from public.notification_restore561);
    execute (select status_publish from public.notification_restore561);
    if (select counter_select_added from public.notification_restore561) then
        revoke select(dropped) on public.notification_deferred_state560 from adlog_notification_worker;
    end if;
end $$;
drop function public.notification_admission_limits561();
drop table public.notification_restore561;
delete from public.schema_migrations where version=561 and name='notification_dropped_reports_reserve';
reset role;
commit;
