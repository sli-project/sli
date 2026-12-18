begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_notification_incidents667'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=667 and name='notification_incidents')
       or exists(select 1 from public.schema_migrations where version>667) then
        raise exception 'notification_incidents667_rollback_preflight' using errcode='55000';
    end if;
end $$;
drop trigger notification_close667 on public.finding_status_history;
set local role adlog_storage_owner;
do $$ declare saved record; begin
    for saved in select definition from public.notification_restore667 loop execute saved.definition; end loop;
end $$;
drop function public.notification_close667();
drop function public.notification_identity667(bigint,text,text,jsonb);
drop table public.notification_problem667, public.notification_restore667;
alter table public.notification_outbox drop column severity_raised;
delete from public.schema_migrations where version=667 and name='notification_incidents';
commit;
