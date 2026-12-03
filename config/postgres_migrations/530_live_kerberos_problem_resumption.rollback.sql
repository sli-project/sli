begin;
select pg_advisory_xact_lock(hashtext('sli_live_kerberos_problem_resumption530'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=530 and name='live_kerberos_problem_resumption')
       or exists(select 1 from public.schema_migrations where version>530) then
        raise exception 'live_kerberos_problem_resumption530_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

do $$ declare saved record; begin
    for saved in select definition from public.live_kerberos_restore530 loop
        execute saved.definition;
    end loop;
end $$;
drop table public.live_kerberos_restore530;
drop function public.enqueue_problem_notification530(uuid,uuid,boolean);
drop function public.read_live_kerberos530(jsonb,timestamptz,timestamptz);
drop index public.semantic_outbox_completed_normalization530;
drop index public.semantic_kerberos_account530;
drop index public.event_hot_kerberos530;
alter table public.notification_outbox drop column resumed;

delete from public.schema_migrations where version=530 and name='live_kerberos_problem_resumption';
commit;
