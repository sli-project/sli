begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_problem_repeat_notifications575'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=575 and name='problem_repeat_notifications')
       or exists(select 1 from public.schema_migrations where version>575) then
        raise exception 'problem_repeat_notifications575_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

drop function public.enqueue_problem_repeat575(uuid,uuid,bigint[],timestamptz);
do $$
declare original text;
begin
    select definition into strict original from public.problem_repeat_restore575;
    execute original;
end $$;
drop table public.problem_repeat_restore575;

-- Keep queued work and delivery history readable by the previous version.
select pg_advisory_xact_lock(hashtext('notification_outbox_admission'));
lock table public.notification_outbox,public.notification_deferred560 in access exclusive mode;
update public.notification_outbox set delivery_reason='live' where delivery_reason='repeat';
update public.notification_deferred560 set row_json=row_json||'{"delivery_reason":"live"}'::jsonb
where row_json->>'delivery_reason'='repeat';
alter table public.notification_outbox drop constraint notification_outbox_delivery_reason_check;
alter table public.notification_outbox add constraint notification_outbox_delivery_reason_check
    check(delivery_reason in ('live','pipeline_delay','historical_replay','history_import'));

delete from public.schema_migrations where version=575 and name='problem_repeat_notifications';
commit;
