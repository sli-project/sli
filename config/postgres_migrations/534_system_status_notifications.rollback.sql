begin;
select pg_advisory_xact_lock(hashtext('sli_system_status_notifications534'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=534 and name='system_status_notifications')
       or exists(select 1 from public.schema_migrations where version>534) then
        raise exception 'system_status_notifications534_rollback_preflight' using errcode='55000';
    end if;
end $$;
do $$ begin
    execute (select definition from public.notification_system_restore534 where signature='public.notification_claim_fair()'::regprocedure);
end $$;
set local role adlog_storage_owner;
do $$ declare saved record; begin
    for saved in select definition from public.notification_system_restore534 where signature<>'public.notification_claim_fair()'::regprocedure loop
        execute saved.definition;
    end loop;
end $$;
drop trigger system_status_on_telegram_enable534 on public.notification_channels;
drop function public.system_status_on_telegram_enable534();
drop function public.ensure_system_status_default534();
drop function public.publish_system_status534(text,jsonb,timestamptz,interval);
drop function public.notification_collection_health534(jsonb);
drop view public.notification_agent_health534,public.notification_domains534;
drop table public.notification_system_observations534,public.notification_system_incidents534,public.notification_system_restore534;

delete from public.notification_attempts a using public.notification_outbox j where a.job_id=j.id and j.object_kind='system_status';
delete from public.notification_outbox where object_kind='system_status';
-- Keep binding IDs referenced by reports or earlier security deliveries.
update public.notification_subscriptions set enabled=false where object_kind='system_status';
drop index public.notification_system_recipient534;
alter table public.notification_subscriptions drop column object_kind;

alter table public.notification_outbox
    drop constraint notification_system_payload534,
    drop column system_status,
    drop constraint notification_outbox_object_kind_check,
    drop constraint notification_outbox_publication,
    drop constraint notification_outbox_change_key_check;
alter table public.notification_outbox
    add constraint notification_outbox_object_kind_check check(object_kind in ('test_problem','semantic_finding','report_schedule')),
    add constraint notification_outbox_publication check (
        (object_kind in ('test_problem','report_schedule') and publication_scenario_id is null)
        or (object_kind='semantic_finding' and publication_scenario_id is not null and object_id=publication_scenario_id)
    ),
    add constraint notification_outbox_change_key_check check(
        change_key ~ '^(initial|low|medium|high|critical)(:(historical_replay|history_import))?$'
        or (object_kind='semantic_finding' and change_key ~ '^(problem:[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|reopen:[1-9][0-9]*)$')
    );
delete from public.schema_migrations where version=534;
reset role;
revoke select(user_id,owner_key) on public.access_platform_owners from adlog_storage_owner;
revoke select(is_archived) on public.domains from adlog_storage_owner;
revoke select(worker_name,worker_id,process_pid,status,phase,expected_interval_seconds,started_at,heartbeat_at)
    on public.runtime_worker_heartbeats from adlog_notification_worker;
commit;
