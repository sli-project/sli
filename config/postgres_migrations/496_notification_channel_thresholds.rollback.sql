begin;
select pg_advisory_xact_lock(hashtext('sli_notification_channel_thresholds496'));
set local role adlog_storage_owner;

do $$ declare saved text; begin
    select definition into strict saved from public.notification_channel_threshold_restore496;
    execute saved;
end $$;

alter table public.notification_channels drop column minimum_severity;
drop table public.notification_channel_threshold_restore496;
delete from public.schema_migrations where version=496 and name='notification_channel_thresholds';
commit;
