begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_event_retention_setting554'));
set local role adlog_storage_owner;
drop view public.storage_event_retention_setting554;
reset role;
delete from public.schema_migrations where version=554 and name='event_retention_setting';
commit;
