begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_event_retention_setting558'));
set local role adlog_storage_owner;
drop view public.storage_event_retention_setting558;
reset role;
delete from public.schema_migrations where version=558 and name='event_retention_setting';
commit;
