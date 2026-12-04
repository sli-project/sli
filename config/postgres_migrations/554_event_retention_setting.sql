begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_event_retention_setting554'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=550 and name='journal_hourly_outcomes')
       or exists(select 1 from public.schema_migrations where version>=554) then
        raise exception 'event_retention_setting554_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
create view public.storage_event_retention_setting554 with (security_barrier=true) as
    select value from public.platform_settings where key='storage.event_retention_days';
revoke all on public.storage_event_retention_setting554 from public;
grant select on public.storage_event_retention_setting554 to adlog_storage_lifecycle_worker;
reset role;
insert into public.schema_migrations(version,name) values(554,'event_retention_setting');
commit;
