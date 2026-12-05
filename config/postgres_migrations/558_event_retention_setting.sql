begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_event_retention_setting558'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=557 and name='password_success_witness')
       or exists(select 1 from public.schema_migrations where version>=558) then
        raise exception 'event_retention_setting558_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
create view public.storage_event_retention_setting558 with (security_barrier=true) as
    select value from public.platform_settings where key='storage.event_retention_days';
revoke all on public.storage_event_retention_setting558 from public;
grant select on public.storage_event_retention_setting558 to adlog_storage_lifecycle_worker;
reset role;
insert into public.schema_migrations(version,name) values(558,'event_retention_setting');
commit;
