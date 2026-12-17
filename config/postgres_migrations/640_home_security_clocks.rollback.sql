begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_home_security_clocks640'));
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=640 and name='home_security_clocks')
       or exists(select 1 from public.schema_migrations where version>640) then
        raise exception 'home_security_clocks640_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
drop index public.home_hot_security640,public.home_fact_security640,public.home_daily_security640,public.home_failures640;
delete from public.schema_migrations where version=640 and name='home_security_clocks';
commit;
