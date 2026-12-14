begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_app_control604'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=604 and name='workstation_app_control')
       or exists(select 1 from public.schema_migrations where version>=605) then
        raise exception 'workstation_outlook_ntlm605_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
-- The same per-agent key, lifetime, grants and restoration lease apply. No
-- subscription is created by the migration or inferred from an existing log.
alter table public.sli_workstation_app_control604
    drop constraint sli_workstation_app_control604_log_key_check,
    add constraint sli_workstation_app_control605_log_key_check check(
        log_key in ('deployment','script','integrity')
        or log_key='outlook_ntlm' and (event_ids=array[4020,4021]
            or cardinality(event_ids)=0 and not subscribed and command is distinct from 'enable')
    );
reset role;
insert into public.schema_migrations(version,name) values(605,'workstation_outlook_ntlm');
commit;
