begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_app_control604'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=604 and name='workstation_app_control')
       or not exists(select 1 from public.schema_migrations where version=605 and name='workstation_outlook_ntlm')
       or exists(select 1 from public.schema_migrations where version>605) then
        raise exception 'workstation_outlook_ntlm605_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
lock table public.sli_workstation_app_control604 in access exclusive mode;
do $$ begin
    if exists(select 1 from public.sli_workstation_app_control604 where log_key='outlook_ntlm'
        and (lease is not null or subscribed)) then
        raise exception 'workstation_outlook_ntlm605_stop_and_restore_first' using errcode='55000';
    end if;
end $$;
delete from public.sli_workstation_app_control604 where log_key='outlook_ntlm';
alter table public.sli_workstation_app_control604
    drop constraint sli_workstation_app_control605_log_key_check,
    add constraint sli_workstation_app_control604_log_key_check check(log_key in ('deployment','script','integrity'));
reset role;
delete from public.schema_migrations where version=605 and name='workstation_outlook_ntlm';
commit;
