begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_app_control604'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=605 and name='workstation_outlook_ntlm')
       or not exists(select 1 from public.schema_migrations where version=606 and name='workstation_smb_client')
       or exists(select 1 from public.schema_migrations where version>606) then
        raise exception 'workstation_smb_client606_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
lock table public.sli_workstation_app_control604 in access exclusive mode;
do $$ begin
    if exists(select from public.sli_workstation_app_control604 where log_key='smb_client'
              and (subscribed or lease is not null)) then
        raise exception 'workstation_smb_client606_stop_and_restore_first' using errcode='55000';
    end if;
end $$;
delete from public.sli_workstation_app_control604 where log_key='smb_client';
alter table public.sli_workstation_app_control604
    drop constraint sli_workstation_app_control606_log_key_check,
    drop column smb_version,
    add constraint sli_workstation_app_control605_log_key_check check(
        log_key in ('deployment','script','integrity')
        or log_key='outlook_ntlm' and (event_ids=array[4020,4021]
            or cardinality(event_ids)=0 and not subscribed and command is distinct from 'enable')
    );
reset role;
delete from public.schema_migrations where version=606 and name='workstation_smb_client';
commit;
