begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_file_alert_facts714'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=714 and name='file_alert_facts')
       or exists(select 1 from public.schema_migrations where version>714) then
        raise exception 'file_alert_facts714_rollback_preflight' using errcode='55000';
    end if;
end $$;

set local role adlog_storage_owner;
drop function public.notification_file_ransom_facts_714(uuid,uuid,bigint[],boolean,boolean);
delete from public.schema_migrations where version=714 and name='file_alert_facts';
reset role;
commit;
