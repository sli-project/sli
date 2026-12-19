begin;
select pg_advisory_xact_lock(hashtext('sli_notification_templates703'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=703 and name='notification_templates')
       or exists(select 1 from public.schema_migrations where version>703) then
        raise exception 'notification_templates703_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
drop table public.notification_templates703;
delete from public.schema_migrations where version=703 and name='notification_templates';
reset role;
commit;
