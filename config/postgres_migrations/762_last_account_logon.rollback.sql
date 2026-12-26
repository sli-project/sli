begin;
select pg_advisory_xact_lock(hashtext('sli_last_account_logon762'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=762 and name='last_account_logon')
       or exists(select 1 from public.schema_migrations where version>762) then
        raise exception 'last_account_logon762_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
drop trigger last_account_logon762 on public.event_hot;
drop function public.store_account_logon762();
drop function public.backfill_account_logon762();
drop function public.cold_logon_recorder762(jsonb);
drop function public.account_logon_type762(jsonb);
drop function public.account_sid762(text);
drop table public.last_account_logon762;
delete from public.schema_migrations where version=762 and name='last_account_logon';
reset role;
commit;
