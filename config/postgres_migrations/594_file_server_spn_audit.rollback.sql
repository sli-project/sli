begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_file_server_spn_audit594'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or exists(select 1 from public.schema_migrations where version>594)
       or not exists(select 1 from public.schema_migrations where version=594 and name='file_server_spn_audit') then
        raise exception 'file_server_spn_audit594_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
-- Rollback removes only this optional collection and its seven-day counters.
drop function public.expire_file_server_spn594();
drop table public.sli_file_server_spn_daily;
drop table public.sli_file_server_spn;
reset role;
delete from public.schema_migrations where version=594 and name='file_server_spn_audit';
commit;
