begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_agent_dc_gap_list760'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=759 and name='password_first_pass')
       or not exists(select 1 from public.schema_migrations where version=760 and name='agent_dc_gap_list')
       or exists(select 1 from public.schema_migrations where version>760) then
        raise exception 'agent_dc_gap_list760_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
drop index public.sli_agent_receipts_dc_gap_list760;
delete from public.schema_migrations where version=760 and name='agent_dc_gap_list';
reset role;
commit;
