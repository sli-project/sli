begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_agent_dc_gap607'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=606 and name='workstation_smb_client')
       or not exists(select 1 from public.schema_migrations where version=607 and name='agent_dc_gap')
       or exists(select 1 from public.schema_migrations where version>607) then
        raise exception 'agent_dc_gap607_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
-- Drop only the local annotation. Signed envelopes, receipt bytes and delivery tips are unchanged.
alter table public.sli_agent_receipts drop column dc_gap607;
reset role;
delete from public.schema_migrations where version=607 and name='agent_dc_gap';
commit;
