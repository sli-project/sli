begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_sigma608'));
select pg_advisory_xact_lock(hashtext('sli_sigma_live433_worker'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=607 and name='agent_dc_gap')
       or not exists(select 1 from public.schema_migrations where version=608 and name='workstation_sigma')
       or exists(select 1 from public.schema_migrations where version>608) then
        raise exception 'workstation_sigma608_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
-- Discard pending pointers and consents. Existing hits, receipts, audit trail
-- and imported workstation events remain under their original retention.
drop function public.complete_workstation_sigma608(uuid,uuid,integer,integer,integer);
drop function public.read_workstation_sigma608();
drop function public.enqueue_workstation_sigma608(uuid,jsonb,text);
drop function public.workstation_sigma_active608(public.sli_workstation_sigma608);
drop function public.workstation_sigma_rules608();
drop trigger clear_workstation_sigma608 on public.sli_workstation_sigma608;
drop function public.clear_workstation_sigma608();
drop table public.workstation_sigma_queue608;
drop table public.sli_workstation_sigma608;
reset role;
delete from public.schema_migrations where version=608 and name='workstation_sigma';
commit;
