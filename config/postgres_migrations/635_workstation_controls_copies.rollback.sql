begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_controls_copies635'));
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=635 and name='workstation_controls_copies')
       or exists(select 1 from public.schema_migrations where version>635) then
        raise exception 'workstation_controls_copies635_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
drop trigger ws_controls_track635 on public.event_cold_facts;
drop trigger ws_controls_remove635 on public.event_hot;
drop function public.ws_controls_track635();
drop function public.ws_controls_remove635();
drop function public.ws_controls_hot635(bigint,timestamptz);
drop table public.ws_controls_days635,public.ws_controls_exceptions635;
delete from public.schema_migrations where version=635 and name='workstation_controls_copies';
commit;
