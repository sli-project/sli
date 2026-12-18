begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_card_logons653'));
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=653 and name='workstation_card_logons')
       or exists(select 1 from public.schema_migrations where version>653) then
        raise exception 'workstation_card_logons653_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
drop index public.ws_card_logon653, public.ws_card_other653;
drop function public.ws_card_local653(integer,jsonb,jsonb,jsonb,text);
delete from public.schema_migrations where version=653 and name='workstation_card_logons';
reset role;
commit;
