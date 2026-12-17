begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_controls_legacy632'));
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=632 and name='workstation_controls_legacy')
       or exists(select 1 from public.schema_migrations where version>632) then
        raise exception 'workstation_controls_legacy632_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
drop function public.ws_controls_has_hot632(bigint,timestamptz);
drop index public.ws_controls_legacy632;
delete from public.schema_migrations where version=632 and name='workstation_controls_legacy';
reset role;
commit;
