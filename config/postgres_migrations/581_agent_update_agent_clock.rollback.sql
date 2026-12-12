begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_agent_update_agent_clock581'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=581 and name='agent_update_agent_clock')
       or exists(select 1 from public.schema_migrations where version>581) then
        raise exception 'agent_update_agent_clock581_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

drop function public.read_t109_agent_update_stops581(jsonb,timestamptz[]);
alter table public.sli_agent_update_offers
    drop column agent_reported_at,
    drop column agent_offered_at;
delete from public.schema_migrations where version=581;
commit;
