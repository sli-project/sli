begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_server_trust_rollover552'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=552 and name='server_trust_rollover')
       or exists(select 1 from public.schema_migrations where version>552) then
        raise exception 'server_trust_rollover552_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
drop function public.server_trust_rollover_ready552(text);
drop view public.server_trust_rollover_agents552;
drop table public.sli_agent_server_trust552;
delete from public.schema_migrations where version=552 and name='server_trust_rollover';
commit;
