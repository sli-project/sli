begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_agent_update_not_tamper579'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=579 and name='agent_update_not_tamper')
       or exists(select 1 from public.schema_migrations where version>579) then
        raise exception 'agent_update_not_tamper579_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

drop function public.read_t109_agent_update_stops579(jsonb,timestamptz[]);
drop table public.sli_agent_update_offers;
delete from public.schema_migrations where version=579;
commit;
