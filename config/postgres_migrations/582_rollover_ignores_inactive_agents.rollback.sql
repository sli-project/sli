begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_rollover_ignores_inactive_agents582'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=582 and name='rollover_ignores_inactive_agents')
       or exists(select 1 from public.schema_migrations where version>582) then
        raise exception 'rollover_ignores_inactive_agents582_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

drop function public.server_trust_rollover_ready582(text);
drop view public.server_trust_rollover_agents582;
delete from public.schema_migrations where version=582;
commit;
