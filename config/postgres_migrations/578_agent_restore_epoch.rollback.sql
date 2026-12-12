begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_agent_restore_epoch578'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=578 and name='agent_restore_epoch')
       or exists(select 1 from public.schema_migrations where version>578) then
        raise exception 'agent_restore_epoch578_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

drop table public.sli_agent_restore_epochs;
delete from public.schema_migrations where version=578 and name='agent_restore_epoch';
commit;
