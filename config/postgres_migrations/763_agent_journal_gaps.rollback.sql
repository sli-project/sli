begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('agent_journal_gaps763'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=763 and name='agent_journal_gaps')
       or exists(select 1 from public.schema_migrations where version>763) then
        raise exception 'agent_journal_gaps763_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
drop function public.prune_agent_journal_gaps763(timestamptz,integer);
drop table public.agent_journal_gaps763;
delete from public.schema_migrations where version=763 and name='agent_journal_gaps';
reset role;
commit;
