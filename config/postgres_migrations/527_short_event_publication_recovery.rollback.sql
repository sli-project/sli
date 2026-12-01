begin;
select pg_advisory_xact_lock(hashtext('sli_short_event_publication_recovery527'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=527 and name='short_event_publication_recovery')
       or exists(select 1 from public.schema_migrations where version>527) then
        raise exception 'short_event_publication_recovery527_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
-- The 524 ledger remains authoritative on downgrade. Removing a recovered
-- publication could allow a second contribution after its source expires.
delete from public.schema_migrations where version=527;
reset role;
commit;
