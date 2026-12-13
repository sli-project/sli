begin;
set local lock_timeout='2s';
select pg_advisory_xact_lock(hashtext('sli_disabled_account_refusal_reads587'));
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=587 and name='disabled_account_refusal_reads')
       or exists(select 1 from public.schema_migrations where version>587) then
        raise exception 'disabled_account_refusal_reads587_rollback_preflight' using errcode='55070';
    end if;
end $$;
set local role adlog_storage_owner;
drop index public.disabled_account_refusal587;
delete from public.schema_migrations where version=587 and name='disabled_account_refusal_reads';
commit;
