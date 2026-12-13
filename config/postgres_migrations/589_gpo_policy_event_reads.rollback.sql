begin;
set local lock_timeout='2s';
select pg_advisory_xact_lock(hashtext('sli_gpo_policy_event_reads589'));
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=589 and name='gpo_policy_event_reads')
       or exists(select 1 from public.schema_migrations where version>589) then
        raise exception 'gpo_policy_event_reads589_rollback_preflight' using errcode='55070';
    end if;
end $$;
set local role adlog_storage_owner;
drop index public.gpo_policy_event589;
delete from public.schema_migrations where version=589 and name='gpo_policy_event_reads';
commit;
