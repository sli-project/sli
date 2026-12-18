begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select from public.schema_migrations where version=651 and name='failed_logon_partition_owner')
       or exists(select from public.schema_migrations where version>651) then
        raise exception 'failed_logon_partition_owner651_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
alter function public.create_failed_logon_partitions535(date) security invoker;
delete from public.schema_migrations where version=651 and name='failed_logon_partition_owner';
commit;
