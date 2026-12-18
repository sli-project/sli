begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select from public.schema_migrations where version=647 and name='password_freeze_page')
       or exists(select from public.schema_migrations where version>=651)
       or not exists(
           select from pg_catalog.pg_proc p
           where p.oid='public.create_failed_logon_partitions535(date)'::regprocedure
             and p.proowner='adlog_storage_owner'::regrole and not p.prosecdef
             and p.proconfig @> array['search_path=pg_catalog, pg_temp']
             and not exists(select from aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                            where a.grantee<>p.proowner)
       ) then
        raise exception 'failed_logon_partition_owner651_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
-- Keep the private helper's fixed search path and existing EXECUTE restrictions.
alter function public.create_failed_logon_partitions535(date) security definer;
insert into public.schema_migrations(version,name) values(651,'failed_logon_partition_owner');
commit;
