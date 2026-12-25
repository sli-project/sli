begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_detection_shared_policy_lock756'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=756 and name='detection_shared_policy_lock')
       or exists(select 1 from public.schema_migrations where version>756) then
        raise exception 'detection_shared_policy_lock756_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

do $$ declare saved record; begin
    for saved in select definition from public.detection_policy_lock_restore756 order by signature loop
        execute saved.definition;
    end loop;
end $$;
drop table public.detection_policy_lock_restore756;

-- Completed jobs stay completed.
drop function public.folder_audit_legacy_own756(bigint[]);
drop table public.folder_audit_legacy_boundary756;

delete from public.schema_migrations where version=756 and name='detection_shared_policy_lock';
reset role;
commit;
