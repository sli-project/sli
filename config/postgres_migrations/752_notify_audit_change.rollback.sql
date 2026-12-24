begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_notify_audit_change752'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=752 and name='notify_audit_change')
       or exists(select 1 from public.schema_migrations where version>752) then
        raise exception 'notify_audit_change752_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
do $$ declare saved record; begin
    for saved in select definition from public.canonical_restore752 loop execute saved.definition; end loop;
end $$;
drop function public.notification_canonical_domain752(uuid,uuid,bigint[]);
drop function public.canonical_problem_proof752(uuid,uuid);
drop function public.audit_dedupe752(bigint,timestamptz);
drop table public.canonical_policies752;
drop table public.canonical_restore752;
delete from public.schema_migrations where version=752 and name='notify_audit_change';
reset role;
commit;
