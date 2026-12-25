begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_notify_audit_change758'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=758 and name='notify_audit_change')
       or exists(select 1 from public.schema_migrations where version>758) then
        raise exception 'notify_audit_change758_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
-- An older server has no domain check for these problems: nothing of them may
-- stay queued.
with queued as (
    select p.scenario_id from public.semantic_finding_publications p join public.findings f on f.id=p.finding_id
    where f.rule_code in ('semantic.security.audit_controls_changed',
        'semantic.security.privileged_group_member_added','semantic.security.scheduled_task_created')
), parked as (
    delete from public.notification_deferred560 where object_kind='semantic_finding'
        and object_id in(select scenario_id from queued)
)
update public.notification_outbox set state='cancelled',lease_token=null,lease_until=null,updated_at=clock_timestamp()
where object_kind='semantic_finding' and object_id in(select scenario_id from queued)
  and state in ('pending','retry','sending');
do $$ declare saved record; begin
    for saved in select definition from public.canonical_restore758 loop execute saved.definition; end loop;
end $$;
drop function public.notification_canonical_domain758(uuid,uuid,bigint[]);
drop function public.canonical_problem_proof758(uuid,uuid);
drop function public.audit_dedupe758(bigint,timestamptz);
drop table public.canonical_policies758;
drop table public.canonical_restore758;
delete from public.schema_migrations where version=758 and name='notify_audit_change';
reset role;
commit;
