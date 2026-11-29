begin;
select pg_advisory_xact_lock(hashtext('sli_problem_notification_freshness467'));
set local role adlog_storage_owner;

do $$ declare saved record; begin
    for saved in select definition from public.problem_notification_restore467 loop
        execute saved.definition;
    end loop;
end $$;

alter table public.notification_outbox drop column evidence_at;
drop table public.problem_notification_restore467;
delete from public.schema_migrations where version=467 and name='problem_notification_freshness';
commit;
