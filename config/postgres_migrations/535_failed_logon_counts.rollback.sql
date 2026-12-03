begin;
select pg_advisory_xact_lock(hashtext('sli_failed_logon_counts535'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=535 and name='failed_logon_counts')
       or exists(select 1 from public.schema_migrations where version>535) then
        raise exception 'failed_logon_counts535_rollback_preflight' using errcode='55000';
    end if;
end $$;

-- Restore the exact status that preceded the migration. A later decision
-- on the finding takes precedence over the captured state.
with reopened as (
    update public.findings f set status=r.prior_status,status_reason=r.prior_reason,
        closed_at=r.prior_closed,updated_at=r.prior_updated
    from public.failed_logon_cleanup535 r
    where f.id=r.finding_id and f.status='closed' and f.status_reason='account_does_not_exist'
      and f.closed_at::timestamptz=r.changed_at
    returning r.history_id
)
delete from public.finding_status_history h using reopened r where h.id=r.history_id and h.changed_by='SLI';

set local role adlog_storage_owner;
do $$ declare saved record; begin
    for saved in select definition from public.failed_logon_restore_functions535 loop
        execute saved.definition;
    end loop;
end $$;
drop table public.failed_logon_restore_functions535;
drop table public.failed_logon_cleanup535;
drop function public.read_spray_continuity535(jsonb,timestamptz);
drop function public.partition_failed_logons535(jsonb);
drop function public.spray_campaign_counts535(bigint,jsonb);
drop function public.archive_spray_names535(date);
drop function public.password_campaign_stored_facts535(bigint,boolean);
drop function public.create_failed_logon_partitions535(date);
drop function public.failed_logon_samples535(jsonb,jsonb);
drop function public.attest_short_event_input535(public.event_hot,public.event_hot,text);
drop function public.failed_logon_account_intervals535(bigint,text);
drop function public.failed_logon_was_counted535(bigint,timestamptz);
drop table public.failed_logon_publications535;
reset role;
drop index public.failed_logon_protected_names535,public.failed_logon_protected_upns535;
set local role adlog_storage_owner;
drop table public.spray_finding_names,public.failed_logon_counts;
alter table public.problem_campaigns444 drop column retired_spray_names535;
delete from public.schema_migrations where version=535 and name='failed_logon_counts';
commit;
