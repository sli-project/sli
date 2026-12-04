begin;
select pg_advisory_xact_lock(hashtext('sli_journal_hourly550'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=550 and name='journal_hourly_outcomes')
       or exists(select 1 from public.schema_migrations where version>550) then
        raise exception 'journal_hourly_outcomes550_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
drop trigger journal_counted_delete550 on public.failed_logon_counts;
drop trigger journal_counted_update550 on public.failed_logon_counts;
drop trigger journal_counted_insert550 on public.failed_logon_counts;
drop trigger journal_hot_delete550 on public.event_hot;
drop trigger journal_hot_update550 on public.event_hot;
drop trigger journal_hot_insert550 on public.event_hot;
drop function public.prune_journal_hours550(timestamptz);
drop function public.refresh_journal_hour550(timestamptz);
drop function public.mark_journal_hour550();
drop table public.journal_hourly_dirty550,public.journal_hourly_ready550,public.journal_hourly_outcomes550;
delete from public.schema_migrations where version=550 and name='journal_hourly_outcomes';
reset role;
commit;
