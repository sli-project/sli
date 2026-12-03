begin;
select pg_advisory_xact_lock(hashtext('sli_journal_search542'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=542 and name='journal_search')
       or exists(select 1 from public.schema_migrations where version>542) then
        raise exception 'journal_search542_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

drop trigger journal_fill_event_search542 on public.event_hot;
drop trigger attest_short_event_replay365 on public.event_hot;
create trigger attest_short_event_replay365 before update on public.event_hot
    for each row when (old.source_sha256 is null) execute function public.attest_short_event337();
drop index public.event_hot_journal_source542,public.event_hot_journal_pending542,public.failed_logon_counts_journal_source542;
alter table public.event_hot drop column journal_search;
alter table public.event_cold_facts drop column journal_search;
alter table public.failed_logon_counts drop column journal_search;
drop function public.journal_fill_event_search542(),public.journal_event_search542(public.event_hot),
    public.journal_count_search542(text,text,jsonb),public.journal_principal542(text,text),
    public.journal_address542(text),public.journal_clean542(text);

-- The extension may have existed before the migration or gained other users.
delete from public.schema_migrations where version=542 and name='journal_search';
commit;
