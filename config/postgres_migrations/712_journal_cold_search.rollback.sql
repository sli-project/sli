begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_journal_cold_search712'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=712 and name='journal_cold_search')
       or exists(select 1 from public.schema_migrations where version>712) then
        raise exception 'journal_cold_search712_preflight' using errcode='55000';
    end if;
end $$;

set local role adlog_storage_owner;
drop trigger ws_controls_track635 on public.event_cold_facts;
create trigger ws_controls_track635 after insert or update on public.event_cold_facts
    for each row when (new.method#>>'{$origin,plugin_id}'='sli.workstations')
    execute function public.ws_controls_track635();

drop index public.event_daily_journal_search712;
drop function public.journal_daily_search712(text,text,text,text,jsonb);
drop index public.event_cold_journal_search712;
drop index public.event_cold_journal_pending712;
-- Derived text is also valid under 711. Clearing it would replay old events.
delete from public.schema_migrations where version=712;
commit;
