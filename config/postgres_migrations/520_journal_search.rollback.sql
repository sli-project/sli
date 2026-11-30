begin;
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=520 and name='journal_search')
       or exists(select 1 from public.schema_migrations where version>520) then
        raise exception 'journal_search520_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

drop index public.journal_cold_search520;
drop index public.journal_hot_search520;
drop function public.journal_search_lexemes520(text);
delete from public.schema_migrations where version=520 and name='journal_search';
commit;
