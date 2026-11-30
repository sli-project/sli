begin;
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=507 and name='file_audit_report_reads')
       or exists(select 1 from public.schema_migrations where version>=515) then
        raise exception 'journal_search515_preflight' using errcode='55000';
    end if;
end $$;

set local role adlog_storage_owner;

-- Encode overlapping ASCII trigrams as lexemes so punctuation stays literal
-- and the built-in GIN index can narrow substring searches.
create function public.journal_search_lexemes515(folded text)
returns text language sql immutable strict parallel safe set search_path=pg_catalog,pg_temp as $$
    select coalesce(string_agg(distinct 'x'||encode(convert_to(substr(run,position,3),'UTF8'),'hex'),' '),'')
    from regexp_split_to_table(folded collate "C",'[^a-z0-9_-]+') as runs(run)
    cross join lateral generate_series(1,length(run)-2) as positions(position)
$$;
revoke all on function public.journal_search_lexemes515(text) from public;
grant execute on function public.journal_search_lexemes515(text) to adlog_user,adlog_storage_worker;

-- Narrow the journal's text seek before it projects and groups retained events.
create index journal_hot_search515 on public.event_hot using gin
    (to_tsvector('pg_catalog.simple',public.journal_search_lexemes515(casefold((
        coalesce(actor,'')||' '||coalesce(target,'')||' '||coalesce(computer,'')
        ||' '||coalesce(source,'')||' '||coalesce(method->>'$principals','')||' '||coalesce(fields->>'Workstation','')
        ||' '||coalesce(fields->>'CallerComputerName','')||' '||coalesce(fields->>'AccountName','')||' '||coalesce(fields->>'param5',''))
        collate pg_catalog.pg_unicode_fast))));
create index journal_cold_search515 on public.event_cold_facts using gin
    (to_tsvector('pg_catalog.simple',public.journal_search_lexemes515(casefold((
        coalesce(actor,'')||' '||coalesce(target,'')||' '||coalesce(computer,'')
        ||' '||coalesce(source,'')||' '||coalesce(method->>'$principals','')||' '||coalesce(fields->>'Workstation','')
        ||' '||coalesce(fields->>'CallerComputerName','')||' '||coalesce(fields->>'AccountName','')||' '||coalesce(fields->>'param5',''))
        collate pg_catalog.pg_unicode_fast))));

insert into public.schema_migrations(version,name) values (515,'journal_search');
commit;
