begin;
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=516 and name='semantic_pending_source')
       or exists(select 1 from public.schema_migrations where version>=518) then
        raise exception 'journal_search518_preflight' using errcode='55000';
    end if;
end $$;

set local role adlog_storage_owner;

-- Encode overlapping ASCII trigrams as lexemes so punctuation stays literal
-- and the built-in GIN index can narrow substring searches.
create function public.journal_search_lexemes518(folded text)
returns text language sql immutable strict parallel safe set search_path=pg_catalog,pg_temp as $$
    select coalesce(string_agg(distinct 'x'||encode(convert_to(substr(run,position,3),'UTF8'),'hex'),' '),'')
    from regexp_split_to_table(folded collate "C",'[^a-z0-9_-]+') as runs(run)
    cross join lateral generate_series(1,length(run)-2) as positions(position)
$$;
revoke all on function public.journal_search_lexemes518(text) from public;
grant execute on function public.journal_search_lexemes518(text) to adlog_user,adlog_storage_worker;

-- Narrow the journal's text seek before it projects and groups retained events.
create index journal_hot_search518 on public.event_hot using gin
    (to_tsvector('pg_catalog.simple',public.journal_search_lexemes518(casefold((
        coalesce(actor,'')||' '||coalesce(target,'')||' '||coalesce(computer,'')
        ||' '||coalesce(source,'')||' '||coalesce(method->>'$principals','')||' '||coalesce(fields->>'Workstation','')
        ||' '||coalesce(fields->>'CallerComputerName','')||' '||coalesce(fields->>'AccountName','')||' '||coalesce(fields->>'param5',''))
        collate pg_catalog.pg_unicode_fast))));
create index journal_cold_search518 on public.event_cold_facts using gin
    (to_tsvector('pg_catalog.simple',public.journal_search_lexemes518(casefold((
        coalesce(actor,'')||' '||coalesce(target,'')||' '||coalesce(computer,'')
        ||' '||coalesce(source,'')||' '||coalesce(method->>'$principals','')||' '||coalesce(fields->>'Workstation','')
        ||' '||coalesce(fields->>'CallerComputerName','')||' '||coalesce(fields->>'AccountName','')||' '||coalesce(fields->>'param5',''))
        collate pg_catalog.pg_unicode_fast))));

-- ANALYZE would build trigrams for every sampled row; the planner's default
-- text-match selectivity already prefers these indexes.
alter index public.journal_hot_search518 alter column 1 set statistics 0;
alter index public.journal_cold_search518 alter column 1 set statistics 0;

insert into public.schema_migrations(version,name) values (518,'journal_search');
commit;
