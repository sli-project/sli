begin;
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=507 and name='file_audit_report_reads')
       or exists(select 1 from public.schema_migrations where version>=515) then
        raise exception 'journal_search515_preflight' using errcode='55000';
    end if;
end $$;

create extension if not exists pg_trgm with schema public;
set local role adlog_storage_owner;

-- Narrow the journal's text seek before it projects and groups retained events.
create index journal_hot_search515 on public.event_hot using gin
    (casefold((coalesce(actor,'')||' '||coalesce(target,'')||' '||coalesce(computer,'')
        ||' '||coalesce(source,'')||' '||coalesce(method->>'$principals','')||' '||coalesce(fields->>'Workstation','')
        ||' '||coalesce(fields->>'AccountName','')||' '||coalesce(fields->>'param5',''))
        collate pg_catalog.pg_unicode_fast) public.gin_trgm_ops);
create index journal_cold_search515 on public.event_cold_facts using gin
    (casefold((coalesce(actor,'')||' '||coalesce(target,'')||' '||coalesce(computer,'')
        ||' '||coalesce(source,'')||' '||coalesce(method->>'$principals','')||' '||coalesce(fields->>'Workstation','')
        ||' '||coalesce(fields->>'AccountName','')||' '||coalesce(fields->>'param5',''))
        collate pg_catalog.pg_unicode_fast) public.gin_trgm_ops);

insert into public.schema_migrations(version,name) values (515,'journal_search');
commit;
