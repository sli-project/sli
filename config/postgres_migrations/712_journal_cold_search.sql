begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_journal_cold_search712'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=711 and name='file_decoy_pending')
       or exists(select 1 from public.schema_migrations where version>=712) then
        raise exception 'journal_cold_search712_preflight' using errcode='55000';
    end if;
end $$;

set local role adlog_storage_owner;
drop trigger ws_controls_track635 on public.event_cold_facts;
create trigger ws_controls_track635 after insert or update of event_id,time_created_utc,event_kind,domain_id,
    actor,target,source,computer,method,outcome,fields,source_sha256,event_record_id on public.event_cold_facts
    for each row when (new.method#>>'{$origin,plugin_id}'='sli.workstations')
    execute function public.ws_controls_track635();

-- Target leaves directly. The parent statement trigger would enqueue
-- historical events for semantic processing again.
do $$ declare leaf regclass; begin
    for leaf in
        select child.oid::regclass from pg_inherits i join pg_class child on child.oid=i.inhrelid
        where i.inhparent='public.event_cold_facts'::regclass
          and child.relname ~ '^event_cold_facts_m[0-9]{6}$'
        order by child.relname
    loop
        execute format('update %s c set journal_search=public.journal_event_search542(row(c.*)::public.event_hot)
                        where c.journal_search is null',leaf);
    end loop;
end $$;

create index event_cold_journal_search712 on public.event_cold_facts using gin(journal_search public.gin_trgm_ops)
    where journal_search is not null;
create index event_cold_journal_pending712 on public.event_cold_facts(time_created_utc desc) where journal_search is null;

-- Index only immutable dimensions. Recorder names and local domain prefixes
-- are resolved at query time, so a rename cannot invalidate this index.
create function public.journal_daily_search712(actor text,target text,source text,computer text,method jsonb)
returns text language plpgsql immutable parallel safe set search_path=pg_catalog,pg_temp as $$
declare
    p jsonb := method->'$principals';
    address text;
    result text := concat_ws(chr(10),actor,target,computer,source,
        p->>'TargetUserName',p->>'TargetDomainName',p->>'TargetUserSid',p->>'TargetSid',
        p->>'SubjectUserName',p->>'SubjectDomainName',p->>'SubjectUserSid',
        p->>'Workstation',p->>'WorkstationName');
begin
    foreach address in array array[p->>'IpAddress',p->>'ClientAddress',p->>'SourceNetworkAddress',source] loop
        address := btrim(address);
        if length(address)<=64 and address ~ '^[0-9a-fA-F:.]+$' and pg_input_is_valid(address,'inet') then
            result := result||chr(10)||host(address::inet);
        end if;
    end loop;
    return casefold(result collate pg_catalog.pg_unicode_fast);
end $$;
revoke all on function public.journal_daily_search712(text,text,text,text,jsonb) from public;
grant execute on function public.journal_daily_search712(text,text,text,text,jsonb) to adlog_user,adlog_storage_worker;
create index event_daily_journal_search712 on public.event_cold_daily using gin
    ((public.journal_daily_search712(actor,target,source,computer,method) collate "C") public.gin_trgm_ops);

-- Upgraded archive days get no new rows, so autovacuum would never collect the
-- statistics of the new column contents and of the daily expression index.
analyze public.event_cold_facts;
analyze public.event_cold_daily;

insert into public.schema_migrations(version,name) values(712,'journal_cold_search');
commit;
