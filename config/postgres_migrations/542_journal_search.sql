begin;
select pg_advisory_xact_lock(hashtext('sli_journal_search542'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=535 and name='failed_logon_counts')
       or exists(select 1 from public.schema_migrations where version>=542) then
        raise exception 'journal_search542_preflight' using errcode='55000';
    end if;
end $$;

-- As with pgcrypto in the baseline, install under the database bootstrap role.
reset role;
create extension if not exists pg_trgm with schema public;
set local role adlog_storage_owner;

alter table public.event_hot add column journal_search text collate "C";
-- The short-event writers copy hot composite rows to retained facts.
alter table public.event_cold_facts add column journal_search text collate "C";

create function public.journal_clean542(value text) returns text
language sql immutable parallel safe
return nullif(nullif(nullif(btrim(value),''),'-'),'—');

create function public.journal_address542(value text) returns inet
language sql stable parallel safe
return case when length(value)<=64
    and (value ~ '^[0-9]+(\.[0-9]+){3}$' or value ~ '^[0-9a-fA-F:.]*:[0-9a-fA-F:.]*$')
    and pg_input_is_valid(value,'inet') then value::inet end;

create function public.journal_principal542(name text,domain text) returns text
language sql immutable parallel safe
return left(case when domain is not null and strpos(name,chr(92))=0 and strpos(name,'@')=0
                 then domain||chr(92)||name else name end,256);

create function public.journal_event_search542(e public.event_hot) returns text
language sql stable set search_path=pg_catalog,pg_temp as $$
    select casefold(concat_ws(chr(10),e.actor,e.target,e.computer,s.hostname,
        names.target_name,names.subject_name,names.target_sid,names.subject_sid,
        case when s.role='domain_controller' and native.code in (4625,4776)
             and account.name !~* '^S-1-[0-9]+(-[0-9]+)+$'
             then left(coalesce(nullif(d.netbios_name,''),d.fqdn)||chr(92)||
                       nullif(btrim(split_part(regexp_replace(account.name,'^.*'||chr(92)||chr(92),''),'@',1)),''),256) end,
        regexp_replace(host(coalesce(public.journal_address542(btrim(principals.data->>'IpAddress')),
            public.journal_address542(btrim(principals.data->>'ClientAddress')),
            public.journal_address542(btrim(principals.data->>'SourceNetworkAddress')),
            case when native.code is distinct from 4776 and lower(btrim(e.source)) is distinct from lower(names.workstation)
                 then public.journal_address542(btrim(e.source)) end)), '^::ffff:([0-9.]+)$','\1'), names.workstation,
        case when native.code in (4771,4776) then public.journal_clean542(e.fields->>'TargetUserName') end,
        case when jsonb_typeof(e.fields->'failed_logon_samples')='array' then (
            select string_agg(sample->>'name',chr(10) order by ordinal)
            from jsonb_array_elements(e.fields->'failed_logon_samples') with ordinality as names(sample,ordinal)) end
    ) collate pg_catalog.pg_unicode_fast)
    from (values(1)) seed(n)
    left join public.servers s on s.id=(e.method->>'$server_id')::bigint and s.domain_id=e.domain_id
    left join public.domains d on d.id=e.domain_id and s.role='domain_controller'
    cross join lateral (select e.method->'$principals' as data,
        e.method#>>'{$origin,plugin_id}'='sli.workstations' as station) principals
    cross join lateral (select
        public.journal_principal542(coalesce(public.journal_clean542(principals.data->>'TargetUserName'),
            case when principals.station then public.journal_clean542(e.fields->>'TargetUserName') end),
            coalesce(public.journal_clean542(principals.data->>'TargetDomainName'),
            case when principals.station then public.journal_clean542(e.fields->>'TargetDomainName') end)) as target_name,
        public.journal_principal542(coalesce(public.journal_clean542(principals.data->>'SubjectUserName'),
            case when principals.station then public.journal_clean542(e.fields->>'SubjectUserName') end),
            coalesce(public.journal_clean542(principals.data->>'SubjectDomainName'),
            case when principals.station then public.journal_clean542(e.fields->>'SubjectDomainName') end)) as subject_name,
        coalesce(public.journal_clean542(principals.data->>'TargetUserSid'),public.journal_clean542(principals.data->>'TargetSid'),
            case when principals.station then coalesce(public.journal_clean542(e.fields->>'TargetUserSid'),public.journal_clean542(e.fields->>'TargetSid')) end) as target_sid,
        coalesce(public.journal_clean542(principals.data->>'SubjectUserSid'),
            case when principals.station then public.journal_clean542(e.fields->>'SubjectUserSid') end) as subject_sid,
        left(coalesce(public.journal_clean542(principals.data->>'WorkstationName'),
            public.journal_clean542(principals.data->>'Workstation'),public.journal_clean542(e.fields->>'Workstation')),256) as workstation
    ) names
    cross join lateral (select case when e.method->>'$channel'='Security'
        and e.method->>'$provider'='Microsoft-Windows-Security-Auditing' then e.event_kind end as code) native
    cross join lateral (select case when native.code=4776 and e.actor is distinct from names.target_sid
        and lower(public.journal_clean542(e.actor)) not in (lower(coalesce(nullif(e.computer,''),s.hostname)),
            split_part(lower(coalesce(nullif(e.computer,''),s.hostname)),'.',1)) and e.actor<>'S-1-0-0' then e.actor
        else coalesce(names.target_name,public.journal_clean542(e.actor)) end as name) account
$$;

create function public.journal_fill_event_search542() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    new.journal_search:=public.journal_event_search542(new);
    return new;
end $$;

revoke all on function public.journal_clean542(text),public.journal_address542(text),
    public.journal_principal542(text,text),public.journal_event_search542(public.event_hot),
    public.journal_fill_event_search542() from public;

-- Replay attestation still runs for every update to the original event fields.
-- Updating the derived text alone must not re-attest a historical row.
drop trigger attest_short_event_replay365 on public.event_hot;
create trigger attest_short_event_replay365 before update of event_id,time_created_utc,event_kind,domain_id,
    actor,target,source,computer,method,outcome,fields,source_sha256,event_record_id on public.event_hot
    for each row when (old.source_sha256 is null) execute function public.attest_short_event337();

-- Trigger order puts this after attestation, which may replace the incoming row.
create trigger journal_fill_event_search542 before insert or update of event_kind,domain_id,actor,target,source,
    computer,method,fields on public.event_hot for each row execute function public.journal_fill_event_search542();

do $$ declare leaf regclass; begin
    -- Recent searches cover today and yesterday in UTC. Older rows use the
    -- compatibility predicate until retention removes those partitions.
    for leaf in
        select child.oid::regclass from pg_inherits i join pg_class child on child.oid=i.inhrelid
        where i.inhparent='public.event_hot'::regclass
          and child.relname >= 'event_hot_d'||to_char((transaction_timestamp() at time zone 'UTC')::date-1,'YYYYMMDD')
        order by child.relname
    loop
        execute format('update %s h set journal_search=public.journal_event_search542(h)',leaf);
    end loop;
end $$;

-- CREATE TABLE ... PARTITION OF clones these indexes for each new day.
create index event_hot_journal_search542 on public.event_hot using gin(journal_search public.gin_trgm_ops)
    where journal_search is not null;
create index event_hot_journal_source542 on public.event_hot(source,time_created_utc desc) where source is not null;
create index event_hot_journal_pending542 on public.event_hot(time_created_utc desc) where journal_search is null;

create function public.journal_count_search542(computer text,source text,samples jsonb) returns text
language sql immutable parallel safe set search_path=pg_catalog,pg_temp as $$
    select casefold(concat_ws(chr(10),computer,source,
        (select string_agg(sample->>'name',chr(10) order by ordinal)
         from jsonb_array_elements(samples) with ordinality as names(sample,ordinal))) collate pg_catalog.pg_unicode_fast)
$$;
revoke all on function public.journal_count_search542(text,text,jsonb) from public;
alter table public.failed_logon_counts add column journal_search text collate "C"
    generated always as (public.journal_count_search542(computer,source,samples)) stored;
create index failed_logon_counts_journal_search542 on public.failed_logon_counts using gin(journal_search public.gin_trgm_ops);
create index failed_logon_counts_journal_source542 on public.failed_logon_counts(source,hour desc);

insert into public.schema_migrations(version,name) values(542,'journal_search');
commit;
