begin;
select pg_advisory_xact_lock(hashtext('sli_last_account_logon762'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=759 and name='password_first_pass')
       or not exists(select 1 from public.schema_migrations where version=760 and name='agent_dc_gap_list')
       or not exists(select 1 from public.schema_migrations where version=761 and name='workstation_software_categories')
       or exists(select 1 from public.schema_migrations where version>=762) then
        raise exception 'last_account_logon762_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create table public.last_account_logon762 (
    domain_id bigint not null,
    sid text collate "C" not null,
    recorder_id bigint not null,
    last_seen_utc timestamptz not null,
    primary key(domain_id,sid,recorder_id)
-- A busy batch can advance every account on a page. Reserve enough room
-- for the next tuple versions without changing the primary key index.
) with (fillfactor=50);
revoke all on public.last_account_logon762 from public,adlog_user;
grant select on public.last_account_logon762 to adlog_user;

-- Accept only domain account SIDs. Object class and uniqueness depend on
-- the authorized directory snapshot, which may arrive after the event.
create function public.account_sid762(actor text) returns text
language plpgsql immutable strict as $$
declare sid text collate "C" := lower(actor collate "C");
begin
    -- A canonical SID cannot start or end in whitespace. Avoid constructing
    -- the multibyte trim set on every distinct identity in a batch.
    if not starts_with(sid,'s-') or right(sid,1) not between '0' and '9' then
        sid := btrim(sid,U&'\0009\000A\000B\000C\000D\0020\0085\00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000');
    end if;
    if sid collate "C" ~ '^s-1-5-21-((0|[1-9][0-9]{0,9})-){3}[1-9][0-9]{0,9}$' then
        if 4294967295 >= all(string_to_array(substr(sid,10),'-')::bigint[]) then return sid; end if;
    end if;
    return null;
end $$;
revoke all on function public.account_sid762(text) from public;

create function public.account_logon_type762(method jsonb) returns boolean
language sql immutable as $$
    -- Most events already contain the exact Windows value. Preserve the
    -- whitespace rules for older senders without trimming the entire feed.
    select case when (method->>'LogonType') collate "C" in ('2','3','4','7','8','10','11') then true
        else btrim(method->>'LogonType',U&'\0009\000A\000B\000C\000D\0020\0085\00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000') collate "C"
            in ('2','3','4','7','8','10','11') end
$$;
revoke all on function public.account_logon_type762(jsonb) from public;

-- The BEFORE trigger from 435 already evaluated user_logon_recorder435.
-- Collapse repeated raw identities before parsing SIDs, then combine aliases.
create function public.store_account_logon762() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    with candidates as materialized (
        select domain_id,public.account_sid762(actor) as sid,
               ad_user_logon_recorder435 as recorder_id,max(time_created_utc) as at_utc
        from admitted762
        where event_kind=4624 and ad_user_logon_recorder435 is not null
          and public.account_logon_type762(method)
        group by domain_id,actor,ad_user_logon_recorder435
    )
    insert into public.last_account_logon762 as current(domain_id,sid,recorder_id,last_seen_utc)
    select c.domain_id,c.sid,c.recorder_id,max(c.at_utc)
    from candidates c join public.servers s on s.id=c.recorder_id
        and s.domain_id=c.domain_id and s.role='domain_controller'
    where c.sid is not null
    group by 1,2,3 order by 1,2,3
    on conflict(domain_id,sid,recorder_id) do update set last_seen_utc=excluded.last_seen_utc
    where current.last_seen_utc<excluded.last_seen_utc;
    return null;
end $$;
revoke all on function public.store_account_logon762() from public;
create trigger last_account_logon762 after insert on public.event_hot
    referencing new table as admitted762 for each statement
    execute function public.store_account_logon762();

-- SQL function planning can fold the cast inside 435 before its CASE.
-- Never pass an invalid recorder to it when rebuilding historical rows.
create function public.cold_logon_recorder762(method jsonb) returns bigint
language plpgsql immutable strict set search_path=pg_catalog,pg_temp as $$
begin
    if pg_input_is_valid(method->>'$server_id','pg_catalog.int8') then
        return public.user_logon_recorder435(method);
    end if;
    return null;
end $$;
revoke all on function public.cold_logon_recorder762(jsonb) from public;

-- Bound each aggregation by a single retained partition, including cold
-- history older than the hot window. No offset scans or invented cutoff.
create function public.backfill_account_logon762() returns void
language plpgsql set search_path=pg_catalog,pg_temp as $$
declare part record;
begin
    for part in
        select leaf.relid,src.ts,src.recorder
        from (values ('public.event_hot'::regclass,'time_created_utc','ad_user_logon_recorder435'),
                     ('public.event_cold_facts'::regclass,'time_created_utc','public.cold_logon_recorder762(method)'),
                     ('public.event_cold_daily'::regclass,'last_seen_utc','public.cold_logon_recorder762(method)')) src(parent,ts,recorder)
        cross join lateral pg_partition_tree(src.parent) leaf
        where leaf.isleaf order by leaf.relid
    loop
        execute format($query$
            with candidates as materialized (
                select domain_id,public.account_sid762(actor) as sid,
                       %s as recorder_id,max(%I) as at_utc
                from %s
                where event_kind=4624 and public.account_logon_type762(method)
                group by domain_id,actor,3
            )
            insert into public.last_account_logon762 as current(domain_id,sid,recorder_id,last_seen_utc)
            select c.domain_id,c.sid,c.recorder_id,max(c.at_utc)
            from candidates c join public.servers s on s.id=c.recorder_id
                and s.domain_id=c.domain_id and s.role='domain_controller'
            where c.sid is not null
            group by 1,2,3 order by 1,2,3
            on conflict(domain_id,sid,recorder_id) do update set last_seen_utc=excluded.last_seen_utc
            where current.last_seen_utc<excluded.last_seen_utc;
        $query$,part.recorder,part.ts,part.relid);
    end loop;
end $$;
revoke all on function public.backfill_account_logon762() from public;
select public.backfill_account_logon762();

insert into public.schema_migrations(version,name) values(762,'last_account_logon');
reset role;
commit;
