begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_program_daily562'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=561 and name='notification_dropped_reports_reserve')
       or exists(select 1 from public.schema_migrations where version>=562) then
        raise exception 'workstation_program_daily562_preflight' using errcode='55000';
    end if;
end $$;
set local role sli_job_owner;
grant execute on function public.core_workstation_job_write_allowed_v1() to adlog_storage_owner;
set local role adlog_storage_owner;

create table public.workstation_program_daily562 (
    station_key text not null,
    day date not null,
    program_key bytea not null,
    bucket text not null,
    first_at timestamptz not null,
    last_at timestamptz not null,
    launch_count bigint not null check (launch_count>0),
    variants jsonb not null,
    primary key(station_key,day,program_key)
);
create index workstation_program_daily562_retention on public.workstation_program_daily562(day);

-- Coverage is published in the same transaction as the completed day. A
-- reopened hot partition changes the raw source and has to use raw reads.
create table public.workstation_program_days562 (
    day date primary key,
    generation bigint not null
);
create view public.workstation_program_coverage562 as
    select c.day,g.retired from public.workstation_program_days562 c
    join public.short_event_generation524 g using(day,generation)
    where not exists(select 1 from public.short_event_generation524 other
        where other.day=c.day and other.generation<>c.generation);

create function public.workstation_program_key562(path text) returns bytea
language sql immutable strict parallel safe as $$
    select pg_catalog.sha256(pg_catalog.convert_to(replace(replace(upper(replace(replace(
        regexp_replace(replace(path,chr(92),'/'),
            '(?i)/(bin/[0-9a-f]{7,64}|(app-|v)[0-9]+([.][0-9]+)+([+-][a-z0-9.-]+)?|[0-9]+([.][0-9]+){2,3}([+-][a-z0-9.-]+)?|chromium(_headless_shell|[-]headless[-]shell)?-[0-9]+)(?=/)',
            '/<version>','g'),
        U&'\0131',chr(1)),U&'\017F',chr(2)) collate pg_catalog.pg_c_utf8),
        chr(1),U&'\0131'),chr(2),U&'\017F'),'UTF8'))
$$;

-- Preserve the dimensions that affect displayed paths, users and severity.
-- Short-event admission has already bounded the path to 256 characters.
create function public.workstation_program_dimensions562(fields jsonb,method jsonb,actor text) returns jsonb
language sql immutable parallel safe as $$
    select jsonb_strip_nulls(jsonb_build_object(
        'path',left(btrim(fields->>'NewProcessName',
            U&'\0009\000A\000B\000C\000D\0020\0085\00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000'),256),
        'signature',fields->>'ProcessSignatureStatus','drive',fields->>'ProcessDriveType','actor',actor,
        'target_name',p.target_name,'target_domain',p.target_domain,'target_sid',p.target_sid,
        'subject_name',p.subject_name,'subject_domain',p.subject_domain,'subject_sid',p.subject_sid))
    from (select
        max(value) filter(where key='TargetUserName') as target_name,
        max(value) filter(where key='TargetDomainName') as target_domain,
        max(value) filter(where key='TargetUserSid') as target_sid,
        max(value) filter(where key='SubjectUserName') as subject_name,
        max(value) filter(where key='SubjectDomainName') as subject_domain,
        max(value) filter(where key='SubjectUserSid') as subject_sid
        from unnest(array['TargetUserName','TargetDomainName','TargetUserSid',
                         'SubjectUserName','SubjectDomainName','SubjectUserSid']) as k(key)
        cross join lateral (
            select coalesce(
                nullif(nullif(nullif(btrim(method->'$principals'->>key),''),'-'),'—'),
                nullif(nullif(nullif(btrim(fields->>key),''),'-'),'—'),
                nullif(nullif(nullif(btrim(method->>key),''),'-'),'—')) as value
        ) principal) p
$$;

create function public.merge_workstation_program_variants562(stored jsonb, added jsonb) returns jsonb
language sql immutable strict set search_path=pg_catalog,pg_temp as $$
    select jsonb_agg(to_jsonb(g) order by g.first_at,g.id)
    from (
        select dimensions,min(id) as id,min(first_at) as first_at,max(last_at) as last_at,sum(launch_count)::bigint as launch_count
        from jsonb_to_recordset(stored||added) as v(dimensions jsonb,id bigint,first_at timestamptz,last_at timestamptz,launch_count bigint)
        group by dimensions
    ) g
$$;

-- The admitted packet's short-event writer inserts once into the parent.
-- Transition rows include only actual inserts, so replay cannot add counts.
create function public.capture_workstation_programs562() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    perform pg_advisory_xact_lock_shared(562, d.day-date '2000-01-01')
    from (
        select distinct (h.time_created_utc at time zone 'UTC')::date as day
        from workstation_program_inserts562 h
        where h.event_kind=4688 and h.method#>>'{$origin,plugin_id}'='sli.workstations'
        order by 1
    ) d;

    insert into public.workstation_program_daily562 as stored
    with raw as (
        select concat_ws(':',h.domain_id,h.method->>'$server_id',h.method#>>'{$origin,source_instance_id}') as station_key,
            (h.time_created_utc at time zone 'UTC')::date as day,h.event_id,h.time_created_utc,
            public.workstation_program_dimensions562(h.fields,h.method,h.actor) as dimensions
        from workstation_program_inserts562 h
        where h.event_kind=4688 and h.method#>>'{$origin,plugin_id}'='sli.workstations'
            and h.method->>'$channel'='Security' and h.method->>'$provider'='Microsoft-Windows-Security-Auditing'
            and h.method->>'$server_id' is not null and h.method#>>'{$origin,source_instance_id}' is not null
    ), variants as (
        select station_key,day,dimensions,min(event_id) as id,min(time_created_utc) as first_at,
            max(time_created_utc) as last_at,count(*) as launch_count
        from raw where dimensions->>'path' not in ('','-','—','S-1-0-0') group by station_key,day,dimensions
    )
    select station_key,day,public.workstation_program_key562(dimensions->>'path'),
        min(public.workstation_program_bucket492(dimensions->>'path')),min(first_at),max(last_at),sum(launch_count),
        jsonb_agg(to_jsonb(v)-'station_key'-'day' order by first_at,id)
    from variants v group by 1,2,3 order by 2,1,3
    on conflict(station_key,day,program_key) do update set
        first_at=least(stored.first_at,excluded.first_at),last_at=greatest(stored.last_at,excluded.last_at),
        launch_count=stored.launch_count+excluded.launch_count,
        variants=public.merge_workstation_program_variants562(stored.variants,excluded.variants);
    return null;
end $$;
create trigger workstation_program_daily562 after insert on public.event_hot
    referencing new table as workstation_program_inserts562
    for each statement execute function public.capture_workstation_programs562();

create function public.backfill_workstation_program_day562(p_days integer) returns date
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare picked record;
begin
    if not public.core_workstation_projection_write_allowed_v1()
       and not pg_has_role(session_user,'adlog_storage_owner','MEMBER') then
        raise exception 'workstation_program_backfill_denied' using errcode='42501';
    end if;
    if p_days is null or p_days not between 1 and 3650 then
        raise exception 'workstation_retention_days_invalid' using errcode='22023';
    end if;
    if not pg_try_advisory_xact_lock(562,2147483647) then return null; end if;
    -- Keep the same parent-before-day lock order as the short-event writer.
    lock table only public.event_hot in access share mode;
    select g.day,g.generation into picked
    from public.short_event_generation524 g
    where not g.retired and g.day >= (now() at time zone 'UTC')::date-p_days
        and not exists(select 1 from public.workstation_program_days562 c where c.day=g.day)
        and not exists(select 1 from public.short_event_generation524 other
            where other.day=g.day and other.generation<>g.generation)
        and exists(select 1 from public.event_hot h
            where h.time_created_utc>=g.day::timestamp at time zone 'UTC'
              and h.time_created_utc<(g.day+1)::timestamp at time zone 'UTC' offset 0)
    order by g.day desc limit 1;
    if not found or not pg_try_advisory_xact_lock(562,picked.day-date '2000-01-01') then return null; end if;

    -- Read after locking. Concurrent writers that already committed are in
    -- this snapshot. A writer waiting in the insert trigger adds its delta
    -- after the backfill commits.
    delete from public.workstation_program_daily562 where day=picked.day;
    insert into public.workstation_program_daily562
    with grouped as (
        select concat_ws(':',h.domain_id,h.method->>'$server_id',h.method#>>'{$origin,source_instance_id}') as station_key,
            h.fields->>'NewProcessName' as path,h.fields->>'ProcessSignatureStatus' as signature,
            h.fields->>'ProcessDriveType' as drive,h.actor,
            h.method->'$principals' as principals,
            h.fields->>'TargetUserName' as target_name,h.fields->>'TargetDomainName' as target_domain,h.fields->>'TargetUserSid' as target_sid,
            h.fields->>'SubjectUserName' as subject_name,h.fields->>'SubjectDomainName' as subject_domain,h.fields->>'SubjectUserSid' as subject_sid,
            min(h.event_id) as id,min(h.time_created_utc) as first_at,max(h.time_created_utc) as last_at,count(*) as launch_count
        from public.event_hot h
        where h.time_created_utc>=picked.day::timestamp at time zone 'UTC'
          and h.time_created_utc<(picked.day+1)::timestamp at time zone 'UTC'
          and h.event_kind=4688 and h.method#>>'{$origin,plugin_id}'='sli.workstations'
          and h.method->>'$channel'='Security' and h.method->>'$provider'='Microsoft-Windows-Security-Auditing'
          and h.method->>'$server_id' is not null and h.method#>>'{$origin,source_instance_id}' is not null
        group by 1,2,3,4,5,6,7,8,9,10,11,12
    ), projected as (
        select station_key,id,first_at,last_at,launch_count,
            public.workstation_program_dimensions562(jsonb_build_object(
                'NewProcessName',path,'ProcessSignatureStatus',signature,'ProcessDriveType',drive,
                'TargetUserName',target_name,'TargetDomainName',target_domain,'TargetUserSid',target_sid,
                'SubjectUserName',subject_name,'SubjectDomainName',subject_domain,'SubjectUserSid',subject_sid),
                jsonb_build_object('$principals',principals),actor) as dimensions
        from grouped
    ), variants as (
        select station_key,dimensions,min(id) as id,min(first_at) as first_at,max(last_at) as last_at,sum(launch_count)::bigint as launch_count
        from projected where dimensions->>'path' not in ('','-','—','S-1-0-0') group by station_key,dimensions
    )
    select station_key,picked.day,public.workstation_program_key562(dimensions->>'path'),
        min(public.workstation_program_bucket492(dimensions->>'path')),min(first_at),max(last_at),sum(launch_count),
        jsonb_agg(to_jsonb(v)-'station_key' order by first_at,id)
    from variants v group by 1,3;
    insert into public.workstation_program_days562 values(picked.day,picked.generation);
    return picked.day;
end $$;

create function public.trim_workstation_program_days562(p_days integer) returns void
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare cutoff date;
begin
    if not public.core_workstation_job_write_allowed_v1() and not public.core_workstation_projection_write_allowed_v1()
       and not pg_has_role(session_user,'adlog_storage_owner','MEMBER') then
        raise exception 'workstation_program_retention_denied' using errcode='42501';
    end if;
    if p_days is null or p_days not between 1 and 3650 then
        raise exception 'workstation_retention_days_invalid' using errcode='22023';
    end if;
    if not pg_try_advisory_xact_lock(562,2147483647) then return; end if;
    cutoff:=(now() at time zone 'UTC')::date-p_days;
    delete from public.workstation_program_daily562 where day<cutoff;
    delete from public.workstation_program_days562 where day<cutoff;
end $$;

revoke all on public.workstation_program_daily562,public.workstation_program_days562,public.workstation_program_coverage562 from public;
revoke all on function public.capture_workstation_programs562(),public.merge_workstation_program_variants562(jsonb,jsonb),
    public.backfill_workstation_program_day562(integer),public.trim_workstation_program_days562(integer),
    public.workstation_program_key562(text),public.workstation_program_dimensions562(jsonb,jsonb,text) from public;
grant select on public.workstation_program_daily562,public.workstation_program_coverage562 to adlog_user;
grant execute on function public.workstation_program_key562(text),public.workstation_program_dimensions562(jsonb,jsonb,text) to adlog_user;
grant execute on function public.backfill_workstation_program_day562(integer),
    public.trim_workstation_program_days562(integer) to sli_job_publisher_light;

insert into public.schema_migrations(version,name) values(562,'workstation_program_daily');
reset role;
commit;
