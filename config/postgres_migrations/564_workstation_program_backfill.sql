begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_program_daily562'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=563 and name='short_event_write_plans')
       or exists(select 1 from public.schema_migrations where version>=564) then
        raise exception 'workstation_program_backfill564_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create table public.workstation_program_backfill564 (
    day date primary key,
    generation bigint not null,
    last_at timestamptz not null,
    last_id bigint not null
);
revoke all on public.workstation_program_backfill564 from public;

-- A scalar expression lets PostgreSQL inline the normalization in the slice.
create or replace function public.workstation_program_dimensions562(fields jsonb,method jsonb,actor text) returns jsonb
language sql immutable parallel safe as $$
    select jsonb_strip_nulls(jsonb_build_object(
        'path',left(btrim(fields->>'NewProcessName',
            U&'\0009\000A\000B\000C\000D\0020\0085\00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000'),256),
        'signature',fields->>'ProcessSignatureStatus','drive',fields->>'ProcessDriveType','actor',actor,
        'target_name',coalesce(
            nullif(nullif(nullif(btrim(method->'$principals'->>'TargetUserName'),''),'-'),'—'),
            nullif(nullif(nullif(btrim(fields->>'TargetUserName'),''),'-'),'—'),
            nullif(nullif(nullif(btrim(method->>'TargetUserName'),''),'-'),'—')),
        'target_domain',coalesce(
            nullif(nullif(nullif(btrim(method->'$principals'->>'TargetDomainName'),''),'-'),'—'),
            nullif(nullif(nullif(btrim(fields->>'TargetDomainName'),''),'-'),'—'),
            nullif(nullif(nullif(btrim(method->>'TargetDomainName'),''),'-'),'—')),
        'target_sid',coalesce(
            nullif(nullif(nullif(btrim(method->'$principals'->>'TargetUserSid'),''),'-'),'—'),
            nullif(nullif(nullif(btrim(fields->>'TargetUserSid'),''),'-'),'—'),
            nullif(nullif(nullif(btrim(method->>'TargetUserSid'),''),'-'),'—')),
        'subject_name',coalesce(
            nullif(nullif(nullif(btrim(method->'$principals'->>'SubjectUserName'),''),'-'),'—'),
            nullif(nullif(nullif(btrim(fields->>'SubjectUserName'),''),'-'),'—'),
            nullif(nullif(nullif(btrim(method->>'SubjectUserName'),''),'-'),'—')),
        'subject_domain',coalesce(
            nullif(nullif(nullif(btrim(method->'$principals'->>'SubjectDomainName'),''),'-'),'—'),
            nullif(nullif(nullif(btrim(fields->>'SubjectDomainName'),''),'-'),'—'),
            nullif(nullif(nullif(btrim(method->>'SubjectDomainName'),''),'-'),'—')),
        'subject_sid',coalesce(
            nullif(nullif(nullif(btrim(method->'$principals'->>'SubjectUserSid'),''),'-'),'—'),
            nullif(nullif(nullif(btrim(fields->>'SubjectUserSid'),''),'-'),'—'),
            nullif(nullif(nullif(btrim(method->>'SubjectUserSid'),''),'-'),'—'))))
$$;

create or replace function public.capture_workstation_programs562() returns trigger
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
            -- Before the cursor, a late insert will never be read by the
            -- backfill. After it, the next slice will add the event.
            and not exists(select 1 from public.workstation_program_backfill564 b
                join public.short_event_generation524 g on g.generation=b.generation and not g.retired
                where b.day=(h.time_created_utc at time zone 'UTC')::date
                and (h.time_created_utc,h.event_id)>(b.last_at,b.last_id))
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
create or replace function public.backfill_workstation_program_day562(p_days integer) returns date
language plpgsql security definer set search_path=pg_catalog,pg_temp
set jit=off set constraint_exclusion=off as $$
declare
    picked record;
    picked_day date;
    hot_partition regclass;
    has_rows boolean;
    day_start timestamptz;
    day_end timestamptz;
    cursor_at timestamptz;
    cursor_id bigint;
    read_count integer;
    slice_size constant integer := 2048;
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
    lock table only public.event_hot in access share mode nowait;
    for picked in
        select g.day,g.generation
        from public.short_event_generation524 g
        where not g.retired and g.day >= (now() at time zone 'UTC')::date-p_days
            and not exists(select 1 from public.workstation_program_days562 c where c.day=g.day)
            and not exists(select 1 from public.short_event_generation524 other
                where other.day=g.day and other.generation<>g.generation)
        order by g.day
    loop
        day_start:=picked.day::timestamp at time zone 'UTC';
        day_end:=(picked.day+1)::timestamp at time zone 'UTC';
        -- The generation identifies one UTC partition. Use its primary key
        -- directly so each slice avoids planning paths for unrelated leaves.
        hot_partition:=to_regclass('public.event_hot_d'||to_char(picked.day,'YYYYMMDD'));
        if not exists(select 1 from pg_inherits
            where inhparent='public.event_hot'::regclass and inhrelid=hot_partition) then
            hot_partition:='public.event_hot'::regclass;
        end if;
        execute format('select exists(select 1 from %s where time_created_utc >= $1 and time_created_utc < $2)',
            hot_partition) into has_rows using day_start,day_end;
        if has_rows then
            picked_day:=picked.day;
            exit;
        end if;
    end loop;
    if picked_day is null or not pg_try_advisory_xact_lock(562,picked_day-date '2000-01-01') then return null; end if;
    select b.last_at,b.last_id into cursor_at,cursor_id from public.workstation_program_backfill564 b
        where b.day=picked.day and b.generation=picked.generation;
    if not found then
        -- 562 already captured some live inserts. Rebuild those counts
        -- through the same cursor so they cannot be counted twice.
        delete from public.workstation_program_daily562 where day=picked.day;
        cursor_at:=day_start;
        cursor_id:='-9223372036854775808'::bigint;
    end if;

    execute format($slice$
    with page as materialized (
        -- The primary key supplies the seek and the order. Cap the input
        -- before checking workstation provenance, even on a mixed-use day.
        select h.time_created_utc,h.event_id,h.event_kind,h.domain_id,h.method,h.fields,h.actor
        from %s h
        where h.time_created_utc >= $1 and h.time_created_utc < $2
          and (h.time_created_utc,h.event_id) > ($3,$4)
        order by h.time_created_utc,h.event_id limit $5
    ), grouped as materialized (
        select concat_ws(':',h.domain_id,h.method->>'$server_id',h.method#>>'{$origin,source_instance_id}') as station_key,
            h.fields->>'NewProcessName' as path,h.fields->>'ProcessSignatureStatus' as signature,
            h.fields->>'ProcessDriveType' as drive,h.actor,
            h.method->'$principals' as principals,
            h.fields->>'TargetUserName' as target_name,h.fields->>'TargetDomainName' as target_domain,h.fields->>'TargetUserSid' as target_sid,
            h.fields->>'SubjectUserName' as subject_name,h.fields->>'SubjectDomainName' as subject_domain,h.fields->>'SubjectUserSid' as subject_sid,
            min(h.event_id) as id,min(h.time_created_utc) as first_at,max(h.time_created_utc) as last_at,count(*) as launch_count
        from page h
        where h.event_kind=4688 and h.method#>>'{$origin,plugin_id}'='sli.workstations'
          and h.method->>'$channel'='Security' and h.method->>'$provider'='Microsoft-Windows-Security-Auditing'
          and h.method->>'$server_id' is not null and h.method#>>'{$origin,source_instance_id}' is not null
        group by 1,2,3,4,5,6,7,8,9,10,11,12
    ), projected as materialized (
        -- Normalize once per group. Inlining can push the path predicate
        -- before aggregation and normalize every event in the page.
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
    ), additions as materialized (
        select station_key,public.workstation_program_key562(dimensions->>'path') as program_key,
            public.workstation_program_bucket492(dimensions->>'path') as bucket,
            dimensions,id,first_at,last_at,launch_count
        from variants
    ), combined as (
        select * from additions
        union all
        select s.station_key,s.program_key,s.bucket,v.dimensions,v.id,v.first_at,v.last_at,v.launch_count
        from (select distinct station_key,program_key from additions) a
        join public.workstation_program_daily562 s
            on s.station_key=a.station_key and s.program_key=a.program_key and s.day=$6
        cross join lateral jsonb_to_recordset(s.variants) as v(
            dimensions jsonb,id bigint,first_at timestamptz,last_at timestamptz,launch_count bigint)
    ), totals as (
        select station_key,program_key,min(bucket) as bucket,dimensions,min(id) as id,
            min(first_at) as first_at,max(last_at) as last_at,sum(launch_count)::bigint as launch_count
        from combined
        group by station_key,program_key,dimensions
    ), merged as (
        -- The day lock keeps capture out while the slice replaces these
        -- totals. Merge all affected variants in one query.
        insert into public.workstation_program_daily562
        select station_key,$6,program_key,min(bucket),min(first_at),max(last_at),sum(launch_count),
            jsonb_agg(to_jsonb(t)-'station_key'-'program_key'-'bucket' order by first_at,id)
        from totals t group by 1,3 order by 1,3
        on conflict(station_key,day,program_key) do update set
            first_at=excluded.first_at,last_at=excluded.last_at,
            launch_count=excluded.launch_count,variants=excluded.variants
    )
    select time_created_utc,event_id,count(*) over ()
    from page order by time_created_utc desc,event_id desc limit 1
    $slice$,hot_partition) into cursor_at,cursor_id,read_count
    using day_start,day_end,cursor_at,cursor_id,slice_size,picked_day;
    if coalesce(read_count,0)<slice_size then
        insert into public.workstation_program_days562 values(picked.day,picked.generation);
        delete from public.workstation_program_backfill564 where day=picked.day;
    else
        insert into public.workstation_program_backfill564 values(picked.day,picked.generation,cursor_at,cursor_id)
        on conflict(day) do update set generation=excluded.generation,last_at=excluded.last_at,last_id=excluded.last_id;
    end if;
    return picked.day;
end $$;

create or replace function public.trim_workstation_program_days562(p_days integer) returns void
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
    delete from public.workstation_program_backfill564 where day<cutoff;
    delete from public.workstation_program_daily562 where day<cutoff;
    delete from public.workstation_program_days562 where day<cutoff;
end $$;

insert into public.schema_migrations(version,name) values(564,'workstation_program_backfill');
reset role;
commit;
