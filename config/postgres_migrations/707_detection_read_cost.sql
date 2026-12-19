begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_detection_read_cost707'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=700 and name='t109_source_scan')
       or exists(select 1 from public.schema_migrations where version>=707) then
        raise exception 'detection_read_cost707_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Discovery runs several times a minute. Known sources must not read event partitions.
do $patch$
declare
    body text := pg_get_functiondef('public.short_detection_sources337()'::regprocedure);
    old_part text;
begin
    old_part := $sql$from (select distinct partition_oid,origin,channel from public.detection_source_catalog451) c
    join pg_inherits i$sql$;
    if array_length(string_to_array(body,old_part),1)<>2 then
        raise exception 'detection_read_cost707_sources_shape';
    end if;
    body := replace(body,old_part,$sql$from (
        -- Known sources need no evidence. Decide that first: the witness reads partitions.
        with unknown707 as materialized (
            select distinct partition_oid,origin,channel from public.detection_source_catalog451 c
            where not exists(select 1 from public.finding_evidence_source_bindings b
                where b.principal_oid=login and b.installation_id::text=c.origin->>'installation_id'
                  and b.plugin_id='sli.windows.ad-dc' and b.source_instance_id=c.origin->>'source_instance_id'
                  and b.source_generation=c.origin->>'source_generation' and b.collection_scope_id='' and b.storage_kind='core_event')
        ) select * from unknown707) c
    join pg_inherits i$sql$);
    execute body;
end $patch$;

create table public.t109_read_position707(
    scope_json jsonb primary key,
    after_event_id bigint not null check(after_event_id>=0),
    full_read_at timestamptz not null
);
revoke all on public.t109_read_position707 from public;
do $patch$
declare
    body text := pg_get_functiondef('public.short_t109_events337(jsonb,timestamptz,timestamptz)'::regprocedure);
    old_part text;
begin
    old_part := $sql$begin
    perform public.password_v2_source_binding(s);$sql$;
    if array_length(string_to_array(body,old_part),1)<>2 then
        raise exception 'detection_read_cost707_reader_shape';
    end if;
    body := replace(body,old_part,$sql$declare
    after707 bigint;
begin
    perform public.password_v2_source_binding(s);
    select p.after_event_id into after707 from public.t109_read_position707 p
    where p.scope_json=s and p.full_read_at>statement_timestamp()-interval '1 hour';
    after707 := coalesce(after707,0);$sql$);
    old_part := $sql$from public.event_hot h
    where (h.method#>>'{$origin,source_instance_id}')=(s->>'source_instance_id') and$sql$;
    if array_length(string_to_array(body,old_part),1)<>3 then
        raise exception 'detection_read_cost707_reader_shape';
    end if;
    body := overlay(body placing $sql$from public.event_hot h
    where h.event_id>after707 and (h.method#>>'{$origin,source_instance_id}')=(s->>'source_instance_id') and$sql$ from strpos(body,old_part) for length(old_part));
    execute body;
end $patch$;
alter function public.short_t109_events337(jsonb,timestamptz,timestamptz) set plan_cache_mode='force_custom_plan';

-- The position is taken before the read, less a margin for imports that commit late.
-- A complete read every hour picks up anything older that became admissible since.
create or replace function public.read_t109_native(s jsonb,p_start timestamptz default null,p_end timestamptz default null)
returns table(native_id text,event_id integer,occurred_at_utc timestamptz,sha256 text,source_xml text,collection_scope_id text,document jsonb)
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare
    head bigint;
begin
    if p_start is null then
        select max(h.event_id) into head from public.event_hot h;
    end if;
    return query select * from public.short_t109_events337(s,p_start,p_end);
    if p_start is null then
        insert into public.t109_read_position707 as p(scope_json,after_event_id,full_read_at)
        values(s,greatest(coalesce(head,0)-200000,0),statement_timestamp())
        on conflict(scope_json) do update set after_event_id=excluded.after_event_id,
            full_read_at=case when p.full_read_at>statement_timestamp()-interval '1 hour'
                then p.full_read_at else excluded.full_read_at end;
    end if;
end $$;

reset role;
insert into public.schema_migrations(version,name) values(707,'detection_read_cost');
commit;
