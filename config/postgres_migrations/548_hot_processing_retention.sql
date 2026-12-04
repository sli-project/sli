begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_hot_processing_retention548'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=544 and name='sigma_process_live')
       or exists(select 1 from public.schema_migrations where version>=548) then
        raise exception 'hot_processing_retention548_preflight' using errcode='55000';
    end if;
end $$;

reset role;
grant select(evidence_event_id) on public.entity_states to adlog_storage_owner;
create index entity_states_retention548 on public.entity_states(evidence_event_id);
set local role adlog_storage_owner;

alter table public.sli_agent_packet_quarantine drop constraint sli_agent_packet_quarantine_reason_code_check;
alter table public.sli_agent_packet_quarantine add constraint sli_agent_packet_quarantine_reason_code_check
    check(reason_code in ('source_event_allocation_hash_mismatch','published_source_event_hash_mismatch',
                         'short_event_summary_conflict','short_event_attestation_failed','short_event_outside_hot_retention'));

-- The time indexes also provide a unique cursor across each expired range.
create index canonical_actions_retention548 on public.canonical_actions(occurred_at_utc,canonical_action_id);
create index normalized_events_retention548 on public.normalized_events(occurred_at_utc,normalized_event_id);
create index event_allocations_retention548 on public.storage_v2_event_identity_allocations(time_created_utc,id);
create index scenario_steps_action_retention548 on public.semantic_scenario_steps(canonical_action_id)
    where canonical_action_id is not null;
create index risk_contributions_action_retention548 on public.semantic_risk_contributions(canonical_action_id)
    where canonical_action_id is not null;
create index dispatch_events_retention548 on public.semantic_correlation_dispatch_jobs(normalized_event_id);
create index identity_replay_old_event_retention548 on public.entity_identity_semantic_replays_v2(old_normalized_event_id);
create index identity_replay_new_event_retention548 on public.entity_identity_semantic_replays_v2(new_normalized_event_id);
create index current_state_event_retention548 on public.entity_state_current(source_event_db_id);
create index finding_native_event_retention548 on public.finding_evidence_refs(native_id) where storage_kind='core_event';

create table if not exists public.hot_processing_watermark548 (
    singleton boolean primary key check (singleton),
    cutoff timestamptz not null
);
insert into public.hot_processing_watermark548 values(true,'-infinity') on conflict do nothing;

-- Admission holds a shared transaction lock until commit. Advancing the cutoff before
-- partition expiry drains concurrent admissions before any identities can go.
create or replace function public.guard_hot_processing_admission548(p_oldest timestamptz) returns void
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare v_cutoff timestamptz;
begin
    if p_oldest is null then return; end if;
    perform pg_advisory_xact_lock_shared(hashtext('sli_hot_processing_admission548'));
    select cutoff into strict v_cutoff from public.hot_processing_watermark548 where singleton;
    if p_oldest<v_cutoff then
        raise exception 'short_event_outside_hot_retention'
            using errcode='23514',constraint='short_event_outside_hot_retention';
    end if;
end $$;

create or replace function public.guard_hot_processing_allocations548() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    perform public.guard_hot_processing_admission548((select min(time_created_utc) from admitted));
    return null;
end $$;
create or replace trigger guard_hot_processing_allocations548 after insert on public.storage_v2_event_identity_allocations
    referencing new table as admitted for each statement execute function public.guard_hot_processing_allocations548();

-- The short-event writers call this before writing either hot or cold rows.
-- Retained identities remain verifiable by 524. Creation of a retired day
-- would allow a forgotten identity to contribute to the cold totals again.
do $patch$
declare
    definition text;
    anchor constant text:='    -- Fast path avoids a global DDL lock for normal, pre-created partitions.';
    guard constant text:='    perform public.guard_hot_processing_admission548(first_day::timestamp at time zone ''UTC'');'||chr(10);
begin
    select pg_get_functiondef('public.create_event_storage_partitions(date,date)'::regprocedure) into strict definition;
    if strpos(definition,guard||anchor)>0 then return; end if;
    if length(definition)-length(replace(definition,anchor,''))<>length(anchor) then
        raise exception 'hot_processing_retention548_partition_creation_shape' using errcode='55000';
    end if;
    execute replace(definition,anchor,guard||anchor);
end $patch$;

create function public.advance_hot_processing_retention548(p_cutoff timestamptz) returns void
language plpgsql security definer set search_path=pg_catalog,pg_temp set lock_timeout='500ms' as $$
begin
    if p_cutoff is null or not isfinite(p_cutoff) or p_cutoff>statement_timestamp() then
        raise exception 'hot_processing_retention548_cutoff_invalid' using errcode='22023';
    end if;
    if not exists(select 1 from public.hot_processing_watermark548 where singleton and cutoff<p_cutoff) then
        return;
    end if;
    perform pg_advisory_xact_lock(hashtext('sli_hot_processing_admission548'));
    update public.hot_processing_watermark548 set cutoff=p_cutoff where singleton and cutoff<p_cutoff;
end $$;

create function public.hot_processing_action_referenced548(p_action uuid) returns boolean
language sql stable set search_path=pg_catalog,pg_temp as $$
    select exists(select 1 from public.canonical_action_state_evidence x where x.canonical_action_id=p_action)
        or exists(select 1 from public.semantic_scenario_steps x where x.canonical_action_id=p_action)
        or exists(select 1 from public.semantic_risk_contributions x where x.canonical_action_id=p_action)
        or exists(select 1 from public.semantic_risk_evaluation_jobs x where x.canonical_action_id=p_action)
$$;

create function public.prune_hot_processing548(p_stage text,p_cutoff timestamptz,p_limit integer,
    p_after_time timestamptz,p_after_uuid uuid,p_after_id bigint)
returns table(scanned integer,deleted bigint,kept bigint,busy integer,
    next_time timestamptz,next_uuid uuid,next_id bigint,representations_deleted bigint,representations_kept bigint)
language plpgsql security definer set search_path=pg_catalog,pg_temp set lock_timeout='500ms' as $$
declare
    v_rows tid[];
    v_locked integer;
begin
    if p_cutoff is null or not isfinite(p_cutoff)
       or p_cutoff>(select cutoff from public.hot_processing_watermark548 where singleton)
       or p_limit is null or p_limit not between 2 and 10000
       or p_after_time is null or p_after_uuid is null or p_after_id is null then
        raise exception 'hot_processing_retention548_batch_invalid' using errcode='22023';
    end if;
    next_uuid:=p_after_uuid;
    next_id:=p_after_id;
    representations_deleted:=0;
    representations_kept:=0;
    -- Read reference rows in a fresh snapshot after acquiring the parent row
    -- locks. FK inserts that still hold key-share locks make the row busy.
    case p_stage
    when 'canonical_action_evidence' then
        with page as materialized (
            select a.occurred_at_utc,a.canonical_action_id,e.evidence_order,e.ctid as tid
            from public.canonical_actions a
            cross join lateral (
                select e.evidence_order,e.ctid
                from public.canonical_action_evidence e where e.canonical_action_id=a.canonical_action_id
                order by e.evidence_order
            ) e
            where a.occurred_at_utc<p_cutoff
                and (a.occurred_at_utc,a.canonical_action_id)>=(p_after_time,p_after_uuid)
                and (a.occurred_at_utc,a.canonical_action_id,e.evidence_order)>(p_after_time,p_after_uuid,p_after_id)
            order by a.occurred_at_utc,a.canonical_action_id,e.evidence_order limit p_limit
        ), locked as materialized (
            select e.ctid as tid from page p
            join public.canonical_action_evidence e on e.ctid=p.tid
            join public.canonical_actions a on a.canonical_action_id=p.canonical_action_id
            for update of a,e skip locked
        )
        select (select count(*) from page),p.occurred_at_utc,p.canonical_action_id,p.evidence_order,array(select tid from locked)
        into scanned,next_time,next_uuid,next_id,v_rows
        from (select 1) one left join lateral (
            select * from page order by occurred_at_utc desc,canonical_action_id desc,evidence_order desc limit 1
        ) p on true;
        delete from public.canonical_action_evidence e
        where e.ctid=any(v_rows)
            and not public.hot_processing_action_referenced548(e.canonical_action_id)
            and exists(select 1 from public.normalized_events n where n.normalized_event_id=e.normalized_event_id
                and n.occurred_at_utc<p_cutoff);
    when 'canonical_actions' then
        with page as materialized (
            select a.occurred_at_utc,a.canonical_action_id,a.ctid as tid
            from public.canonical_actions a where a.occurred_at_utc<p_cutoff
                and (a.occurred_at_utc,a.canonical_action_id)>(p_after_time,p_after_uuid)
            order by a.occurred_at_utc,a.canonical_action_id limit p_limit
        ), locked as materialized (
            select a.ctid as tid from page p join public.canonical_actions a on a.ctid=p.tid for update of a skip locked
        )
        select (select count(*) from page),p.occurred_at_utc,p.canonical_action_id,array(select tid from locked)
        into scanned,next_time,next_uuid,v_rows
        from (select 1) one left join lateral (
            select * from page order by occurred_at_utc desc,canonical_action_id desc limit 1
        ) p on true;
        delete from public.canonical_actions a where a.ctid=any(v_rows)
            and not public.hot_processing_action_referenced548(a.canonical_action_id)
            and not exists(select 1 from public.canonical_action_evidence e where e.canonical_action_id=a.canonical_action_id);
    when 'normalized_events' then
        with page as materialized (
            select n.occurred_at_utc,n.normalized_event_id,n.ctid as tid
            from public.normalized_events n where n.occurred_at_utc<p_cutoff
                and (n.occurred_at_utc,n.normalized_event_id)>(p_after_time,p_after_uuid)
            order by n.occurred_at_utc,n.normalized_event_id limit p_limit
        ), locked as materialized (
            select n.ctid as tid from page p join public.normalized_events n on n.ctid=p.tid for update of n skip locked
        )
        select (select count(*) from page),p.occurred_at_utc,p.normalized_event_id,array(select tid from locked)
        into scanned,next_time,next_uuid,v_rows
        from (select 1) one left join lateral (
            select * from page order by occurred_at_utc desc,normalized_event_id desc limit 1
        ) p on true;
        delete from public.normalized_events n where n.ctid=any(v_rows)
            and not exists(select 1 from public.canonical_action_evidence e where e.normalized_event_id=n.normalized_event_id)
            and not exists(select 1 from public.entity_identity_semantic_replays_v2 x where x.old_normalized_event_id=n.normalized_event_id)
            and not exists(select 1 from public.entity_identity_semantic_replays_v2 x where x.new_normalized_event_id=n.normalized_event_id)
            and not exists(select 1 from public.semantic_correlation_candidate_evidence x where x.normalized_event_id=n.normalized_event_id)
            and not exists(select 1 from public.semantic_correlation_dispatch_jobs x where x.normalized_event_id=n.normalized_event_id)
            and not exists(select 1 from public.semantic_scenario_evidence x where x.normalized_event_id=n.normalized_event_id)
            and not exists(select 1 from public.semantic_processing_outbox x where x.source_event_id=n.source_event_id
                and (x.status='leased' or (x.status in ('queued','failed') and x.attempt_count<x.max_attempts)));
    when 'storage_v2_event_identity_allocations' then
        -- The representation and its allocation commit together. Each pair
        -- consumes two slots under the transaction's row limit.
        with page as materialized (
            select a.time_created_utc,a.id,a.ctid as tid
            from public.storage_v2_event_identity_allocations a where a.time_created_utc<p_cutoff
                and (a.time_created_utc,a.id)>(p_after_time,p_after_id)
            order by a.time_created_utc,a.id limit greatest(1,p_limit/2)
        ), locked as materialized (
            select a.ctid as tid from page p
            join public.storage_v2_event_identity_allocations a on a.ctid=p.tid for update of a skip locked
        )
        select (select count(*) from page),p.time_created_utc,p.id,array(select tid from locked)
        into scanned,next_time,next_id,v_rows
        from (select 1) one left join lateral (
            select * from page order by time_created_utc desc,id desc limit 1
        ) p on true;
        v_locked:=cardinality(v_rows);
        with checked as materialized (
            select a.ctid as tid,a.id,
                exists(select 1 from public.entity_state_current x where x.source_event_db_id=a.id)
                or exists(select 1 from public.entity_states x where x.evidence_event_id=a.id)
                or exists(select 1 from public.dc_catalog_event_origins401 x where x.event_id=a.id)
                or exists(select 1 from public.finding_event_copies337 x where x.event_id=a.id)
                or exists(select 1 from public.finding_evidence x where x.event_id=a.id)
                or exists(select 1 from public.finding_evidence_refs x where x.storage_kind='core_event' and x.native_id=a.id::text)
                or exists(select 1 from public.normalized_events x where x.source_event_id=a.id)
                or exists(select 1 from public.entity_state_projection_jobs x where x.source_event_db_id=a.id
                    and x.status in ('queued','running','failed'))
                or exists(select 1 from public.semantic_processing_outbox x where x.source_event_id=a.id
                    and (x.status='leased' or (x.status in ('queued','failed') and x.attempt_count<x.max_attempts))) as retained
            from public.storage_v2_event_identity_allocations a
            where a.ctid=any(v_rows)
        ), eligible as materialized (
            select * from checked where not retained
        ), representations as materialized (
            select r.event_id,r.ctid as tid from eligible a join public.event_source_representations_v2 r on r.event_id=a.id
            for update of r skip locked
        ), removed_representations as (
            delete from public.event_source_representations_v2 r using representations x where r.ctid=x.tid
            returning r.event_id
        ), removed_allocations as (
            delete from public.storage_v2_event_identity_allocations a using eligible x
            where a.ctid=x.tid and (
                exists(select 1 from removed_representations r where r.event_id=x.id)
                or not exists(select 1 from public.event_source_representations_v2 r where r.event_id=x.id))
            returning a.id
        )
        select (select count(*) from removed_allocations),(select count(*) from removed_representations),
            (select count(*) from eligible),
            (select count(*) from checked a where a.retained and
                exists(select 1 from public.event_source_representations_v2 r where r.event_id=a.id))
        into deleted,representations_deleted,busy,representations_kept;
        kept:=v_locked-busy;
        busy:=scanned-v_locked+busy-deleted;
        return next;
        return;
    else
        raise exception 'hot_processing_retention548_stage_invalid' using errcode='22023';
    end case;
    get diagnostics deleted=row_count;
    v_locked:=cardinality(v_rows);
    kept:=v_locked-deleted;
    busy:=scanned-v_locked;
    return next;
end $$;

revoke all on function public.guard_hot_processing_admission548(timestamptz),
    public.guard_hot_processing_allocations548(),public.hot_processing_action_referenced548(uuid),
    public.advance_hot_processing_retention548(timestamptz),
    public.prune_hot_processing548(text,timestamptz,integer,timestamptz,uuid,bigint) from public;
grant execute on function public.advance_hot_processing_retention548(timestamptz),
    public.prune_hot_processing548(text,timestamptz,integer,timestamptz,uuid,bigint) to adlog_storage_lifecycle_delete;
insert into public.schema_migrations(version,name) values(548,'hot_processing_retention');
reset role;
commit;
