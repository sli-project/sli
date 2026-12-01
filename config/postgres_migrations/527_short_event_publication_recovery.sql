begin;
select pg_advisory_xact_lock(hashtext('sli_short_event_publication_recovery527'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=526 and name='password_threshold_windows')
       or exists(select 1 from public.schema_migrations where version>=527) then
        raise exception 'short_event_publication_recovery527_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));

-- On 523 the final AD/DC import transaction committed the inbox marker and
-- the collected 4624 together. Retention may since have removed the body.
-- Match every available native record *before* checking hot/ledger absence:
-- an identical representation on two servers cannot identify the publisher.
-- The native runner owns its pg_temp schema. Stage under the storage
-- owner and drop within this transaction so no other session sees the rows.
create unlogged table public.short_event_proven527 as
with imported as (
    select i.packet_id,n.ordinal,min(a.id) as id
    from public.sli_agent_packet_inbox i
    join public.sli_agent_receipts r on r.packet_id=i.packet_id and r.envelope=i.envelope
    cross join lateral jsonb_array_elements(i.event_rows) with ordinality n(doc,ordinal)
    join public.storage_v2_channel ch on ch.value='Security'
    join public.storage_v2_event_identity_allocations a on a.channel_id=ch.id
        and a.event_record_id=case when pg_input_is_valid(n.doc->>'record_id','bigint')
                                   then (n.doc->>'record_id')::bigint end
    join public.event_source_representations_v2 rep on rep.event_id=a.id and rep.normalized_hash=a.normalized_hash
        and rep.representation->>'xml'=n.doc->>'xml' and rep.representation->>'time_created'=n.doc->>'time_created'
    where r.module_id in ('sli.windows.ad-dc','sli.windows.ad-dc-history') and r.receipt->>'status'='committed'
      and i.module_disabled_at is null and i.event_rows is not null
      and i.imported_at>=(select applied_at from public.schema_migrations where version=523)
      and i.imported_at<(select applied_at from public.schema_migrations where version=524)
      and not exists(select 1 from public.sli_agent_packet_quarantine q where q.packet_id=i.packet_id)
      and n.doc->>'event_id'='4624' and n.doc->>'channel'='Security'
      and n.doc->>'provider_name'='Microsoft-Windows-Security-Auditing'
      and n.doc=i.packet->'records'->(n.ordinal::integer-1)->'payload'
    group by i.packet_id,n.ordinal having count(*)=1
), proven as (
    -- Attested cold facts retain their event ID even when the hot day is gone.
    select a.id,a.time_created_utc from public.event_cold_facts f
    join public.storage_v2_event_identity_allocations a on (a.id,a.time_created_utc)=(f.event_id,f.time_created_utc)
        and a.normalized_hash=f.source_sha256 and a.event_record_id=f.event_record_id
    where a.allocated_at<(select applied_at from public.schema_migrations where version=524)
    union all
    -- A daily count carries no record IDs. Require the completed native
    -- packet above AND a counted observation for its exact origin and time.
    select a.id,a.time_created_utc from imported p
    join public.sli_agent_packet_inbox i on i.packet_id=p.packet_id
    join public.storage_v2_event_identity_allocations a on a.id=p.id
    where exists(select 1 from public.event_cold_daily d
        where d.day=(a.time_created_utc at time zone 'UTC')::date and d.event_kind=4624
          and a.time_created_utc in (d.first_seen_utc,d.last_seen_utc)
          and d.method->>'$server_id'=a.server_id::text and d.method->>'$channel'='Security'
          and d.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
          and d.method#>>'{$origin,agent_id}'=i.envelope->>'agent_id'
          and d.method#>>'{$origin,source_instance_id}'=i.envelope->>'source_instance_id'
          and d.method#>>'{$origin,source_generation}'=i.envelope->>'generation')
)
select distinct p.* from proven p
where not exists(select 1 from public.event_hot h where (h.time_created_utc,h.event_id)=(p.time_created_utc,p.id))
  and not exists(select 1 from public.short_event_retirement524 r where r.event_ids @> p.id);

-- Existing active days can be written during discovery. Recheck under
-- the same writer fence as 524 before recording any retirement.
lock table only public.event_hot in share row exclusive mode;
with missing as materialized (
    select p.id,(p.time_created_utc at time zone 'UTC')::date as day from public.short_event_proven527 p
    where not exists(select 1 from public.event_hot h where (h.time_created_utc,h.event_id)=(p.time_created_utc,p.id))
      and not exists(select 1 from public.short_event_retirement524 r where r.event_ids @> p.id)
), generations as (
    insert into public.short_event_generation524(day,retired)
    select distinct day,true from missing returning generation,day
)
insert into public.short_event_retirement524(generation,event_ids)
select g.generation,range_agg(int8range(m.id,nullif(m.id,9223372036854775807)+1,'[)'))
from missing m join generations g using(day) group by g.generation,m.id>>12;

drop table public.short_event_proven527;
insert into public.schema_migrations(version,name) values(527,'short_event_publication_recovery');
reset role;
commit;
