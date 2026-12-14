begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_sigma608'));
select pg_advisory_xact_lock(hashtext('sli_sigma_live433_worker'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=607 and name='agent_dc_gap')
       or not exists(select 1 from public.schema_migrations where version=544 and name='sigma_process_live')
       or exists(select 1 from public.schema_migrations where version>=608) then
        raise exception 'workstation_sigma608_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- One explicit, revocable, time-limited consent. This does not modify Windows
-- audit settings or the workstation's own event selection.
create table public.sli_workstation_sigma608 (
    agent_id uuid primary key references public.sli_agents(id) on delete cascade,
    source_id uuid not null, server_id bigint not null, domain_id bigint not null,
    revision bigint not null check(revision>0),
    binding_sha256 text not null check(binding_sha256 ~ '^[0-9a-f]{64}$'),
    enabled boolean not null, generation bigint not null check(generation>0),
    challenge uuid not null, changed_at timestamptz not null,
    observed bigint not null default 0, image bigint not null default 0,
    unavailable bigint not null default 0, too_long bigint not null default 0,
    evaluated bigint not null default 0, matches bigint not null default 0,
    last_observed timestamptz
);
revoke all on public.sli_workstation_sigma608 from public,adlog_semantic_worker,adlog_storage_worker;
grant select,insert,update on public.sli_workstation_sigma608 to adlog_user;

-- No payload, command or FK to the inbox. Retention can erase a packet at
-- any time. Expired pointers are consumed as unevaluable observations.
create table public.workstation_sigma_queue608 (
    event_id bigint primary key, occurred_at timestamptz not null, collected_at timestamptz not null,
    packet_id uuid not null, ordinal integer not null check(ordinal between 0 and 127),
    agent_id uuid not null, challenge uuid not null, field_digest bytea not null check(octet_length(field_digest)=32)
);
create index workstation_sigma_queue_expiry608 on public.workstation_sigma_queue608(collected_at,event_id);
create index workstation_sigma_queue_agent608 on public.workstation_sigma_queue608(agent_id);
revoke all on public.workstation_sigma_queue608 from public,adlog_user,adlog_semantic_worker,adlog_storage_worker;

-- Invalidate the previous bounded page even if the worker is stopped.
create function public.clear_workstation_sigma608() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    delete from public.workstation_sigma_queue608 where agent_id=old.agent_id;
    return null;
end $$;
revoke all on function public.clear_workstation_sigma608() from public;
create trigger clear_workstation_sigma608 after delete or update of challenge on public.sli_workstation_sigma608
    for each row execute function public.clear_workstation_sigma608();

create function public.workstation_sigma_rules608() returns integer
language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    select count(*)::integer from public.sigma_live_rules433 r
    where r.enabled and r.rule_id in ('ffa6861c-4461-4f59-8a41-578c39f3f23e','89ca78fd-b37c-4310-b3d3-81a023f83936')
      and exists(select 1 from public.plugin_installations_v1 where plugin_id='sli.sigma'
          and package_lifecycle='registered' and desired_activation='enabled_manual' and component_runtime='running')
$$;
revoke all on function public.workstation_sigma_rules608() from public;
grant execute on function public.workstation_sigma_rules608() to adlog_user;

create function public.workstation_sigma_active608(s public.sli_workstation_sigma608) returns boolean
language sql stable set search_path=pg_catalog,pg_temp as $$
    select s.enabled and s.changed_at between statement_timestamp()-interval '24 hours' and statement_timestamp()
        and exists(select 1 from public.sli_agents a
            cross join lateral public.workstation_journal_scope412(a.id,s.source_id::text,null) g
            where a.id=s.agent_id and a.status='active' and a.machine_role='workstation'
              and a.policy_revision=s.revision and a.applied_policy_revision=s.revision
              and a.applied_collection_state='active' and a.collection_policy->>'state'='active'
              and a.rights_probe->>'windows_product_type'='WinNT'
              and a.rights_probe->'workstation_sigma_4688_v1'='true'::jsonb
              and not exists(select 1 from jsonb_array_elements(a.assigned_modules) m
                where m->>'module_id' in ('sli.windows.ad-dc','sli.windows.ad-dc-history') and m->'enabled'='true'::jsonb)
              and g.domain_id=s.domain_id and g.server_id=s.server_id
              and g.config->'allow_event_ids' @> '[4688]'::jsonb
              and coalesce(g.config#>>'{families,processes}','true')='true'
              and not coalesce(g.config->'deny_event_ids' @> '[4688]'::jsonb,false)
              and not coalesce(g.config#>'{family_filters,processes,deny_event_ids}' @> '[4688]'::jsonb,false)
              and (jsonb_typeof(g.config#>'{family_filters,processes,allow_event_ids}') is distinct from 'array'
                   or g.config#>'{family_filters,processes,allow_event_ids}' @> '[4688]'::jsonb))
$$;
revoke all on function public.workstation_sigma_active608(public.sli_workstation_sigma608) from public;

-- Called in the import transaction, after write_workstation_journal412.
-- Never enqueue an old grant under a new one, including after re-registration.
create function public.enqueue_workstation_sigma608(p_packet uuid,p_rows jsonb,p_binding text) returns void
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare s public.sli_workstation_sigma608%rowtype; batch jsonb; received timestamptz;
    event_count integer; image_count integer; enqueued integer:=0;
begin
    if jsonb_typeof(p_rows)<>'array' or jsonb_array_length(p_rows)>128 then return; end if;
    select w.* into s from public.sli_workstation_sigma608 w
    join public.sli_agent_receipts r on r.agent_id=w.agent_id and r.module_id='sli.workstations'
    join public.sli_agent_packet_inbox i on i.packet_id=r.packet_id and i.envelope=r.envelope
    where i.packet_id=p_packet and r.receipt->>'status'='committed'
      and i.imported_at is null and i.module_disabled_at is null and i.collection_channel='Security'
      and i.envelope->>'source_instance_id'=w.source_id::text
      and i.packet#>>'{context,workstations,sigma_4688,challenge}'=w.challenge::text
      and w.binding_sha256=p_binding and public.workstation_sigma_active608(w)
    for update of w;
    if not found then return; end if;
    select packet#>'{context,workstations,sigma_4688}',received_at into batch,received
        from public.sli_agent_packet_inbox where packet_id=p_packet;
    with verified as materialized (
        select distinct h.event_id,h.time_created_utc,h.event_record_id,h.fields->>'NewProcessName' as image,
            (j.v#>>'{method,$packet_ordinal}')::integer as ordinal
        from jsonb_array_elements(p_rows) j(v)
        join public.event_hot h on (h.time_created_utc,h.event_id)=
            ((j.v->>'time_created_utc')::timestamptz,(j.v->>'event_id')::bigint)
        cross join lateral public.workstation_journal_proof412(p_packet,(j.v#>>'{method,$packet_ordinal}')::integer,
            h.event_id,h.time_created_utc,4688,h.domain_id,h.computer,h.method) proof
        where j.v#>>'{method,$packet_id}'=p_packet::text and j.v->>'event_kind'='4688'
          and h.event_kind=4688 and h.source_sha256 is null and h.domain_id=s.domain_id
          and h.method->>'$channel'='Security' and h.method->>'$provider'='Microsoft-Windows-Security-Auditing'
          and h.method->'$origin'=proof.origin and h.event_record_id=proof.record_id
          and proof.origin->>'plugin_id'='sli.workstations' and proof.origin->>'agent_id'=s.agent_id::text
          and proof.origin->>'source_instance_id'=s.source_id::text
          and h.time_created_utc between s.changed_at and least(s.changed_at+interval '24 hours',received+interval '5 minutes')
    ), added as (
        insert into public.workstation_sigma_queue608(event_id,occurred_at,collected_at,packet_id,ordinal,agent_id,challenge,field_digest)
        select h.event_id,h.time_created_utc,received,p_packet,h.ordinal,s.agent_id,s.challenge,
            sha256(convert_to((batch->'commands'->(h.event_record_id::text))::text,'UTF8'))
        from verified h
        where public.workstation_sigma_rules608()>0 and received>=s.changed_at
          and received>=statement_timestamp()-interval '24 hours'
          and batch->'commands' ? (h.event_record_id::text)
        order by h.ordinal limit greatest(0,least(16,4096-(s.observed-s.evaluated-s.unavailable)))
        on conflict do nothing returning event_id
    )
    select count(*),count(nullif(nullif(btrim(v.image),''),'-')),(select count(*) from added)
        into event_count,image_count,enqueued from verified v;
    if event_count=0 then return; end if;
    update public.sli_workstation_sigma608 set observed=observed+event_count,image=image+image_count,
        unavailable=unavailable+event_count-enqueued,too_long=too_long+least(event_count-enqueued,(batch->>'too_long')::integer),
        last_observed=received where agent_id=s.agent_id;
end $$;
revoke all on function public.enqueue_workstation_sigma608(uuid,jsonb,text) from public;
grant execute on function public.enqueue_workstation_sigma608(uuid,jsonb,text) to adlog_user;

-- Re-prove packet/ordinal/receipt/record/source/time/provider and representation
-- at consumption. No workstation can acquire a DC evidence binding or digest.
create function public.read_workstation_sigma608()
returns table(source_event_id bigint,occurred_at timestamptz,collected_at timestamptz,agent_id uuid,challenge uuid,
    domain_id bigint,kind integer,channel text,provider text,record_id bigint,scope jsonb,
    representation_sha256 text,representation text,command_value jsonb)
language sql security definer set search_path=pg_catalog,pg_temp as $$
    with claimed as materialized (
        delete from public.workstation_sigma_queue608 q where q.event_id in (
            select a.event_id from public.workstation_sigma_queue608 a order by a.collected_at,a.event_id limit 64
        ) returning q.*
    ), eligible as materialized (
        select q.event_id,h.domain_id,h.event_kind,h.method,h.event_record_id,proof.origin,
               r.representation_sha256,r.representation,f.value
        from claimed q
        join public.sli_workstation_sigma608 s on s.agent_id=q.agent_id and s.challenge=q.challenge
        join public.sli_agent_packet_inbox i on i.packet_id=q.packet_id and i.imported_at is not null
            and i.received_at=q.collected_at and i.packet#>>'{context,workstations,sigma_4688,challenge}'=q.challenge::text
        join public.event_hot h on h.event_id=q.event_id and h.time_created_utc=q.occurred_at
        join public.event_source_representations_v2 r on r.event_id=q.event_id
        cross join lateral public.workstation_journal_proof412(q.packet_id,q.ordinal,q.event_id,
            q.occurred_at,4688,h.domain_id,h.computer,h.method) proof
        cross join lateral (select i.packet#>'{context,workstations,sigma_4688,commands}'->(h.event_record_id::text) as value) f
        where q.collected_at>=statement_timestamp()-interval '24 hours'
          and public.workstation_sigma_rules608()>0 and public.workstation_sigma_active608(s)
          and h.event_kind=4688 and h.source_sha256 is null and h.domain_id=s.domain_id
          and h.method->>'$channel'='Security' and h.method->>'$provider'='Microsoft-Windows-Security-Auditing'
          and h.method->'$origin'=proof.origin and h.event_record_id=proof.record_id
          and proof.origin->>'agent_id'=s.agent_id::text and proof.origin->>'source_instance_id'=s.source_id::text
          and proof.origin->>'plugin_id'='sli.workstations' and r.representation=i.event_rows->q.ordinal
          and octet_length(r.representation::text)<=262144
          and sha256(convert_to(f.value::text,'UTF8'))=q.field_digest
          and (f.value='true'::jsonb or jsonb_typeof(f.value)='string' and octet_length(f.value#>>'{}') between 1 and 1024)
        order by s.agent_id for update of s
    )
    select q.event_id,q.occurred_at,q.collected_at,q.agent_id,q.challenge,
           e.domain_id,e.event_kind,e.method->>'$channel',e.method->>'$provider',e.event_record_id,
           e.origin-'log_source_id'-'agent_id',encode(e.representation_sha256,'hex'),e.representation::text,e.value
    from claimed q left join eligible e on e.event_id=q.event_id order by q.event_id
$$;
revoke all on function public.read_workstation_sigma608() from public,adlog_user,adlog_storage_worker;
grant execute on function public.read_workstation_sigma608() to adlog_semantic_worker;

create function public.complete_workstation_sigma608(p_agent uuid,p_challenge uuid,p_evaluated integer,p_matches integer,p_rejected integer)
returns void language sql security definer set search_path=pg_catalog,pg_temp as $$
    update public.sli_workstation_sigma608 set evaluated=evaluated+p_evaluated,matches=matches+p_matches,
        unavailable=unavailable+p_rejected
    where agent_id=p_agent and challenge=p_challenge and p_evaluated between 0 and 64
        and p_rejected between 0 and 64 and p_matches between 0 and p_evaluated*2
        and evaluated+unavailable+p_evaluated+p_rejected<=observed
$$;
revoke all on function public.complete_workstation_sigma608(uuid,uuid,integer,integer,integer) from public;
grant execute on function public.complete_workstation_sigma608(uuid,uuid,integer,integer,integer) to adlog_semantic_worker;

reset role;
insert into public.schema_migrations(version,name) values(608,'workstation_sigma');
commit;
