begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_agent_update_agent_clock581'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=580 and name='storage_v2_admission_renewal')
       or exists(select 1 from public.schema_migrations where version>=581) then
        raise exception 'agent_update_agent_clock581_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

alter table public.sli_agent_update_offers
    add column agent_offered_at timestamptz,
    add column agent_reported_at timestamptz;
grant update(agent_reported_at) on public.sli_agent_update_offers to adlog_user;

create function public.read_t109_agent_update_stops581(s jsonb, p_stops timestamptz[])
returns table(stop_at timestamptz, installed boolean, offered_at timestamptz, agent_offered_at timestamptz)
language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
declare agent uuid;
begin
    select a.id into agent
    from public.finding_evidence_source_bindings b
    join pg_catalog.pg_roles r on r.oid=b.principal_oid and r.rolname=b.principal_name
    join public.sli_agents a on a.id=b.agent_id or a.id::text=b.agent_key
    where r.rolname=session_user and b.installation_id=(s->>'installation_id')::uuid
      and b.plugin_id=s->>'plugin_id' and b.source_instance_id=s->>'source_instance_id'
      and b.source_generation=s->>'source_generation' and b.collection_scope_id=s->>'collection_scope_id'
      and (b.plugin_id='sli.windows.ad-dc' and b.storage_kind='core_event'
           or b.plugin_id='sli.workstations' and b.storage_kind='workstation_observation')
      and a.status='active';
    if not found then raise exception 't109_source_denied' using errcode='42501'; end if;

    -- Compare Windows event time only with timestamps from that agent.
    -- The server's offer time is returned for pending-offer expiry only.
    return query select stop.at, offer.installed, offer.offered_at, offer.agent_offered_at
    from unnest(p_stops) as stop(at)
    cross join lateral (
        select o.installed,o.offered_at,o.agent_offered_at,o.reported_at,o.agent_reported_at
        from public.sli_agent_update_offers o
        where o.agent_id=agent and o.agent_offered_at<=stop.at
        order by o.agent_offered_at desc,o.offered_at desc limit 1
    ) offer
    where offer.reported_at is null or (offer.installed and stop.at<=offer.agent_reported_at);
end $$;
revoke all on function public.read_t109_agent_update_stops581(jsonb,timestamptz[]) from public;
grant execute on function public.read_t109_agent_update_stops581(jsonb,timestamptz[]) to adlog_semantic_worker;

insert into public.schema_migrations(version,name) values(581,'agent_update_agent_clock');
commit;
