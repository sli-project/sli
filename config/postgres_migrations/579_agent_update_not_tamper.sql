begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_agent_update_not_tamper579'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=577 and name='password_guess_loopback')
       or exists(select 1 from public.schema_migrations where version>=579) then
        raise exception 'agent_update_not_tamper579_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create table public.sli_agent_update_offers (
    agent_id uuid not null references public.sli_agents(id) on delete cascade,
    package_sha256 text not null references public.sli_agent_update_packages(sha256) on delete cascade,
    offered_at timestamptz not null default clock_timestamp(),
    reported_at timestamptz,
    installed boolean,
    primary key(agent_id,offered_at),
    check((reported_at is null)=(installed is null)),
    check(reported_at>=offered_at)
);
create unique index sli_agent_update_offers_pending579
    on public.sli_agent_update_offers(agent_id,package_sha256) where reported_at is null;
revoke all on public.sli_agent_update_offers from public;
grant select,insert on public.sli_agent_update_offers to adlog_user;
grant update(reported_at,installed) on public.sli_agent_update_offers to adlog_user;

create function public.read_t109_agent_update_stops579(s jsonb, p_stops timestamptz[])
returns table(stop_at timestamptz, installed boolean)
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

    -- Only the offer in effect at the stop can explain it. A failed offer or
    -- an offer whose report preceded the stop cannot defer the detection.
    return query select stop.at, offer.installed
    from unnest(p_stops) as stop(at)
    cross join lateral (
        select o.installed,o.reported_at from public.sli_agent_update_offers o
        where o.agent_id=agent and o.offered_at<=stop.at
        order by o.offered_at desc limit 1
    ) offer
    where offer.reported_at is null or (offer.installed and stop.at<=offer.reported_at);
end $$;
revoke all on function public.read_t109_agent_update_stops579(jsonb,timestamptz[]) from public;
grant execute on function public.read_t109_agent_update_stops579(jsonb,timestamptz[]) to adlog_semantic_worker;

insert into public.schema_migrations(version,name) values(579,'agent_update_not_tamper');
commit;
