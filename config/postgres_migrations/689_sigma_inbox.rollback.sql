begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_sigma_live433_worker'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=689 and name='sigma_inbox')
       or exists(select 1 from public.schema_migrations where version>689) then
        raise exception 'sigma_inbox689_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
create or replace function public.read_admitted_sigma_events(p_limit integer)
returns table(source_event_id bigint, occurred_at timestamptz, collected_at timestamptz,
    domain_id bigint, kind integer, channel text, provider text, record_id bigint,
    scope jsonb, sha256 text, representation_sha256 text, representation text)
language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    with batch as materialized (
        select h.event_id,h.time_created_utc,q.collected_at,h.domain_id,h.event_kind,h.method,h.event_record_id,
            origin.scope,h.source_sha256
        from public.sigma_live_inbox433 q join public.event_hot h
          on (h.time_created_utc,h.event_id)=(q.occurred_at,q.event_id)
        cross join lateral (select (h.method->'$origin')-'agent_id'-'log_source_id' as scope) origin
        where q.collected_at>=transaction_timestamp()-interval '24 hours'
          and public.short_ref_allowed337(origin.scope,h.event_id::text,encode(h.source_sha256,'hex'))
        order by q.event_id,q.occurred_at
        limit least(greatest(coalesce(p_limit,0),0),64)
    )
    select b.event_id,b.time_created_utc,b.collected_at,b.domain_id,b.event_kind,b.method->>'$channel',
        b.method->>'$provider',b.event_record_id,b.scope,encode(b.source_sha256,'hex'),
        encode(r.representation_sha256,'hex'),
        case when octet_length(r.representation::text)<=262144 then r.representation::text end
    from batch b left join public.event_source_representations_v2 r
        on r.event_id=b.event_id and r.normalized_hash=b.source_sha256
    order by b.event_id,b.time_created_utc
$$;
drop function public.read_admitted_sigma_events(integer,boolean);
alter table public.sigma_live_position433
    drop column scan_id, drop column scan_at, drop column tail_id, drop column tail_at;
reset role;
delete from public.schema_migrations where version=689 and name='sigma_inbox';
commit;
