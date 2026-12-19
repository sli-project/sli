begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_sigma_live433_worker'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=678 and name='t109_unseen_before_proof')
       or exists(select 1 from public.schema_migrations where version>=689) then
        raise exception 'sigma_inbox689_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Freeze the tail for one pass. Even under continuous ingestion the next pass
-- starts at the head, including late lower IDs and previously denied keys.
alter table public.sigma_live_position433
    add column scan_id bigint, add column scan_at timestamptz,
    add column tail_id bigint, add column tail_at timestamptz;

-- The worker already has SELECT on the inbox. For deferred rows expose only
-- those keys, never any hot fields or representation before admission.
create function public.read_admitted_sigma_events(p_limit integer,p_include_deferred boolean)
returns table(key_id bigint,key_at timestamptz,end_id bigint,end_at timestamptz,
    source_event_id bigint, occurred_at timestamptz, collected_at timestamptz,
    domain_id bigint, kind integer, channel text, provider text, record_id bigint,
    scope jsonb, sha256 text, representation_sha256 text, representation text)
language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    with bounds as materialized (
        select p.scan_id,p.scan_at,coalesce(p.tail_id,t.event_id) as end_id,
            coalesce(p.tail_at,t.occurred_at) as end_at
        from public.sigma_live_position433 p
        left join lateral (
            select event_id,occurred_at from public.sigma_live_inbox433
            where p.tail_id is null and collected_at>=transaction_timestamp()-interval '24 hours'
            order by event_id desc,occurred_at desc limit 1
        ) t on true where p.singleton
    ), keys as materialized (
        select q.*,b.end_id,b.end_at from bounds b
        cross join lateral (
            select event_id,occurred_at,collected_at from public.sigma_live_inbox433
            where (event_id,occurred_at)>(coalesce(b.scan_id,'-9223372036854775808'::bigint),
                                          coalesce(b.scan_at,'-infinity'::timestamptz))
              and (event_id,occurred_at)<=(b.end_id,b.end_at)
              and collected_at>=transaction_timestamp()-interval '24 hours'
            order by event_id,occurred_at limit least(greatest(coalesce(p_limit,0),0),64)
        ) q
    ), candidates as materialized (
        select h.*,q.collected_at,(h.method->'$origin')-'agent_id'-'log_source_id' as scope
        from keys q cross join lateral (
            select event_id,time_created_utc,domain_id,event_kind,method,event_record_id,source_sha256
            from public.event_hot
            where (time_created_utc,event_id)=(q.occurred_at,q.event_id)
            limit 1
        ) h
    ), admitted as materialized (
        select * from candidates c
        where public.short_ref_allowed337(c.scope,c.event_id::text,encode(c.source_sha256,'hex'))
    ), batch as materialized (
        select a.*,encode(r.representation_sha256,'hex') as digest,
            case when octet_length(r.representation::text)<=262144 then r.representation::text end as payload
        from admitted a cross join lateral (
            select representation_sha256,representation from public.event_source_representations_v2
            where event_id=a.event_id and normalized_hash=a.source_sha256 limit 1
        ) r
    )
    select q.event_id,q.occurred_at,q.end_id,q.end_at,
        b.event_id,b.time_created_utc,b.collected_at,b.domain_id,b.event_kind,b.method->>'$channel',
        b.method->>'$provider',b.event_record_id,b.scope,encode(b.source_sha256,'hex'),b.digest,b.payload
    from keys q left join batch b on (b.event_id,b.time_created_utc)=(q.event_id,q.occurred_at)
    where p_include_deferred or b.event_id is not null
    order by q.event_id,q.occurred_at
$$;
revoke all on function public.read_admitted_sigma_events(integer,boolean) from public,adlog_user,adlog_storage_worker;
grant execute on function public.read_admitted_sigma_events(integer,boolean) to adlog_semantic_worker;

create or replace function public.read_admitted_sigma_events(p_limit integer)
returns table(source_event_id bigint, occurred_at timestamptz, collected_at timestamptz,
    domain_id bigint, kind integer, channel text, provider text, record_id bigint,
    scope jsonb, sha256 text, representation_sha256 text, representation text)
language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    select source_event_id,occurred_at,collected_at,domain_id,kind,channel,provider,record_id,
           scope,sha256,representation_sha256,representation
    from public.read_admitted_sigma_events(p_limit,false) order by key_id,key_at
$$;
reset role;
insert into public.schema_migrations(version,name) values(689,'sigma_inbox');
commit;
