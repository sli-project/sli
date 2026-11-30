begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_threshold418'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=517 and name='password_threshold_catchup')
       or exists(select 1 from public.schema_migrations where version>=519) then
        raise exception 'password_threshold_live519_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create index event_hot_password_cursor519 on public.event_hot
    ((method#>>'{$origin,source_instance_id}'),event_id)
    where source_sha256 is not null and method->>'$channel'='Security' and event_kind in (4624,4625,4776);

create index semantic_risk_fresh519 on public.semantic_risk_evaluation_jobs(created_at)
    where evaluation_mode='enabled' and evaluation_status in ('queued','failed','leased');

create table public.password_threshold_live_checkpoints519 (
    scope_key text not null,
    rule_id text not null,
    cursor_id bigint not null check(cursor_id>0),
    primary key(scope_key,rule_id)
);
revoke all on public.password_threshold_live_checkpoints519 from public;

alter table public.semantic_identity_attack_episodes_v301 add column password_live519 jsonb;

create function public.password_threshold_pass519(s jsonb,r text,t timestamptz,p_live boolean)
returns table(cursor_id bigint,end_id bigint,first_at timestamptz,last_at timestamptz)
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare scope_key519 text:=public.password_threshold_scope418(s,r);
    b public.finding_evidence_source_bindings:=public.password_v2_source_binding(s);
    lane_cursor bigint;
    trusted_domain bigint;
    floor_at timestamptz;
begin
    if r='qw.password-brute-force' then
        trusted_domain:=public.password_threshold_domain420(s);
        if trusted_domain is null then
            raise exception 'password_threshold_collection_domain_unknown' using errcode='55000';
        end if;
        perform pg_advisory_xact_lock(hashtextextended('password-domain:'||trusted_domain,0));
    end if;
    perform pg_advisory_xact_lock(hashtextextended('password-threshold:'||scope_key519||r,0));
    select coalesce((select (e.password_state418->>'cursor')::bigint
        from public.semantic_identity_attack_episodes_v301 e
        where e.scope_key=scope_key519 and e.rule_id=r and e.entity_key=repeat('0',64) and e.episode_key=repeat('0',64)),0)
        into cursor_id;
    lane_cursor:=cursor_id;
    if p_live then
        select greatest(lane_cursor,c.cursor_id) into lane_cursor
        from public.password_threshold_live_checkpoints519 c where c.scope_key=scope_key519 and c.rule_id=r;
        lane_cursor:=coalesce(lane_cursor,cursor_id);
    end if;
    floor_at:=case when p_live then t-interval '5 minutes'
                   when cursor_id=0 then t-interval '10 minutes' else '-infinity'::timestamptz end;
    if p_live then
        -- Use the source/time index. An ID-ordered scan can traverse the
        -- entire same-day backlog before encountering the first recent row.
        with recent as materialized (
            select h.event_id,h.time_created_utc,h.domain_id,h.method
            from public.event_hot h
            where h.method#>>'{$origin,source_instance_id}'=s->>'source_instance_id'
              and h.source_sha256 is not null and h.method->>'$channel'='Security'
              and h.event_kind in (4624,4625,4776) and h.time_created_utc between floor_at and t
        )
        select coalesce(max(selected.id),lane_cursor),min(selected.at),max(selected.at) into end_id,first_at,last_at
        from (
            select h.event_id as id,h.time_created_utc as at
            from recent h
            where h.event_id>lane_cursor and (h.method->'$origin')-'agent_id'-'log_source_id'=s
              and h.method#>>'{$origin,agent_id}'=b.agent_id::text and h.method#>>'{$origin,log_source_id}'=b.log_source_id::text
              and (r<>'qw.password-brute-force' or h.domain_id=trusted_domain)
            order by h.event_id limit 8192
        ) selected;
        return next;
        return;
    end if;
    select coalesce(max(selected.id),lane_cursor),min(selected.at),max(selected.at) into end_id,first_at,last_at
    from (
        select h.event_id as id,h.time_created_utc as at
        from public.event_hot h
        where h.method#>>'{$origin,source_instance_id}'=s->>'source_instance_id'
          and (h.method->'$origin')-'agent_id'-'log_source_id'=s and h.source_sha256 is not null
          and h.method#>>'{$origin,agent_id}'=b.agent_id::text and h.method#>>'{$origin,log_source_id}'=b.log_source_id::text
          and h.method->>'$channel'='Security' and h.event_kind in (4624,4625,4776)
          and h.event_id>lane_cursor and h.time_created_utc between floor_at and t
        order by h.event_id limit 8192
    ) selected;
    return next;
end $$;

-- Live findings use the existing episode linkage while the history checkpoint
-- and cumulative episode state still belong to the chronological pass.
create function public.password_threshold_episodes519(s jsonb,r text,p_live boolean,p_episodes jsonb)
returns table(ordinal integer,episode_key text)
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare scope_key519 text:=public.password_threshold_scope418(s,r);
    episode_scope text:=scope_key519;
    trusted_domain bigint;
    item jsonb;
    proposed text;
    entity text;
    first_at timestamptz;
    last_failure timestamptz;
    quiet interval;
begin
    if jsonb_typeof(p_episodes) is distinct from 'array' or jsonb_array_length(p_episodes)>64 then
        raise exception 'password_threshold_episode_invalid' using errcode='22023';
    end if;
    if r='qw.password-brute-force' then
        trusted_domain:=public.password_threshold_domain420(s);
        if trusted_domain is null then
            raise exception 'password_threshold_collection_domain_unknown' using errcode='55000';
        end if;
        episode_scope:='password-domain:'||trusted_domain;
        perform pg_advisory_xact_lock(hashtextextended(episode_scope,0));
    end if;
    perform pg_advisory_xact_lock(hashtextextended('password-threshold:'||scope_key519||r,0));
    ordinal:=0;
    for item in select value from jsonb_array_elements(p_episodes) loop
        entity:=item->>'entity_key';
        proposed:=item->>'episode_key';
        first_at:=(item#>>'{facts,first}')::timestamptz;
        last_failure:=(item#>>'{facts,last_failure}')::timestamptz;
        quiet:=make_interval(secs=>2*(item#>>'{policy,window_seconds}')::integer);
        if coalesce(entity,'') !~ '^[a-f0-9]{64}$' or coalesce(proposed,'') !~ '^[a-f0-9]{64}$'
           or entity=repeat('0',64) or proposed=repeat('0',64)
           or first_at is null or last_failure is null or first_at>last_failure or quiet is null
           or quiet not between interval '2 seconds' and interval '1200 seconds'
           or (r='qw.password-brute-force' and item#>>'{facts,domain_id}' is distinct from trusted_domain::text) then
            raise exception 'password_threshold_episode_invalid' using errcode='22023';
        end if;
        select e.episode_key into episode_key from public.semantic_identity_attack_episodes_v301 e
        left join public.findings f on f.id=e.password_finding418
        where e.scope_key=episode_scope and e.rule_id=r and e.entity_key=entity
          and (e.episode_key=proposed or e.password_live519 is not null
            and (f.status is null or f.status not in ('closed','false_positive') or last_failure<=coalesce(f.closed_at::timestamptz,e.last_at))
            and (r='qw.password-brute-force'
                 or (e.password_live519->>'first')::timestamptz<last_failure+quiet
                    and (e.password_live519->>'last_failure')::timestamptz>first_at-quiet))
        order by (e.episode_key=proposed) desc,e.last_at desc,e.episode_key limit 1;
        episode_key:=coalesce(episode_key,proposed);
        if p_live then
            insert into public.semantic_identity_attack_episodes_v301 as episode
                (scope_key,rule_id,entity_key,episode_key,last_at,password_live519)
            values (episode_scope,r,entity,episode_key,last_failure,jsonb_build_object('first',first_at,'last_failure',last_failure))
            on conflict on constraint semantic_identity_attack_episodes_v301_pkey do update
            set password_live519=jsonb_build_object(
                'first',least((episode.password_live519->>'first')::timestamptz,first_at),
                'last_failure',greatest((episode.password_live519->>'last_failure')::timestamptz,last_failure));
        end if;
        return next;
        ordinal:=ordinal+1;
    end loop;
end $$;

create function public.complete_password_threshold_live519(s jsonb,r text,p_cursor bigint)
returns void language sql security definer set search_path=pg_catalog,pg_temp as $$
    insert into public.password_threshold_live_checkpoints519 as checkpoint(scope_key,rule_id,cursor_id)
    values(public.password_threshold_scope418(s,r),r,p_cursor)
    on conflict(scope_key,rule_id) do update set cursor_id=greatest(checkpoint.cursor_id,excluded.cursor_id)
$$;

revoke all on function public.password_threshold_pass519(jsonb,text,timestamptz,boolean),
    public.password_threshold_episodes519(jsonb,text,boolean,jsonb),
    public.complete_password_threshold_live519(jsonb,text,bigint) from public;
grant execute on function public.password_threshold_pass519(jsonb,text,timestamptz,boolean),
    public.password_threshold_episodes519(jsonb,text,boolean,jsonb),
    public.complete_password_threshold_live519(jsonb,text,bigint) to adlog_semantic_worker;
insert into public.schema_migrations(version,name) values(519,'password_threshold_live');
commit;
