begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_threshold418'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=525 and name='risk_lease_recovery')
       or exists(select 1 from public.schema_migrations where version>=526) then
        raise exception 'password_threshold_windows526_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

alter table if exists public.password_threshold_deferred_rollback526 rename to password_threshold_deferred526;
create table if not exists public.password_threshold_deferred526 (
    scope_key text not null, rule_id text not null, live boolean not null,
    native_id bigint not null, due_at timestamptz not null,
    primary key(scope_key,rule_id,live,native_id)
);
create index if not exists password_threshold_due526 on public.password_threshold_deferred526(scope_key,rule_id,live,due_at,native_id);
revoke all on public.password_threshold_deferred526 from public,adlog_user,adlog_semantic_worker;

-- Preserve still-future events already crossed by a checkpoint on the old schema.
-- Evidence is always read again under the current binding and domain before evaluation.
with future as (
    select h.event_id,h.time_created_utc,
        encode(sha256(convert_to(((h.method->'$origin')-'agent_id'-'log_source_id')::text,'UTF8')),'hex') as scope_key
    from public.event_hot h
    where h.time_created_utc>transaction_timestamp() and h.source_sha256 is not null
      and h.method->>'$channel'='Security' and h.event_kind in (4624,4625,4776)
), checkpoints as (
    select e.scope_key,e.rule_id,false as live,(e.password_state418->>'cursor')::bigint as cursor_id
    from public.semantic_identity_attack_episodes_v301 e
    where e.entity_key=repeat('0',64) and e.episode_key=repeat('0',64)
      and e.rule_id in ('qw.password-brute-force','qw.password-spray')
    union all
    select scope_key,rule_id,true,cursor_id from public.password_threshold_live_checkpoints519
)
insert into public.password_threshold_deferred526(scope_key,rule_id,live,native_id,due_at)
select c.scope_key,c.rule_id,c.live,f.event_id,f.time_created_utc
from future f join checkpoints c on c.scope_key=f.scope_key and f.event_id<=c.cursor_id
on conflict do nothing;

create function public.password_threshold_pass526(s jsonb,r text,t timestamptz,p_live boolean)
returns table(cursor_id bigint,end_id bigint,seeds jsonb,advanced boolean)
language plpgsql security definer set search_path=pg_catalog,pg_temp set plan_cache_mode=force_custom_plan as $$
declare k text:=public.password_threshold_scope418(s,r);
    b public.finding_evidence_source_bindings:=public.password_v2_source_binding(s);
    lane_cursor bigint;
    trusted_domain bigint;
    floor_at timestamptz;
begin
    if t is null or p_live is null then raise exception 'password_threshold_pass_invalid' using errcode='22023'; end if;
    if r='qw.password-brute-force' then
        trusted_domain:=public.password_threshold_domain420(s);
        if trusted_domain is null then
            raise exception 'password_threshold_collection_domain_unknown' using errcode='55000';
        end if;
        if not p_live then
            perform pg_advisory_xact_lock(hashtextextended('password-domain-pass:'||trusted_domain,0));
        end if;
    end if;
    perform pg_advisory_xact_lock(hashtextextended((case when p_live then 'password-live:' else 'password-threshold:' end)||k||r,0));
    select coalesce((select (e.password_state418->>'cursor')::bigint
        from public.semantic_identity_attack_episodes_v301 e
        where e.scope_key=k and e.rule_id=r and e.entity_key=repeat('0',64) and e.episode_key=repeat('0',64)),0)
        into cursor_id;
    lane_cursor:=cursor_id;
    if p_live then
        select coalesce((select c.cursor_id from public.password_threshold_live_checkpoints519 c
            where c.scope_key=k and c.rule_id=r),0) into lane_cursor;
    end if;
    floor_at:=case when p_live then t-interval '5 minutes'
                   when cursor_id=0 then t-interval '10 minutes' else '-infinity'::timestamptz end;

    -- Every crossed future ID gets its own due time. The lane can continue past
    -- clock skew. Removal, episode updates, job insertion and checkpoint commit
    -- together, so a failed transaction leaves the same IDs due on retry.
    with admitted as not materialized (
        select h.event_id,h.time_created_utc
        from public.event_hot h
        where h.method#>>'{$origin,source_instance_id}'=s->>'source_instance_id'
          and h.source_sha256 is not null and h.method->>'$channel'='Security' and h.event_kind in (4624,4625,4776)
          and (h.method->'$origin')-'agent_id'-'log_source_id'=s
          and h.method#>>'{$origin,agent_id}'=b.agent_id::text and h.method#>>'{$origin,log_source_id}'=b.log_source_id::text
          and (r<>'qw.password-brute-force' or h.domain_id=trusted_domain)
    ), unseen as not materialized (
        select h.* from admitted h where h.event_id>lane_cursor
          and (not p_live or h.event_id>cursor_id or exists(
              select 1 from public.password_threshold_deferred526 d where d.scope_key=k and d.rule_id=r
                and not d.live and d.native_id=h.event_id))
    ), recent as materialized (
        -- Use the live source/time index before ordering by ID. An ID walk
        -- could traverse the entire historical backlog to find the latest rows.
        select h.* from unseen h where p_live and h.time_created_utc between floor_at and t
    ), eligible as materialized (
        (select h.* from unseen h where not p_live and h.time_created_utc between floor_at and t
         order by h.event_id limit 8192)
        union all
        (select h.* from recent h order by h.event_id limit 8192)
    ), gaps as (
        -- No marker is needed for a future event above the new checkpoint.
        select h.* from unseen h
        where h.time_created_utc>t and h.event_id<=(select max(e.event_id) from eligible e)
        order by h.event_id limit 8192
    ), candidates as materialized (
        select * from eligible union all select * from gaps order by event_id limit 8192
    ), deferred as (
        insert into public.password_threshold_deferred526(scope_key,rule_id,live,native_id,due_at)
        select k,r,p_live,c.event_id,c.time_created_utc from candidates c where c.time_created_utc>t
        on conflict do nothing
    ), due as (
        select d.native_id from public.password_threshold_deferred526 d
        where d.scope_key=k and d.rule_id=r and d.live=p_live and d.due_at<=t
        order by d.due_at,d.native_id limit 8192
    ), resumed as (
        delete from public.password_threshold_deferred526 d using due
        where d.scope_key=k and d.rule_id=r and d.live=p_live and d.native_id=due.native_id
        returning d.native_id,d.due_at
    ), selected as (
        select c.event_id as id,c.time_created_utc as at from candidates c where c.time_created_utc<=t
        union all
        select d.native_id,d.due_at from resumed d
        join admitted a on a.event_id=d.native_id and a.time_created_utc=d.due_at
        where not p_live or d.due_at>=floor_at
    )
    select coalesce((select max(c.event_id) from candidates c),lane_cursor),
           coalesce(jsonb_agg(jsonb_build_array(id,at) order by at,id),'[]'::jsonb)
    into end_id,seeds from selected;
    advanced:=end_id>lane_cursor;
    return next;
end $$;

-- A page may contain events deferred by a previous pass. Keep the physical
-- page boundary visible to the caller, even if all its rows are still pending.
create function public.read_password_threshold_events526(s jsonb,r text,p_live boolean,p_first timestamptz,
    p_after timestamptz,p_id bigint,p_end timestamptz,p_end_id bigint,p_limit integer)
returns table(native_id bigint,event_id integer,occurred_at_utc timestamptz,sha256 text,fields jsonb,
    pending boolean,history_pending boolean)
language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    with scope as materialized (select public.password_threshold_scope418(s,r) as key)
    select e.*,d.native_id is not null,h.native_id is not null
    from public.read_password_threshold_events517(s,r,p_first,p_after,p_id,p_end,p_end_id,p_limit) e cross join scope
    left join public.password_threshold_deferred526 d on d.scope_key=scope.key and d.rule_id=r and d.live=p_live and d.native_id=e.native_id
    left join public.password_threshold_deferred526 h on p_live and h.scope_key=scope.key and h.rule_id=r and not h.live and h.native_id=e.native_id
    order by e.occurred_at_utc,e.native_id
$$;
-- The advisory episode lock serializes publication, but a repeatable-read
-- live transaction can still see an earlier episode identity after taking it.
-- Give all emitting transactions in the shared episode namespace one MVCC
-- row, even when they propose different keys. Concurrent history then forces
-- stale live publication to roll back and retry from its new snapshot.
create table public.password_threshold_episode_writes526 (
    episode_scope text not null, rule_id text not null, writer xid8 not null,
    primary key(episode_scope,rule_id)
);
revoke all on public.password_threshold_episode_writes526 from public,adlog_user,adlog_semantic_worker;

alter function public.password_threshold_episodes519(jsonb,text,boolean,jsonb) rename to password_threshold_episodes_before526;
revoke execute on function public.password_threshold_episodes_before526(jsonb,text,boolean,jsonb) from adlog_semantic_worker;
create function public.password_threshold_episodes519(s jsonb,r text,p_live boolean,p_episodes jsonb)
returns table(ordinal integer,episode_key text)
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare partition_key text;
begin
    -- The original resolver validates the batch and still holds its short
    -- domain/source episode lock when the fence is written.
    return query select e.ordinal,e.episode_key
        from public.password_threshold_episodes_before526(s,r,p_live,p_episodes) e;
    if found then
        partition_key:=case when r='qw.password-brute-force' then 'password-domain:'||public.password_threshold_domain420(s)
                         else public.password_threshold_scope418(s,r) end;
        insert into public.password_threshold_episode_writes526 as fence(episode_scope,rule_id,writer)
        values(partition_key,r,pg_current_xact_id())
        on conflict (episode_scope,rule_id) do update set writer=excluded.writer
        where fence.writer<>excluded.writer;
    end if;
end $$;
revoke all on function public.password_threshold_episodes519(jsonb,text,boolean,jsonb) from public;
grant execute on function public.password_threshold_episodes519(jsonb,text,boolean,jsonb) to adlog_semantic_worker;

revoke all on function public.password_threshold_pass526(jsonb,text,timestamptz,boolean),
    public.read_password_threshold_events526(jsonb,text,boolean,timestamptz,timestamptz,bigint,timestamptz,bigint,integer) from public;
grant execute on function public.password_threshold_pass526(jsonb,text,timestamptz,boolean),
    public.read_password_threshold_events526(jsonb,text,boolean,timestamptz,timestamptz,bigint,timestamptz,bigint,integer) to adlog_semantic_worker;
insert into public.schema_migrations(version,name) values(526,'password_threshold_windows');
commit;
