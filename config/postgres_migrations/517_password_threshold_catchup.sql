begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_threshold418'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=516 and name='semantic_pending_source')
       or exists(select 1 from public.schema_migrations where version>=517) then
        raise exception 'password_threshold_catchup517_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create index event_hot_password_threshold517 on public.event_hot
    ((method#>>'{$origin,source_instance_id}'),time_created_utc,event_id)
    where source_sha256 is not null and method->>'$channel'='Security' and event_kind in (4624,4625,4776);

create function public.read_password_threshold_events517(s jsonb,r text,p_first timestamptz,p_after timestamptz,p_id bigint,
    p_end timestamptz,p_end_id bigint,p_limit integer)
returns table(native_id bigint,event_id integer,occurred_at_utc timestamptz,sha256 text,fields jsonb)
language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
declare b public.finding_evidence_source_bindings; trusted_domain bigint;
begin
    if p_limit is null or p_limit not between 1 and 8192 then
        raise exception 'password_threshold_page_invalid' using errcode='22023';
    end if;
    perform public.password_threshold_scope418(s,r);
    b:=public.password_v2_source_binding(s);
    if r='qw.password-brute-force' then trusted_domain:=public.password_threshold_domain420(s); end if;
    return query select h.event_id,h.event_kind,h.time_created_utc,encode(h.source_sha256,'hex'),
        jsonb_build_object('TargetUserName',left(coalesce(h.method#>>'{$principals,TargetUserName}',h.fields->>'TargetUserName'),257),
            'TargetDomainName',left(coalesce(h.method#>>'{$principals,TargetDomainName}',h.fields->>'TargetDomainName'),257),
            'IpAddress',left(coalesce(h.method#>>'{$principals,IpAddress}',h.fields->>'IpAddress'),129),
            'Status',left(coalesce(h.outcome->>'Status',h.fields->>'Status',h.method->>'Status'),32),
            'domain_id',h.domain_id)
    from public.event_hot h
    where (r<>'qw.password-brute-force' or h.domain_id=trusted_domain)
      and h.time_created_utc>=p_first and h.time_created_utc<=p_end and h.event_id<=p_end_id
      and (h.time_created_utc,h.event_id)>(p_after,p_id)
      and h.event_kind in (4624,4625,4776) and h.source_sha256 is not null and h.method->>'$channel'='Security'
      and h.method#>>'{$origin,source_instance_id}'=s->>'source_instance_id'
      and (h.method->'$origin')-'agent_id'-'log_source_id'=s
      and h.method#>>'{$origin,agent_id}'=b.agent_id::text
      and h.method#>>'{$origin,log_source_id}'=b.log_source_id::text
    order by h.time_created_utc,h.event_id limit p_limit;
end $$;

create function public.write_password_threshold_pass517(s jsonb,r text,p_cursor bigint,p_state text,p_episodes jsonb)
returns void language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare scope_key text:=public.password_threshold_scope418(s,r); zero_key constant text:=repeat('0',64);
    episode_scope text:=scope_key; trusted_domain bigint;
begin
    if p_cursor is null or p_cursor<0 or p_state is distinct from 'current'
       or jsonb_typeof(p_episodes) is distinct from 'array' then
        raise exception 'password_threshold_pass_invalid' using errcode='22023';
    end if;
    if r='qw.password-brute-force' then
        trusted_domain:=public.password_threshold_domain420(s);
        episode_scope:='password-domain:'||trusted_domain;
        perform pg_advisory_xact_lock(hashtextextended(episode_scope,0));
    end if;
    perform pg_advisory_xact_lock(hashtextextended('password-threshold:'||scope_key||r,0));
    if r='qw.password-brute-force' and exists (
        select 1 from jsonb_array_elements(p_episodes) item
        where trusted_domain is null or item#>>'{facts,domain_id}' is distinct from trusted_domain::text
    ) then raise exception 'password_threshold_collection_domain_denied' using errcode='42501'; end if;
    if exists (
        select 1 from jsonb_array_elements(p_episodes) item
        where coalesce(item->>'entity_key','') !~ '^[a-f0-9]{64}$' or coalesce(item->>'episode_key','') !~ '^[a-f0-9]{64}$'
           or item->>'entity_key'=zero_key or item->>'episode_key'=zero_key or jsonb_typeof(item->'facts') is distinct from 'object'
    ) then raise exception 'password_threshold_episode_invalid' using errcode='22023'; end if;

    -- If an episode emits more than once, the final state wins as in the
    -- old ordered upserts. Never overwrite its finding link.
    insert into public.semantic_identity_attack_episodes_v301(scope_key,rule_id,entity_key,episode_key,last_at,password_state418)
    select distinct on (item->>'entity_key',item->>'episode_key')
        episode_scope,r,item->>'entity_key',item->>'episode_key',(item#>>'{facts,last}')::timestamptz,item->'facts'
    from jsonb_array_elements(p_episodes) with ordinality as episode(item,position)
    order by item->>'entity_key',item->>'episode_key',position desc
    on conflict on constraint semantic_identity_attack_episodes_v301_pkey do update
        set last_at=excluded.last_at,password_state418=excluded.password_state418;

    perform public.write_password_threshold_pass418(s,r,p_cursor,p_state,'[]'::jsonb);
end $$;

create table public.password_threshold_publication_restore517(definition text not null);
revoke all on public.password_threshold_publication_restore517 from public,adlog_user,adlog_semantic_worker;
do $$
declare original text; patched text;
begin
    original:=pg_get_functiondef('public.publish_password_threshold_facts418(bigint,uuid)'::regprocedure);
    insert into public.password_threshold_publication_restore517 values(original);
    -- Authorization and the bounded retention sample stay in the publication
    -- function. Join the verified references to the hot store in one statement.
    patched:=replace(original,$old$    for ref in select value from jsonb_array_elements(doc->'evidence_refs') loop
        perform public.copy_finding_event337(p_finding,ref->>'native_id',ref->>'sha256','semantic_scenario','enabled semantic scenario evidence');
    end loop;$old$,$new$    insert into public.finding_event_copies337
    select p_finding,h.event_id,h.time_created_utc,h.event_kind,h.domain_id,h.actor,h.target,h.source,h.computer,
        h.method,h.outcome,h.fields,h.source_sha256,'semantic_scenario','enabled semantic scenario evidence',h.event_record_id
    from jsonb_to_recordset(doc->'evidence_refs') as refs(native_id text,sha256 text)
    join public.event_hot h on h.event_id=case when refs.native_id ~ '^[1-9][0-9]{0,18}$'
        and pg_input_is_valid(refs.native_id,'bigint') then refs.native_id::bigint end
      and h.source_sha256=case when refs.sha256 ~ '^[a-f0-9]{64}$' then decode(refs.sha256,'hex') end
    on conflict do nothing;$new$);
    if patched=original then
        raise exception 'password_threshold_catchup517_publication_shape' using errcode='55000';
    end if;
    execute patched;
end $$;

revoke all on function public.read_password_threshold_events517(jsonb,text,timestamptz,timestamptz,bigint,timestamptz,bigint,integer),
    public.write_password_threshold_pass517(jsonb,text,bigint,text,jsonb) from public;
grant execute on function public.read_password_threshold_events517(jsonb,text,timestamptz,timestamptz,bigint,timestamptz,bigint,integer),
    public.write_password_threshold_pass517(jsonb,text,bigint,text,jsonb) to adlog_semantic_worker;
insert into public.schema_migrations(version,name) values(517,'password_threshold_catchup');
commit;
