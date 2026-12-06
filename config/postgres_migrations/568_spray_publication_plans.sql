begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_spray_publication_plans568'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=565 and name='spray_campaign_deltas')
       or exists(select 1 from public.schema_migrations where version>=568) then
        raise exception 'spray_publication_plans568_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create table public.spray_publication_restore568(signature regprocedure primary key,definition text not null);
revoke all on public.spray_publication_restore568 from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

-- Keep the partitioned input lookups out of the cursor's data-modifying plan.
-- Each lookup can prune on its own time bounds before opening child indexes.
create function public.password_spray_eligible568(s jsonb,b public.finding_evidence_source_bindings,
    floor_at timestamptz,t timestamptz,k text,p_live boolean,cursor_id bigint,lane_cursor bigint)
returns table(event_id bigint,time_created_utc timestamptz)
language plpgsql stable set search_path=pg_catalog,pg_temp set plan_cache_mode=force_custom_plan as $$
begin
    if not p_live then
        return query select h.event_id,h.time_created_utc from public.password_threshold_inputs555 h
            where h.time_created_utc between floor_at and t
              and h.source_instance_id=s->>'source_instance_id'
              and h.source_sha256 is not null and h.method->>'$channel'='Security' and h.event_kind in (4624,4625,4776)
              and (h.method->'$origin')-'agent_id'-'log_source_id'=s
              and h.method#>>'{$origin,agent_id}'=b.agent_id::text and h.method#>>'{$origin,log_source_id}'=b.log_source_id::text
              and h.event_id>lane_cursor order by h.event_id limit 8192;
        return;
    end if;
    -- The live lane must apply its time window before ordering by ID.
    return query with recent as materialized (
        select h.event_id,h.time_created_utc from public.password_threshold_inputs555 h
        where h.time_created_utc between floor_at and t
          and h.source_instance_id=s->>'source_instance_id'
          and h.source_sha256 is not null and h.method->>'$channel'='Security' and h.event_kind in (4624,4625,4776)
          and (h.method->'$origin')-'agent_id'-'log_source_id'=s
          and h.method#>>'{$origin,agent_id}'=b.agent_id::text and h.method#>>'{$origin,log_source_id}'=b.log_source_id::text
          and h.event_id>lane_cursor and (h.event_id>cursor_id or exists(
              select 1 from public.password_threshold_deferred539 d where d.scope_key=k and d.rule_id='qw.password-spray'
                and not d.live and d.native_id=h.event_id))
    )
    select h.* from recent h order by h.event_id limit 8192;
end $$;

create function public.password_spray_gaps568(s jsonb,b public.finding_evidence_source_bindings,
    t timestamptz,k text,p_live boolean,cursor_id bigint,lane_cursor bigint,upper_id bigint)
returns table(event_id bigint,time_created_utc timestamptz)
language plpgsql stable set search_path=pg_catalog,pg_temp set plan_cache_mode=force_custom_plan as $$
declare last_at timestamptz;
begin
    if upper_id is null then return; end if;
    -- Provisioned future days have no heap pages. Use the partition bound
    -- from the catalog so planning does not open every index on those days.
    -- Non-heap or unbounded partitions keep the conservative upper bound.
    select max(coalesce(bounds[2]::timestamptz,'infinity')) into last_at
    from pg_inherits i join pg_class c on c.oid=i.inhrelid
    left join pg_am am on am.oid=c.relam
    cross join lateral (select case when am.amname='heap' and c.relkind='r' then
        regexp_match(pg_get_expr(c.relpartbound,c.oid),$bound$^FOR VALUES FROM \('([^']+)'\) TO \('([^']+)'\)\Z$bound$)
        end as bounds) bnd
    where i.inhparent in ('public.event_hot'::regclass,'public.failed_logon_spray_inputs555'::regclass)
      and (am.amname is distinct from 'heap' or c.relkind<>'r' or pg_relation_size(c.oid)>0);
    if last_at is null or last_at<=t then return; end if;
    return query select h.event_id,h.time_created_utc from public.password_threshold_inputs555 h
        where h.time_created_utc>t and h.time_created_utc<last_at
          and h.source_instance_id=s->>'source_instance_id'
          and h.source_sha256 is not null and h.method->>'$channel'='Security' and h.event_kind in (4624,4625,4776)
          and (h.method->'$origin')-'agent_id'-'log_source_id'=s
          and h.method#>>'{$origin,agent_id}'=b.agent_id::text and h.method#>>'{$origin,log_source_id}'=b.log_source_id::text
          and h.event_id>lane_cursor and h.event_id<=upper_id
          and (not p_live or h.event_id>cursor_id or exists(
              select 1 from public.password_threshold_deferred539 d where d.scope_key=k and d.rule_id='qw.password-spray'
                and not d.live and d.native_id=h.event_id))
        order by h.event_id limit 8192;
end $$;

create function public.password_spray_due568(s jsonb,b public.finding_evidence_source_bindings,
    p_due jsonb) returns table(event_id bigint,time_created_utc timestamptz)
language plpgsql stable set search_path=pg_catalog,pg_temp set plan_cache_mode=force_custom_plan as $$
declare first_at timestamptz; last_at timestamptz;
begin
    if p_due is null then return; end if;
    select min(d.due_at),max(d.due_at) into first_at,last_at
    from jsonb_to_recordset(p_due) d(native_id bigint,due_at timestamptz);
    return query select h.event_id,h.time_created_utc
        from jsonb_to_recordset(p_due) d(native_id bigint,due_at timestamptz)
        join public.password_threshold_inputs555 h on h.time_created_utc=d.due_at and h.event_id=d.native_id
        where h.time_created_utc between first_at and last_at
          and h.source_instance_id=s->>'source_instance_id'
          and h.source_sha256 is not null and h.method->>'$channel'='Security' and h.event_kind in (4624,4625,4776)
          and (h.method->'$origin')-'agent_id'-'log_source_id'=s
          and h.method#>>'{$origin,agent_id}'=b.agent_id::text and h.method#>>'{$origin,log_source_id}'=b.log_source_id::text;
end $$;

revoke all on function public.password_spray_eligible568(jsonb,public.finding_evidence_source_bindings,timestamptz,timestamptz,text,boolean,bigint,bigint),
    public.password_spray_gaps568(jsonb,public.finding_evidence_source_bindings,timestamptz,text,boolean,bigint,bigint,bigint),
    public.password_spray_due568(jsonb,public.finding_evidence_source_bindings,jsonb)
    from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

do $patch$
declare signature constant regprocedure:='public.password_threshold_pass539(jsonb,text,timestamptz,boolean)';
    original text:=pg_get_functiondef(signature);
    spray text;
    inputs_start int:=strpos(original,'    with admitted as not materialized (');
    gaps_start int:=strpos(original,'    ), gaps as (');
    gaps constant text:=$old$        select h.* from unseen h
        where h.time_created_utc>t and h.event_id<=(select max(e.event_id) from eligible e)
        order by h.event_id limit 8192$old$;
    due constant text:=$old$        select d.native_id,d.due_at from resumed d
        join admitted a on a.event_id=d.native_id and a.time_created_utc=d.due_at
        where not p_live or d.due_at>=floor_at$old$;
begin
    if inputs_start=0 or gaps_start<=inputs_start or strpos(original,gaps)=0 or strpos(original,due)=0 then
        raise exception 'spray_publication_plans568_cursor_shape' using errcode='55000';
    end if;
    insert into public.spray_publication_restore568 values(signature,original);
    spray:=replace(substr(original,1,inputs_start-1)||$new$    with eligible as materialized (
        select * from public.password_spray_eligible568(s,b,floor_at,t,k,p_live,cursor_id,lane_cursor)
$new$||substr(original,gaps_start),'public.password_threshold_pass539(','public.password_spray_pass568(');
    spray:=replace(spray,
        gaps,$new$        select * from public.password_spray_gaps568(s,b,t,k,p_live,cursor_id,lane_cursor,
            (select max(e.event_id) from eligible e))$new$);
    spray:=replace(spray,due,$new$        select * from public.password_spray_due568(s,b,
            (select jsonb_agg(to_jsonb(d)) from resumed d where not p_live or d.due_at>=floor_at))$new$);
    execute spray;
    execute replace(original,'begin'||chr(10)||'    if t is null','begin'||chr(10)||$new$    if r='qw.password-spray' then
        return query select * from public.password_spray_pass568(s,r,t,p_live);
        return;
    end if;
    if t is null$new$);
end $patch$;
revoke all on function public.password_spray_pass568(jsonb,text,timestamptz,boolean)
    from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

-- Preserve the legacy recount for missing or invalidated totals. The retained
-- success pair is computed before evidence trimming and pinned by that trim.
do $patch$
declare signature constant regprocedure:='public.password_campaign_stored_facts535(bigint,boolean)';
    original text:=pg_get_functiondef(signature);
    witness constant text:=$old$public.password_success_pair557(p_finding,
        (select facts from parts order by (facts->>'first')::timestamptz,facts->>'account' limit 1),true) is not null$old$;
begin
    if strpos(original,witness)=0 then
        raise exception 'spray_publication_plans568_facts_shape' using errcode='55000';
    end if;
    execute replace(replace(original,'public.password_campaign_stored_facts535(p_finding bigint, p_spray boolean)',
        'public.password_spray_stored_facts568(p_finding bigint, p_spray boolean, p_success boolean)'),witness,'p_success');
end $patch$;
revoke all on function public.password_spray_stored_facts568(bigint,boolean,boolean)
    from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

create function public.password_spray_campaign_facts568(p_finding bigint,p_success boolean) returns jsonb
language plpgsql stable set search_path=pg_catalog,pg_temp as $$
declare totals public.spray_campaign_totals565;
begin
    select * into totals from public.spray_campaign_totals565 where finding_id=p_finding and valid;
    if not found then
        return public.spray_campaign_counts535(p_finding,public.password_spray_stored_facts568(p_finding,true,p_success));
    end if;
    if totals.counted_attempts is null then
        return totals.base_facts||jsonb_build_object('password_success',p_success);
    end if;
    return totals.base_facts||jsonb_build_object(
        'attempts',(totals.base_facts->>'attempts')::bigint+totals.counted_attempts,
        'last_failure',greatest((totals.base_facts->>'last_failure')::timestamptz,totals.counted_last_at),
        'last',greatest((totals.base_facts->>'last')::timestamptz,totals.counted_last_at),
        'account_count',totals.name_count,
        'accounts',(select jsonb_agg(s.value->'label' order by s.ordinal)
            from jsonb_array_elements(totals.sample) with ordinality s(value,ordinal)),
        'password_success',p_success
    );
end $$;
revoke all on function public.password_spray_campaign_facts568(bigint,boolean)
    from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

-- Retention can remove allocations before the last copy of an event. Keep
-- the unrestricted lookup when any reference lacks a trusted time bound.
create function public.password_evidence_bounds568(p_refs jsonb)
returns table(first_at timestamptz,last_at timestamptz)
language sql stable set search_path=pg_catalog,pg_temp as $$
    select case when count(*)>0 and count(*)=count(a.id) then min(a.time_created_utc) else '-infinity'::timestamptz end,
           case when count(*)>0 and count(*)=count(a.id) then max(a.time_created_utc) else 'infinity'::timestamptz end
    from jsonb_array_elements(p_refs) ref
    left join public.storage_v2_event_identity_allocations a on a.id=case
        when ref->>'native_id' ~ '^[1-9][0-9]{0,18}$' and pg_input_is_valid(ref->>'native_id','bigint')
        then (ref->>'native_id')::bigint end
$$;
revoke all on function public.password_evidence_bounds568(jsonb)
    from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

do $patch$
declare signature constant regprocedure:='public.qw_signal_evidence_allowed_v228(jsonb,boolean)';
    original text:=pg_get_functiondef(signature);
    body text:=(select prosrc from pg_proc where oid=signature);
    core_start int:=strpos(body,'    ), core_matches as materialized (');
    core_join constant text:='        join public.password_threshold_inputs555 h on h.event_id=case';
    bindings text;
begin
    if core_start=0 or strpos(body,core_join)=0 then
        raise exception 'spray_publication_plans568_evidence_shape' using errcode='55000';
    end if;
    insert into public.spray_publication_restore568 values(signature,original);
    -- Admission verifies every binding even when the caller only asks whether
    -- it can reference the source. Only exact proof needs the event relations.
    bindings:=substr(body,1,core_start-1)||$sql$    )
    select coalesce(bool_and(b.principal_oid is not null),false) from refs ref
    left join bindings b using (installation_id,plugin_id,source_instance_id,source_generation,collection_scope_id,storage_kind)
$sql$;
    body:=replace(body,core_join,$sql$        join public.password_threshold_inputs555 h on h.time_created_utc between evidence_first and evidence_last
            and h.event_id=case$sql$);
    execute $definition$create or replace function public.qw_signal_evidence_allowed_v228(document jsonb,verify boolean)
        returns boolean language plpgsql stable security definer set search_path=pg_catalog,pg_temp
        set plan_cache_mode=force_custom_plan as $definition$||quote_literal($code$
declare evidence_first timestamptz; evidence_last timestamptz;
begin
    if verify is not true then return ($code$||bindings||$code$); end if;
    select first_at,last_at into evidence_first,evidence_last
        from public.password_evidence_bounds568(document->'evidence_refs');
    return ($code$||body||$code$);
end$code$);
end $patch$;

-- Route the same hash, domain and event time proof through a statement whose
-- timestamp parameters are available when the partition plan is generated.
create function public.password_spray_route_proof568(p_id bigint,p_hash bytea,p_domain bigint,
    p_first timestamptz,p_last timestamptz) returns boolean
language plpgsql stable set search_path=pg_catalog,pg_temp set plan_cache_mode=force_custom_plan as $$
declare allowed boolean;
begin
    select exists(select 1 from public.password_threshold_inputs555 h
        where h.time_created_utc between p_first and p_last and h.event_id=p_id
          and h.source_sha256=p_hash and h.domain_id=p_domain) into allowed;
    return allowed;
end $$;
revoke all on function public.password_spray_route_proof568(bigint,bytea,bigint,timestamptz,timestamptz)
    from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

do $patch$
declare signature constant regprocedure:='public.problem_campaign_route444(uuid,bigint)';
    original text:=pg_get_functiondef(signature);
    proof constant text:=$old$            if quiet not between 2 and 1200 or not exists (
                select 1 from public.password_threshold_inputs555 h where h.event_id=(proof->>'native_id')::bigint
                  and h.time_created_utc between observed_first and (facts->>'last')::timestamptz
                  and h.source_sha256=decode(proof->>'sha256','hex') and h.domain_id=domain
            ) then return null; end if;$old$;
begin
    if strpos(original,proof)=0 then
        raise exception 'spray_publication_plans568_route_shape' using errcode='55000';
    end if;
    insert into public.spray_publication_restore568 values(signature,original);
    execute replace(original,proof,$new$            if quiet not between 2 and 1200 or not public.password_spray_route_proof568(
                (proof->>'native_id')::bigint,decode(proof->>'sha256','hex'),domain,observed_first,(facts->>'last')::timestamptz
            ) then return null; end if;$new$);
end $patch$;

do $patch$
declare signature constant regprocedure:='public.publish_password_threshold_facts418(bigint,uuid)';
    original text:=pg_get_functiondef(signature);
    declaration constant text:='witness bigint[];';
    copies constant text:='    insert into public.finding_event_copies337';
    match_hash constant text:=$old$      and h.source_sha256=case when refs.sha256 ~ '^[a-f0-9]{64}$' then decode(refs.sha256,'hex') end$old$;
    recount constant text:=$old$        current_facts:=public.password_campaign_facts444(p_finding,doc->>'rule_id'='qw.password-spray');$old$;
begin
    if strpos(original,declaration)=0 or strpos(original,copies)=0 or strpos(original,match_hash)=0 or strpos(original,recount)=0 then
        raise exception 'spray_publication_plans568_publisher_shape' using errcode='55000';
    end if;
    insert into public.spray_publication_restore568 values(signature,original);
    execute replace(replace(replace(replace(original,declaration,declaration||' evidence_first timestamptz; evidence_last timestamptz;'),
        copies,$new$    select first_at,last_at into evidence_first,evidence_last
        from public.password_evidence_bounds568(doc->'evidence_refs');
    insert into public.finding_event_copies337$new$),
        match_hash,match_hash||chr(10)||'      and h.time_created_utc between evidence_first and evidence_last'),
        recount,$new$        current_facts:=case when doc->>'rule_id'='qw.password-spray'
            then public.password_spray_campaign_facts568(p_finding,witness is not null)
            else public.password_campaign_facts444(p_finding,false) end;$new$);
end $patch$;

insert into public.schema_migrations(version,name) values(568,'spray_publication_plans');
reset role;
commit;
