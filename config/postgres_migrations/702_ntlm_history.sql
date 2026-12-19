begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_threshold418'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=684 and name='semantic_pending_blocks')
       or exists(select 1 from public.schema_migrations where version>=702) then
        raise exception 'ntlm_history702_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Match the history reader's field precedence and Unicode folding exactly.
create function public.ntlm_station702(method jsonb,fields jsonb) returns text
language sql immutable parallel safe as $$
    select coalesce(method#>>'{$principals,Workstation}',fields->>'Workstation',
                    method#>>'{$principals,WorkstationName}',fields->>'WorkstationName')
$$;
create function public.ntlm_fold702(value text) returns text
language sql immutable parallel safe as $$
    select casefold(btrim(value) collate pg_catalog.pg_unicode_fast) collate "C"
$$;
revoke all on function public.ntlm_station702(jsonb,jsonb),public.ntlm_fold702(text) from public;

create index ntlm_hot702 on public.event_hot
    ((method#>>'{$origin,source_instance_id}'),domain_id,
     (public.ntlm_fold702(public.ntlm_station702(method,fields)) collate "C"),time_created_utc,event_id)
    where event_kind=4776 and source_sha256 is not null and method->>'$channel'='Security'
      and length(public.ntlm_station702(method,fields))<=256
      and lower(coalesce(outcome->>'Status',fields->>'Status',method->>'Status'))
          in ('0xc000006a','0xc0000064','3221225578','3221225572');
create index ntlm_compact702 on public.failed_logon_spray_inputs555
    ((origin->>'source_instance_id'),domain_id,(public.ntlm_fold702(workstation) collate "C"),time_created_utc,event_id)
    where validation_kind=4776 and lower(status) in ('0xc000006a','0xc0000064','3221225578','3221225572');

-- Read one ordered branch at a time, so even a low cardinality estimate
-- cannot introduce a global sort above the union. The scalar lookup
-- keeps the lane exclusion from turning into an ID-ordered merge anti join.
create function public.ntlm_keys702(s jsonb,agent text,log_source text,k text,p_live boolean,compact boolean,
    domain_key bigint,station text,accounts text[],lo timestamptz,hi timestamptz,checkpoint bigint,
    after_at timestamptz,after_id bigint,n integer)
returns table(at_utc timestamptz,id bigint)
language sql stable as $$
    (select h.time_created_utc,h.event_id from public.event_hot h
    where not compact and h.event_kind=4776 and h.source_sha256 is not null and h.method->>'$channel'='Security'
      and length(public.ntlm_station702(h.method,h.fields))<=256
      and lower(coalesce(h.outcome->>'Status',h.fields->>'Status',h.method->>'Status'))
          in ('0xc000006a','0xc0000064','3221225578','3221225572')
      and h.method#>>'{$origin,source_instance_id}'=s->>'source_instance_id' and h.domain_id=domain_key
      and public.ntlm_fold702(public.ntlm_station702(h.method,h.fields)) collate "C"=station
      and h.time_created_utc between lo and hi and (h.time_created_utc,h.event_id)>(after_at,after_id)
      and h.event_id>0 and h.event_id<=checkpoint
      and (h.method->'$origin')-'agent_id'-'log_source_id'=s
      and h.method#>>'{$origin,agent_id}'=agent and h.method#>>'{$origin,log_source_id}'=log_source
      and (accounts is null or public.ntlm_fold702(coalesce(h.method#>>'{$principals,TargetUserName}',
          h.fields->>'TargetUserName')) collate "C"=any(accounts))
      and (select d.native_id from public.password_threshold_deferred539 d where d.scope_key=k
           and d.rule_id='qw.password-spray' and d.live=p_live and d.native_id=h.event_id) is null
    order by h.time_created_utc,h.event_id limit n)
    union all
    (select c.time_created_utc,c.event_id from public.failed_logon_spray_inputs555 c
    where compact and c.validation_kind=4776 and lower(c.status) in ('0xc000006a','0xc0000064','3221225578','3221225572')
      and c.origin->>'source_instance_id'=s->>'source_instance_id' and c.domain_id=domain_key
      and public.ntlm_fold702(c.workstation) collate "C"=station
      and c.time_created_utc between lo and hi and (c.time_created_utc,c.event_id)>(after_at,after_id)
      and c.event_id>0 and c.event_id<=checkpoint
      and c.origin-'agent_id'-'log_source_id'=s
      and c.origin->>'agent_id'=agent and c.origin->>'log_source_id'=log_source
      and (accounts is null or public.ntlm_fold702(c.account) collate "C"=any(accounts))
      and (select d.native_id from public.password_threshold_deferred539 d where d.scope_key=k
           and d.rule_id='qw.password-spray' and d.live=p_live and d.native_id=c.event_id) is null
    order by c.time_created_utc,c.event_id limit n)
$$;
revoke all on function public.ntlm_keys702(jsonb,text,text,text,boolean,boolean,bigint,text,text[],timestamptz,timestamptz,bigint,timestamptz,bigint,integer) from public;

-- Keep the old signature for workers running during a staged upgrade.
create function public.ntlm_history620(s jsonb,groups702 jsonb,checkpoint bigint,p_live boolean,resume jsonb)
returns jsonb language plpgsql stable security definer set search_path=pg_catalog,pg_temp
set plan_cache_mode=force_custom_plan as $$
declare
    k text:=public.password_threshold_scope418(s,'qw.password-spray');
    b public.finding_evidence_source_bindings:=public.password_v2_source_binding(s);
    keys702 jsonb:='[]'; part jsonb; w record; accounts text[];
    pos integer:=coalesce((resume->>0)::integer,0);
    branch integer:=coalesce((resume->>3)::integer,0);
    after_at timestamptz:=(resume->>1)::timestamptz;
    after_id bigint:=coalesce((resume->>2)::bigint,0);
begin
    for w in select g.value,g.ordinality-1 as idx from jsonb_array_elements(groups702) with ordinality g
             where g.ordinality>pos order by g.ordinality loop
        accounts:=case when w.value ? 'accounts' then array(select jsonb_array_elements_text(w.value->'accounts')) end;
        for storage in branch..1 loop
            select jsonb_agg(jsonb_build_array(q.at_utc,q.id,storage)) into part
            from public.ntlm_keys702(s,b.agent_id::text,b.log_source_id::text,k,p_live,storage=1,
                (w.value->>'domain')::bigint,w.value->>'host',accounts,
                (w.value->>'lo')::timestamptz,(w.value->>'hi')::timestamptz,checkpoint,
                coalesce(after_at,(w.value->>'lo')::timestamptz),after_id,8192-jsonb_array_length(keys702)) q;
            if part is not null then
                keys702:=keys702||part;
                if jsonb_array_length(keys702)=8192 then
                    return jsonb_build_object('keys',keys702,'resume',jsonb_build_array(w.idx,part->-1->0,part->-1->1,storage));
                end if;
            end if;
            after_at:=null;
            after_id:=0;
        end loop;
        branch:=0;
    end loop;
    return jsonb_build_object('keys',keys702);
end $$;

-- Staged keys are only hints. Recheck the binding, lane and ID bound when
-- fetching the payload by partition key and primary key, including on retry.
create function public.ntlm_rows702(s jsonb,checkpoint bigint,p_live boolean,keys702 jsonb)
returns table(native_id bigint,occurred_at_utc timestamptz,sha256 text,fields jsonb)
language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
declare k text:=public.password_threshold_scope418(s,'qw.password-spray');
    b public.finding_evidence_source_bindings:=public.password_v2_source_binding(s);
begin
    if jsonb_array_length(keys702)>8192 then raise exception 'ntlm_history702_page'; end if;
    return query
    select h.event_id,h.time_created_utc,encode(h.source_sha256,'hex'),
        jsonb_build_object('TargetUserName',left(h.account,257),'Workstation',h.station,
            'Status',left(h.status,32),'domain_id',h.domain_id)
    from jsonb_array_elements(keys702) a
    cross join lateral (
        select e.event_id,e.time_created_utc,e.source_sha256,e.domain_id,
            coalesce(e.method#>>'{$principals,TargetUserName}',e.fields->>'TargetUserName') as account,
            public.ntlm_station702(e.method,e.fields) as station,
            coalesce(e.outcome->>'Status',e.fields->>'Status',e.method->>'Status') as status
        from public.event_hot e
        where a.value->>2='0' and e.time_created_utc=(a.value->>0)::timestamptz and e.event_id=(a.value->>1)::bigint
          and e.event_id>0 and e.event_id<=checkpoint and e.event_kind=4776
          and e.source_sha256 is not null and e.method->>'$channel'='Security'
          and (e.method->'$origin')-'agent_id'-'log_source_id'=s
          and e.method#>>'{$origin,agent_id}'=b.agent_id::text and e.method#>>'{$origin,log_source_id}'=b.log_source_id::text
          and length(public.ntlm_station702(e.method,e.fields))<=256
          and lower(coalesce(e.outcome->>'Status',e.fields->>'Status',e.method->>'Status'))
              in ('0xc000006a','0xc0000064','3221225578','3221225572')
        union all
        select c.event_id,c.time_created_utc,c.source_sha256,c.domain_id,c.account,c.workstation,c.status
        from public.failed_logon_spray_inputs555 c
        where a.value->>2='1' and c.time_created_utc=(a.value->>0)::timestamptz and c.event_id=(a.value->>1)::bigint
          and c.event_id>0 and c.event_id<=checkpoint and c.validation_kind=4776
          and c.origin-'agent_id'-'log_source_id'=s
          and c.origin->>'agent_id'=b.agent_id::text and c.origin->>'log_source_id'=b.log_source_id::text
          and lower(c.status) in ('0xc000006a','0xc0000064','3221225578','3221225572')
        limit 1
    ) h
    where not exists(select 1 from public.password_threshold_deferred539 d where d.scope_key=k
        and d.rule_id='qw.password-spray' and d.live=p_live and d.native_id=h.event_id);
end $$;

-- One unfinished plan per source and lane. Never store evidence payloads
-- or move either detection checkpoint here.
create table public.ntlm_pages702(
    scope_key text not null, live boolean not null, page integer not null check(page>0),
    plan_hash text not null check(length(plan_hash)=64), pass_at timestamptz not null,
    data jsonb not null check(jsonb_array_length(data->'keys')=8192 and data ? 'resume'),
    primary key(scope_key,live,page)
);
revoke all on public.ntlm_pages702 from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

create function public.ntlm_resume702(s jsonb,p_live boolean)
returns table(page integer,plan_hash text,pass_at timestamptz,resume jsonb,binding text)
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare k text:=public.password_threshold_scope418(s,'qw.password-spray');
    b public.finding_evidence_source_bindings:=public.password_v2_source_binding(s);
begin
    -- Take the existing lane lock before the savepoint so rolling back the
    -- pass's deferred inserts/deletes cannot let a second writer slip in.
    perform pg_advisory_xact_lock(hashtextextended((case when p_live then 'password-live:' else 'password-threshold:' end)
        ||k||'qw.password-spray',0));
    select p.page,p.plan_hash,p.pass_at,p.data->'resume' into page,plan_hash,pass_at,resume
        from public.ntlm_pages702 p where p.scope_key=k and p.live=p_live order by p.page desc limit 1;
    binding:=b.agent_id::text||':'||b.log_source_id::text;
    return next;
end $$;

create function public.ntlm_stage702(s jsonb,p_live boolean,p_page integer,p_hash text,t timestamptz,p_data jsonb)
returns jsonb language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare k text:=public.password_threshold_scope418(s,'qw.password-spray');
begin
    if p_page=0 or (p_page=1 and p_data is not null) then
        delete from public.ntlm_pages702 p where p.scope_key=k and p.live=p_live;
    end if;
    if p_page>0 and p_data is not null then
        insert into public.ntlm_pages702 values(k,p_live,p_page,p_hash,t,p_data);
    elsif p_page>0 then
        return (select p.data->'keys' from public.ntlm_pages702 p where p.scope_key=k and p.live=p_live
            and p.page=p_page and p.plan_hash=p_hash);
    end if;
    return null;
end $$;

revoke all on function public.ntlm_history620(jsonb,jsonb,bigint,boolean,jsonb),
    public.ntlm_rows702(jsonb,bigint,boolean,jsonb),public.ntlm_resume702(jsonb,boolean),
    public.ntlm_stage702(jsonb,boolean,integer,text,timestamptz,jsonb) from public;
grant execute on function public.ntlm_history620(jsonb,jsonb,bigint,boolean,jsonb),
    public.ntlm_rows702(jsonb,bigint,boolean,jsonb),public.ntlm_resume702(jsonb,boolean),
    public.ntlm_stage702(jsonb,boolean,integer,text,timestamptz,jsonb) to adlog_semantic_worker;

insert into public.schema_migrations(version,name) values(702,'ntlm_history');
reset role;
commit;
