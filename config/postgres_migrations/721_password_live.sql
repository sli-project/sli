begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_threshold418'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=720 and name='file_outside_hours')
       or exists(select 1 from public.schema_migrations where version>=721) then
        raise exception 'password_live721_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

alter table public.password_threshold_live_checkpoints519
    drop constraint password_threshold_live_checkpoints519_cursor_id_check,
    add check(cursor_id>=0), add column started_at timestamptz;
alter table public.semantic_identity_attack_episodes_v301 add column spray_live_facts721 jsonb;

create function public.complete_password_live721(s jsonb,r text,p_cursor bigint,t timestamptz)
returns void language sql security definer set search_path=pg_catalog,pg_temp as $$
    insert into public.password_threshold_live_checkpoints519 as c(scope_key,rule_id,cursor_id,started_at)
    values(public.password_threshold_scope418(s,r),r,p_cursor,t)
    on conflict(scope_key,rule_id) do update set cursor_id=greatest(c.cursor_id,excluded.cursor_id),
        started_at=greatest(c.started_at,excluded.started_at)
$$;

create function public.password_live_pass721(s jsonb,r text,t timestamptz)
returns table(cursor_id bigint,end_id bigint,seeds jsonb,floor_at timestamptz,seen_id bigint)
language plpgsql security definer set search_path=pg_catalog,pg_temp set plan_cache_mode=force_custom_plan as $$
declare k text:=public.password_threshold_scope418(s,r);
    b public.finding_evidence_source_bindings:=public.password_v2_source_binding(s);
    lane_cursor bigint;
    trusted_domain bigint;
    future_end timestamptz;
begin
    if t is null then raise exception 'password_threshold_pass_invalid' using errcode='22023'; end if;
    if r='qw.password-brute-force' then
        trusted_domain:=public.password_threshold_domain420(s);
        if trusted_domain is null then
            raise exception 'password_threshold_collection_domain_unknown' using errcode='55000';
        end if;
    end if;
    perform pg_advisory_xact_lock(hashtextextended('password-live:'||k||r,0));
    select coalesce((select (e.password_state418->>'cursor')::bigint
        from public.semantic_identity_attack_episodes_v301 e
        where e.scope_key=k and e.rule_id=r and e.entity_key=repeat('0',64) and e.episode_key=repeat('0',64)),0)
        into cursor_id;
    select c.cursor_id,c.started_at into lane_cursor,floor_at from public.password_threshold_live_checkpoints519 c
        where c.scope_key=k and c.rule_id=r;
    lane_cursor:=coalesce(lane_cursor,0);
    seen_id:=greatest(lane_cursor,cursor_id);
    floor_at:=coalesce(floor_at,t)-interval '5 minutes';

    -- Skip provisioned but empty future partitions, as in password_spray_gaps568.
    select max(coalesce(bounds[2]::timestamptz,'infinity')) into future_end
    from pg_inherits i join pg_class c on c.oid=i.inhrelid
    left join pg_am am on am.oid=c.relam
    cross join lateral (select case when am.amname='heap' and c.relkind='r' then
        regexp_match(pg_get_expr(c.relpartbound,c.oid),$bound$^FOR VALUES FROM \('([^']+)'\) TO \('([^']+)'\)\Z$bound$)
        end as bounds) bnd
    where i.inhparent in ('public.event_hot'::regclass,'public.failed_logon_spray_inputs555'::regclass)
      and (am.amname is distinct from 'heap' or c.relkind<>'r' or pg_relation_size(c.oid)>0);

    -- The history cursor is independent. Keep event-time order for selection,
    -- then deliver the selected IDs in chronological order to the evaluator.
    with admitted as not materialized (
        select h.event_id,h.time_created_utc from public.password_threshold_inputs573 h
        where h.source_instance_id=s->>'source_instance_id'
          and (h.method->'$origin')-'agent_id'-'log_source_id'=s
          and h.method#>>'{$origin,agent_id}'=b.agent_id::text
          and h.method#>>'{$origin,log_source_id}'=b.log_source_id::text
          and (r='qw.password-spray' or not h.counted and h.domain_id=trusted_domain)
    ), unseen as not materialized (
        select h.* from admitted h where h.event_id>lane_cursor
          and (h.event_id>cursor_id or exists(select 1 from public.password_threshold_deferred539 d
              where d.scope_key=k and d.rule_id=r and not d.live and d.native_id=h.event_id))
    ), recent as materialized (
        select h.* from unseen h where h.time_created_utc between floor_at and t
        order by h.time_created_utc desc,h.event_id desc limit 8192
    ), resumed as (
        delete from public.password_threshold_deferred539 d
        where d.scope_key=k and d.rule_id=r and d.live and d.due_at<=t returning d.native_id,d.due_at
    ), selected as materialized (
        select * from recent
        union all
        select h.* from resumed d join admitted h on h.event_id=d.native_id and h.time_created_utc=d.due_at
        where d.due_at>=floor_at and h.time_created_utc between floor_at and t
        order by time_created_utc desc,event_id desc limit 8192
    ), deferred as (
        insert into public.password_threshold_deferred539(scope_key,rule_id,live,native_id,due_at)
        select k,r,true,h.event_id,h.time_created_utc from unseen h
        where h.time_created_utc>t and h.time_created_utc<future_end and h.event_id<=(select max(event_id) from selected)
        on conflict do nothing
    )
    select greatest(lane_cursor,max(event_id)),
           coalesce(jsonb_agg(jsonb_build_array(event_id,time_created_utc) order by time_created_utc,event_id),'[]'::jsonb)
    into end_id,seeds from selected;
    return next;
end $$;

-- One portal per merged window. Reuse the installed projection and binding
-- predicates, including the Kerberos, workstation and qualified-name fields.
do $build$
declare body text:=(select prosrc from pg_proc where oid=
    'public.read_password_threshold_events517(jsonb,text,timestamptz,timestamptz,bigint,timestamptz,bigint,integer)'::regprocedure);
    projection text:=split_part(split_part(body,'return query select ',2),' limit p_limit;',1);
begin
    if projection='' or strpos(projection,'order by h.time_created_utc,h.event_id')=0 then
        raise exception 'password_reader721_shape';
    end if;
    execute $sql$
create function public.open_password_window721(s jsonb,r text,p_live boolean,p_first timestamptz,p_end timestamptz,p_end_id bigint,
    p_seen bigint default null,p_selected bigint[] default null)
returns void language plpgsql security definer set search_path=pg_catalog,pg_temp set plan_cache_mode=force_custom_plan as $fn$
declare k text:=public.password_threshold_scope418(s,r);
    b public.finding_evidence_source_bindings:=public.password_v2_source_binding(s);
    trusted_domain bigint;
    p_after timestamptz:=p_first;
    p_id bigint:=0;
    page refcursor:='password_window721';
begin
    if r='qw.password-brute-force' then trusted_domain:=public.password_threshold_domain420(s); end if;
    open page no scroll for
        with events(native_id,event_id,occurred_at_utc,sha256,fields) as (
            select $sql$||projection||$sql$
        )
        select e.*,d.native_id is not null as pending,h.native_id is not null as history_pending
        from events e
        left join public.password_threshold_deferred539 d on d.scope_key=k and d.rule_id=r and d.live=p_live and d.native_id=e.native_id
        left join public.password_threshold_deferred539 h on p_live and h.scope_key=k and h.rule_id=r and not h.live and h.native_id=e.native_id
        -- On overflow, retain previously seen context but leave unselected new IDs to history.
        where p_selected is null or e.native_id<=p_seen or e.native_id=any(p_selected)
        order by e.occurred_at_utc,e.native_id;
end $fn$;$sql$;
end $build$;

create function public.spray_connected721(a timestamptz,b timestamptz,c timestamptz,d timestamptz,
    quiet interval,ntlm boolean) returns boolean language sql immutable as $$
    select case when ntlm then a<=d+interval '24 hours' and c<=b+interval '24 hours'
                else a<d+quiet and c<b+quiet end
$$;

create table public.password_restore721(definition text not null);
revoke all on public.password_restore721 from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;
do $patch$
declare original text:=pg_get_functiondef('public.password_threshold_episodes519(jsonb,text,boolean,jsonb)'::regprocedure);
    patched text;
begin
    insert into public.password_restore721 values(original);
    patched:=replace(original,'or e.password_live519 is not null',
        'or (e.password_live519 is not null or r=''qw.password-spray'' and e.password_state418 is not null)');
    patched:=replace(patched,$old$or (e.password_live519->>'first')::timestamptz<last_failure+quiet
                    and (e.password_live519->>'last_failure')::timestamptz>first_at-quiet$old$,
        $new$or public.spray_connected721(
                     least((e.password_live519->>'first')::timestamptz,(e.password_state418->>'first')::timestamptz),
                     greatest((e.password_live519->>'last_failure')::timestamptz,(e.password_state418->>'last_failure')::timestamptz),
                     first_at,last_failure,quiet,item->'facts' ? 'workstation')$new$);
    patched:=replace(patched,$old$        end if;
        return next;$old$,$new$            if r='qw.password-spray' then
                proposed:=episode_key;
                update public.semantic_identity_attack_episodes_v301 e
                set spray_live_facts721=item->'facts'
                where e.scope_key=episode_scope and e.rule_id=r and e.entity_key=entity
                  and e.episode_key=proposed;
            end if;
        end if;
        return next;$new$);
    if strpos(patched,'spray_connected721')=0 or strpos(patched,'spray_live_facts721')=0 then
        raise exception 'password_episodes721_shape';
    end if;
    execute patched;
end $patch$;

create function public.read_live_spray721(s jsonb,p_from timestamptz)
returns table(entity_key text,episode_key text,facts jsonb)
language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
declare k text:=public.password_threshold_scope418(s,'qw.password-spray');
begin
    return query select distinct on(e.entity_key) e.entity_key,e.episode_key,e.spray_live_facts721
    from public.semantic_identity_attack_episodes_v301 e
    left join public.findings f on f.id=e.password_finding418
    where e.scope_key=k and e.rule_id='qw.password-spray' and e.spray_live_facts721 is not null
      and (e.spray_live_facts721->>'last_failure')::timestamptz>=p_from
      and (f.status is null or f.status not in ('closed','false_positive'))
    order by e.entity_key,(e.spray_live_facts721->>'last_failure')::timestamptz desc,e.episode_key;
end $$;

-- Recover the per-source live snapshot, never the aggregate of multiple DCs.
-- The original signal is immutable and the full scope is part of its identity.
with latest as (
    select distinct on(e.scope_key,e.entity_key,e.episode_key)
        e.scope_key,e.entity_key,e.episode_key,q.document_json#>'{password_threshold_context,facts}' as facts
    from public.semantic_identity_attack_episodes_v301 e
    join public.semantic_qw_signals q on q.document_json->>'entity_key'=e.entity_key
        and q.document_json->>'episode_key'=e.episode_key and q.document_json->>'rule_id'=e.rule_id
        and encode(sha256(convert_to((q.document_json#>'{evidence_refs,0,scope}')::text,'UTF8')),'hex')=e.scope_key
    where e.rule_id='qw.password-spray' and e.password_live519 is not null and q.evaluation_mode='enabled'
    order by e.scope_key,e.entity_key,e.episode_key,
        (q.document_json#>>'{password_threshold_context,facts,attempts}')::bigint desc,q.created_at desc
)
update public.semantic_identity_attack_episodes_v301 e set spray_live_facts721=l.facts
from latest l where e.rule_id='qw.password-spray' and e.scope_key=l.scope_key
    and e.entity_key=l.entity_key and e.episode_key=l.episode_key;

-- Workstation findings are scoped to one domain and station. If the
-- signal has expired, retain their proven facts rather than replaying a day.
update public.semantic_identity_attack_episodes_v301 e
set spray_live_facts721=f.password_threshold_facts418
from public.findings f
where e.rule_id='qw.password-spray' and e.password_live519 is not null and f.id=e.password_finding418
  and f.password_threshold_facts418 ?& array['workstation','account_members','account_attempts','account_first_seen']
  and coalesce((e.spray_live_facts721->>'attempts')::bigint,0)<(f.password_threshold_facts418->>'attempts')::bigint;

-- Mirror DeduplicateKerberos. Both streams are ordered by time and native ID
-- within one scope, address and domain-qualified account.
create function public.spray_duplicates721(ids bigint[], failures timestamptz[], kerberos timestamptz[])
returns setof bigint language plpgsql immutable strict set search_path=pg_catalog,pg_temp as $$
declare k integer:=1;
begin
    for i in 1..cardinality(ids) loop
        while kerberos[k]<failures[i]-interval '3 seconds' loop k:=k+1; end loop;
        exit when k>cardinality(kerberos);
        if kerberos[k]<=failures[i]+interval '3 seconds' then
            return next ids[i];
            k:=k+1;
        end if;
    end loop;
end $$;
revoke all on function public.spray_duplicates721(bigint[],timestamptz[],timestamptz[])
    from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

create function public.repair_spray721() returns void
language plpgsql set search_path=pg_catalog,pg_temp as $$
declare target record; pair record; proven_names bigint; lo timestamptz; hi timestamptz; facts jsonb; proven bigint;
    finding_sample jsonb;
begin
    for target in
        select scope_key,entity_key,episode_key
        from public.semantic_identity_attack_episodes_v301
        where rule_id='qw.password-spray' and password_live519 is not null and password_state418 is null
        order by scope_key,entity_key,episode_key
    loop
      loop
        -- Read the widened span and accumulated proof again after every deletion.
        select l.scope_key,l.entity_key,l.episode_key live_key,h.episode_key history_key,
            l.password_finding418 finding,l.password_live519 bounds,h.password_state418 history,
            coalesce(l.spray_live_facts721,f.password_threshold_facts418) live
        into pair
        from public.semantic_identity_attack_episodes_v301 l
        join public.semantic_identity_attack_episodes_v301 h using(scope_key,rule_id,entity_key)
        join public.findings f on f.id=l.password_finding418
        left join public.problem_campaigns444 c on c.finding_id=f.id
        where l.rule_id='qw.password-spray' and l.scope_key=target.scope_key
          and l.entity_key=target.entity_key and l.episode_key=target.episode_key
          and l.password_live519 is not null
          and h.password_state418 is not null and h.password_live519 is null
          and (h.password_finding418 is null or h.password_finding418=f.id)
          and f.status not in ('closed','false_positive')
          and public.spray_connected721((l.password_live519->>'first')::timestamptz,
              (l.password_live519->>'last_failure')::timestamptz,(h.password_state418->>'first')::timestamptz,
              (h.password_state418->>'last_failure')::timestamptz,make_interval(secs=>c.quiet_seconds),
              h.password_state418 ? 'workstation')
        order by (h.password_state418->>'first')::timestamptz,h.episode_key
        limit 1;
        exit when not found;
        lo:=least((pair.bounds->>'first')::timestamptz,(pair.history->>'first')::timestamptz);
        hi:=greatest((pair.bounds->>'last_failure')::timestamptz,(pair.history->>'last_failure')::timestamptz);
        proven:=greatest((pair.live->>'attempts')::bigint,(pair.history->>'attempts')::bigint);
        facts:=case when proven=(pair.history->>'attempts')::bigint then pair.history else pair.live end;
        proven_names:=greatest((pair.live->>'account_count')::bigint,(pair.history->>'account_count')::bigint);
        -- Both lanes can contain the very same native ID. Count it once.
        with hits as (
            select distinct on(h.event_id) h.event_id,h.time_created_utc,h.domain_id,h.event_kind,
                h.event_kind=4625 and lower(btrim(coalesce(h.outcome->>'SubStatus',h.fields->>'SubStatus',
                    h.method->>'SubStatus',''))) not in ('0xc0000064','-1073741724','3221225572') eligible,
                btrim(coalesce(h.method#>>'{$principals,TargetUserName}',h.fields->>'TargetUserName')) label
            from public.password_threshold_inputs573 h
            where h.time_created_utc between lo and hi
              and encode(sha256(convert_to(((h.method->'$origin')-'agent_id'-'log_source_id')::text,'UTF8')),'hex')=pair.scope_key
              and exists (
                  select 1 from public.finding_evidence_source_bindings b
                  where b.installation_id::text=h.method#>>'{$origin,installation_id}'
                    and b.plugin_id='sli.windows.ad-dc' and b.plugin_id=h.method#>>'{$origin,plugin_id}'
                    and b.source_instance_id=h.source_instance_id
                    and b.source_generation=h.method#>>'{$origin,source_generation}'
                    and b.collection_scope_id='' and h.method#>>'{$origin,collection_scope_id}'=''
                    and b.storage_kind='core_event'
                    and b.agent_id::text=h.method#>>'{$origin,agent_id}'
                    and b.log_source_id::text=h.method#>>'{$origin,log_source_id}')
              and case when facts ? 'workstation' then h.event_kind=4776 and h.domain_id=(facts->>'domain_id')::bigint
                  and casefold(btrim(coalesce(h.method#>>'{$principals,Workstation}',h.fields->>'Workstation',
                      h.method#>>'{$principals,WorkstationName}',h.fields->>'WorkstationName')) collate pg_catalog.pg_unicode_fast)
                      =casefold((facts->>'workstation') collate pg_catalog.pg_unicode_fast)
                  and lower(coalesce(h.outcome->>'Status',h.fields->>'Status',h.method->>'Status'))
                      in ('0xc0000064','0xc000006a','-1073741724','-1073741718','3221225572','3221225578')
                else h.event_kind in (4625,4771)
                  and public.password_address557(coalesce(h.method#>>'{$principals,IpAddress}',h.fields->>'IpAddress'))
                      =public.password_address557(facts->>'source') end
        ), duplicates as (
            select public.spray_duplicates721(
                array_agg(event_id order by time_created_utc,event_id) filter(where eligible),
                array_agg(time_created_utc order by time_created_utc,event_id) filter(where eligible),
                array_agg(time_created_utc order by time_created_utc,event_id) filter(where event_kind=4771)
            ) event_id
            from hits where event_kind=4771 or eligible
            group by domain_id,casefold(label collate pg_catalog.pg_unicode_fast)
            having bool_or(eligible) and bool_or(event_kind=4771)
        ), observed as (
            select min(label) label,count(*) n,min(time_created_utc) at
            from hits where length(label) between 1 and 256 and label<>'-'
              and not exists(select 1 from duplicates d where d.event_id=hits.event_id)
            group by casefold(label collate pg_catalog.pg_unicode_fast)
        ), proofs as (
            -- Retention can leave more rows than either proof while losing a proven name.
            select label,n,at from observed
            union all
            select label,coalesce(n::bigint,1),first_seen::timestamptz
            from (values(pair.live),(pair.history)) lanes(doc)
            cross join lateral rows from (
                jsonb_array_elements_text(coalesce(doc->'account_members',doc->'accounts')),
                jsonb_array_elements_text(doc->'account_attempts'),
                jsonb_array_elements_text(doc->'account_first_seen')
            ) a(label,n,first_seen)
            where label is not null
        ), names as (
            select min(label) label,max(n) n,min(at) at from proofs
            group by casefold(label collate pg_catalog.pg_unicode_fast)
        ), ranked as (
            select *,row_number() over w ord,
                sum(octet_length(to_jsonb(label)::text)+64) over w bytes
            from names window w as (order by at desc nulls last,n desc,label)
        ), bounded as (
            select *,(facts ? 'workstation' or bytes<=384*1024) fitting
            from ranked
        )
        select facts||jsonb_build_object('attempts',greatest(proven,sum(n)),
            'account_count',greatest(proven_names,count(*)),
            'accounts',jsonb_agg(label order by ord) filter(where ord<=20),
            'account_members',jsonb_agg(label order by ord) filter(where fitting),
            'account_attempts',jsonb_agg(n order by ord) filter(where fitting),
            'account_first_seen',jsonb_agg(at order by ord) filter(where fitting)),
            -- Only the finding samples NTLM names. The next merge and live pass need every member.
            case when facts ? 'workstation' and count(*)>256 then jsonb_build_object(
                'account_members',jsonb_agg(label order by ord) filter(where ord<=256),
                'account_attempts',jsonb_agg(n order by ord) filter(where ord<=256),
                'account_first_seen',jsonb_agg(at order by ord) filter(where ord<=256))
            else '{}'::jsonb end
        into facts,finding_sample from bounded;
        facts:=facts||jsonb_build_object('first',lo,'last_failure',hi,'last',
            greatest(hi,(pair.live->>'last')::timestamptz,(pair.history->>'last')::timestamptz),
            'password_success',coalesce((pair.live->>'password_success')::boolean,false) or coalesce((pair.history->>'password_success')::boolean,false));
        update public.semantic_identity_attack_episodes_v301 e
        set password_state418=pair.history,spray_live_facts721=facts,last_at=hi,
            password_live519=jsonb_build_object('first',lo,'last_failure',hi)
        where e.scope_key=pair.scope_key and e.rule_id='qw.password-spray' and e.entity_key=pair.entity_key
          and e.episode_key=pair.live_key;
        if not found then exit; end if;
        delete from public.semantic_identity_attack_episodes_v301 e
        where e.scope_key=pair.scope_key and e.rule_id='qw.password-spray' and e.entity_key=pair.entity_key
          and e.episode_key=pair.history_key and e.password_live519 is null;
        -- Keep the materialized campaign and its next recount consistent.
        -- Compact counters belong to the finding and are not raw events.
        -- The finding owns compact rows even when its history key retires.
        -- Keep both rows on a daily name collision, preserving both proofs.
        update public.spray_finding_names n set episode_key=pair.live_key
        where n.scope_key=pair.scope_key and n.entity_key=pair.entity_key
          and n.episode_key=pair.history_key and n.finding_id=pair.finding
          and not exists(select 1 from public.spray_finding_names other
              where other.day=n.day and other.finding_id=n.finding_id and other.scope_key=n.scope_key
                and other.entity_key=n.entity_key and other.episode_key=pair.live_key and other.name_key=n.name_key);
        update public.findings set password_threshold_facts418=facts||finding_sample
        where id=pair.finding and (facts->>'attempts')::bigint>=coalesce((password_threshold_facts418->>'attempts')::bigint,0);
        if (facts->>'attempts')::bigint<proven then raise exception 'spray721_attempts'; end if;
      end loop;
    end loop;
end $$;
revoke all on function public.repair_spray721(),public.spray_connected721(timestamptz,timestamptz,timestamptz,timestamptz,interval,boolean)
    from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;
do $repair$
declare before_count bigint;
begin
    select count(*) into before_count from public.findings
        where rule_code='semantic.qw.password-spray' and status not in ('closed','false_positive');
    perform public.repair_spray721();
    if before_count<>(select count(*) from public.findings
        where rule_code='semantic.qw.password-spray' and status not in ('closed','false_positive')) then
        raise exception 'spray721_open_findings_changed';
    end if;
end $repair$;

revoke all on function public.password_live_pass721(jsonb,text,timestamptz),
    public.complete_password_live721(jsonb,text,bigint,timestamptz),
    public.read_live_spray721(jsonb,timestamptz),
    public.open_password_window721(jsonb,text,boolean,timestamptz,timestamptz,bigint,bigint,bigint[]) from public;
grant execute on function public.password_live_pass721(jsonb,text,timestamptz),
    public.complete_password_live721(jsonb,text,bigint,timestamptz),
    public.read_live_spray721(jsonb,timestamptz),
    public.open_password_window721(jsonb,text,boolean,timestamptz,timestamptz,bigint,bigint,bigint[]) to adlog_semantic_worker;
-- The fast transaction appends a fixed set of seed keys. Only the background
-- consumer takes the queue lock. A crash commits either the pages or the
-- publication and removal of the head, never an intermediate result.
create table public.ntlm_work721(
    scope_key text not null, live boolean not null, ticket bigint generated always as identity,
    plan jsonb not null, primary key(scope_key,live,ticket)
);
revoke all on public.ntlm_work721 from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

create function public.ntlm_work721(s jsonb,p_live boolean,p_ticket bigint,p_plan jsonb)
returns table(ticket bigint,plan jsonb,binding text,page integer,plan_hash text,resume jsonb)
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare k text:=public.password_threshold_scope418(s,'qw.password-spray');
    b public.finding_evidence_source_bindings:=public.password_v2_source_binding(s);
begin
    binding:=b.agent_id::text||':'||b.log_source_id::text;
    if p_ticket=0 and p_plan is not null then
        insert into public.ntlm_work721(scope_key,live,plan)
        values(k,p_live,p_plan||jsonb_build_object('binding',binding));
        return;
    end if;
    perform pg_advisory_xact_lock(hashtextextended('ntlm721:'||k||p_live,0));
    if p_ticket>0 then
        if p_plan is null then
            delete from public.ntlm_work721 w where w.scope_key=k and w.live=p_live and w.ticket=p_ticket;
        else
            update public.ntlm_work721 w set plan=p_plan||jsonb_build_object('binding',binding)
            where w.scope_key=k and w.live=p_live and w.ticket=p_ticket;
        end if;
        perform public.ntlm_stage702(s,p_live,0,null,null,null);
        return;
    end if;
    select w.ticket,w.plan into ticket,plan from public.ntlm_work721 w
        where w.scope_key=k and w.live=p_live order by w.ticket limit 1;
    if ticket is null then return; end if;
    select p.page,p.plan_hash,p.data->'resume' into page,plan_hash,resume from public.ntlm_pages702 p
        where p.scope_key=k and p.live=p_live order by p.page desc limit 1;
    return next;
end $$;

-- The first history scan has a special ten-minute floor. When it consists
-- solely of unfinished NTLM work, keep its deferred keys until the first
-- continuation. Either worker can claim this boundary under the lane lock.
create table public.ntlm_initial721(scope_key text primary key, end_id bigint not null, due jsonb not null);
revoke all on public.ntlm_initial721 from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;
create function public.ntlm_initial721(s jsonb,t timestamptz,p_end bigint)
returns boolean language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare k text:=public.password_threshold_scope418(s,'qw.password-spray');
    pending public.ntlm_initial721;
begin
    perform pg_advisory_xact_lock(hashtextextended('password-threshold:'||k||'qw.password-spray',0));
    if p_end is not null then
        if p_end<0 then
            delete from public.ntlm_initial721 where scope_key=k;
            return false;
        end if;
        update public.ntlm_initial721 set end_id=p_end where scope_key=k returning * into strict pending;
        insert into public.password_threshold_deferred539(scope_key,rule_id,live,native_id,due_at)
        select k,'qw.password-spray',false,d.native_id,d.due_at
        from jsonb_to_recordset(pending.due) d(native_id bigint,due_at timestamptz) on conflict do nothing;
        return false;
    end if;
    delete from public.ntlm_initial721 where scope_key=k returning * into pending;
    if found then
        delete from public.password_threshold_deferred539 d using jsonb_to_recordset(pending.due) a(native_id bigint,due_at timestamptz)
        where d.scope_key=k and d.rule_id='qw.password-spray' and not d.live and d.native_id=a.native_id and d.due_at=a.due_at;
        perform public.write_password_threshold_pass517(s,'qw.password-spray',pending.end_id,'current','[]');
    end if;
    if t is null or exists(select 1 from public.semantic_identity_attack_episodes_v301 e where e.scope_key=k
        and e.rule_id='qw.password-spray' and e.entity_key=repeat('0',64) and e.episode_key=repeat('0',64)
        and (e.password_state418->>'cursor')::bigint>0) then return false; end if;
    insert into public.ntlm_initial721
    select k,0,jsonb_agg(to_jsonb(a)) from (
        select native_id,due_at from public.password_threshold_deferred539
        where scope_key=k and rule_id='qw.password-spray' and not live and due_at<=t
        order by due_at,native_id limit 8192) a having count(*)>0;
    return found;
end $$;
revoke all on function public.ntlm_initial721(jsonb,timestamptz,bigint) from public;
grant execute on function public.ntlm_initial721(jsonb,timestamptz,bigint) to adlog_semantic_worker;

create function public.ntlm_absorbed721(s jsonb,ids bigint[])
returns jsonb language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
declare k text:=public.password_threshold_scope418(s,'qw.password-spray');
begin
    return (select coalesce(jsonb_agg(i.id),'[]') from unnest(ids) i(id)
        join public.semantic_identity_attack_episodes_v301 e on e.scope_key=k and e.rule_id='qw.password-spray'
            and e.entity_key=repeat('0',64) and e.episode_key=repeat('0',64)
            and i.id<=(e.password_state418->>'cursor')::bigint
        where not exists(select 1 from public.password_threshold_deferred539 d
            where d.scope_key=k and d.rule_id='qw.password-spray' and not d.live and d.native_id=i.id));
end $$;
revoke all on function public.ntlm_absorbed721(jsonb,bigint[]) from public;
grant execute on function public.ntlm_absorbed721(jsonb,bigint[]) to adlog_semantic_worker;

create function public.ntlm_states721(s jsonb,states jsonb)
returns void language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare k text:=public.password_threshold_scope418(s,'qw.password-spray');
    current_id bigint;
begin
    select (e.password_state418->>'cursor')::bigint into strict current_id
    from public.semantic_identity_attack_episodes_v301 e
    where e.scope_key=k and e.rule_id='qw.password-spray' and e.entity_key=repeat('0',64) and e.episode_key=repeat('0',64);
    perform public.write_password_threshold_pass517(s,'qw.password-spray',current_id,'current',states);
end $$;
revoke all on function public.ntlm_states721(jsonb,jsonb) from public;
grant execute on function public.ntlm_states721(jsonb,jsonb) to adlog_semantic_worker;

-- Revalidate only the original seed and correlation keys, including successes.
create function public.ntlm_inputs721(s jsonb,p_live boolean,keys721 jsonb)
returns table(native_id bigint,event_id integer,occurred_at_utc timestamptz,sha256 text,fields jsonb)
language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
declare k text:=public.password_threshold_scope418(s,'qw.password-spray');
    b public.finding_evidence_source_bindings:=public.password_v2_source_binding(s);
begin
    if jsonb_array_length(keys721)>8192 then raise exception 'ntlm_inputs721_page'; end if;
    return query select h.event_id,h.event_kind,h.time_created_utc,encode(h.source_sha256,'hex'),
        jsonb_build_object('TargetUserName',left(coalesce(h.method#>>'{$principals,TargetUserName}',h.fields->>'TargetUserName'),257),
            'Workstation',left(public.ntlm_station702(h.method,h.fields),257),
            'IpAddress',left(coalesce(h.method#>>'{$principals,IpAddress}',h.fields->>'IpAddress'),129),
            'Status',left(coalesce(h.outcome->>'Status',h.fields->>'Status',h.method->>'Status'),32),
            'domain_id',h.domain_id)
    from jsonb_array_elements(keys721) a cross join lateral (
        select e.* from public.password_threshold_inputs573 e
        where e.time_created_utc=(a.value->>0)::timestamptz and e.event_id=(a.value->>1)::bigint
          and e.event_kind in (4776,4625) and e.event_id>0
          and e.source_instance_id=s->>'source_instance_id'
          and (e.method->'$origin')-'agent_id'-'log_source_id'=s
          and e.method#>>'{$origin,agent_id}'=b.agent_id::text and e.method#>>'{$origin,log_source_id}'=b.log_source_id::text
        limit 1
    ) h where not exists(select 1 from public.password_threshold_deferred539 d
        where d.scope_key=k and d.rule_id='qw.password-spray' and d.live=p_live and d.native_id=h.event_id);
end $$;

-- Look ahead across storage and station boundaries before declaring a resume.
do $patch$
declare original text:=pg_get_functiondef('public.ntlm_history620(jsonb,jsonb,bigint,boolean,jsonb)'::regprocedure);
    patched text;
begin
    insert into public.password_restore721 values(original);
    patched:=replace(original,'keys702 jsonb:=','next_key jsonb; keys702 jsonb:=');
    patched:=replace(patched,'8192-jsonb_array_length(keys702)','8193-jsonb_array_length(keys702)');
    patched:=replace(patched,$old$                if jsonb_array_length(keys702)=8192 then
                    return jsonb_build_object('keys',keys702,'resume',jsonb_build_array(w.idx,part->-1->0,part->-1->1,storage));
                end if;$old$,$new$                if jsonb_array_length(keys702)>=8192 then
                    next_key:=coalesce(next_key,jsonb_build_array(w.idx,keys702->8191->0,keys702->8191->1,storage));
                    if jsonb_array_length(keys702)>8192 then
                        return jsonb_build_object('keys',keys702-8192,'resume',next_key);
                    end if;
                end if;$new$);
    if strpos(patched,'keys702-8192')=0 then raise exception 'ntlm_page721_shape'; end if;
    execute patched;
end $patch$;
revoke all on function public.ntlm_work721(jsonb,boolean,bigint,jsonb),public.ntlm_inputs721(jsonb,boolean,jsonb) from public;
grant execute on function public.ntlm_work721(jsonb,boolean,bigint,jsonb),public.ntlm_inputs721(jsonb,boolean,jsonb) to adlog_semantic_worker;

insert into public.schema_migrations(version,name) values(721,'password_live');
reset role;
commit;
