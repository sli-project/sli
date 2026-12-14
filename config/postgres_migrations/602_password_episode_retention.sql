begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_episode_retention602'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=601 and name='dc_firewall_audit')
       or exists(select 1 from public.schema_migrations where version>=602) then
        raise exception 'password_episode_retention602_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- The ledger survives retention. Keep one private receipt per closed
-- ledger, never signal bodies or event IDs. Receipt and insert fence stay
-- in place on downgrade, just like the hot admission fence in 548.
create table if not exists public.password_retired602(
    scope_digest bytea not null, pin text not null, episode_key text not null,
    removed integer not null check(removed between 1 and 255),
    retired_at timestamptz not null default statement_timestamp(),
    primary key(scope_digest,pin,episode_key)
);
do $guard$
declare rel constant regclass:='public.password_retired602'::regclass;
begin
    if (select relowner from pg_class where oid=rel) is distinct from 'adlog_storage_owner'::regrole then
        raise exception 'password_receipts_invalid602' using errcode='55000';
    end if;
    lock table public.password_retired602 in access exclusive mode;
    if not exists(select from pg_class where oid=rel and relkind='r' and relpersistence='p'
           and relowner='adlog_storage_owner'::regrole and not relrowsecurity and not relispartition)
       or exists(select from pg_class c cross join lateral aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
           where c.oid=rel and a.grantee<>c.relowner)
       or exists(select from pg_attribute where attrelid=rel and attacl is not null)
       or (select array_agg(attname||':'||format_type(atttypid,atttypmod) order by attnum)
             from pg_attribute where attrelid=rel and attnum>0 and not attisdropped
               and attnotnull and attgenerated='' and attidentity='') is distinct from
              array['scope_digest:bytea','pin:text','episode_key:text','removed:integer','retired_at:timestamp with time zone']
       or (select count(*) from pg_attribute where attrelid=rel and attnum>0)<>5
       or not exists(select from pg_constraint where conrelid=rel and contype='p' and convalidated
            and conkey=array[1,2,3]::smallint[])
       or not exists(select from pg_constraint where conrelid=rel and contype='c' and convalidated
            and conkey=array[4]::smallint[] and pg_get_expr(conbin,conrelid)='((removed >= 1) AND (removed <= 255))')
       or exists(select from pg_attrdef where adrelid=rel and (adnum<>5 or pg_get_expr(adbin,adrelid)<>'statement_timestamp()'))
       or not exists(select from pg_attrdef where adrelid=rel and adnum=5)
       or exists(select from pg_trigger where tgrelid=rel and not tgisinternal)
       or exists(select from pg_rewrite where ev_class=rel)
    then raise exception 'password_receipts_invalid602' using errcode='55000'; end if;
end $guard$;

create or replace function public.reject_retired_password602() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $fence$
begin
    if exists(select from public.password_retired602 r
       where r.scope_digest=new.password_scope_digest and r.pin=new.document_json#>>'{password_context,pin}'
         and r.episode_key=new.document_json#>>'{password_context,episode_key}') then
        raise exception 'password_episode_retired602' using errcode='55000';
    end if;
    return null;
end $fence$;
revoke all on function public.reject_retired_password602() from public,adlog_user,
    adlog_semantic_worker,adlog_storage_worker,adlog_storage_lifecycle_delete;
create or replace trigger password_retired_fence602 after insert on public.semantic_qw_signals
    for each row when (new.document_json ? 'password_context') execute function public.reject_retired_password602();

-- Scan the finite pre-418 ledger, without repurposing "frozen" (a budget
-- failure) or trusting age alone. Only the cursor survives an interrupted
-- proof. Advancing it in an earlier transaction prevents one oversized or
-- busy episode from starving the rest. No source key leaves the owner.
create table public.password_retention_cursor602(
    singleton boolean primary key check(singleton),
    scope_digest bytea not null default ''::bytea,
    pin text not null default '', episode_key text not null default '',
    ticket uuid, due_at timestamptz not null default '-infinity'
);
insert into public.password_retention_cursor602(singleton) values(true);
revoke all on public.password_retention_cursor602 from public,adlog_user,adlog_semantic_worker,
    adlog_storage_worker,adlog_storage_lifecycle_delete;

create function public.prune_password_episode602(p_cutoff timestamptz,p_ticket uuid)
returns table(outcome text,ticket uuid,removed integer)
language plpgsql security definer set search_path=pg_catalog,pg_temp set lock_timeout='25ms' as $$
declare
    cur public.password_retention_cursor602;
    b public.semantic_password_episode_budgets;
    cp public.semantic_password_checkpoints;
    selected record;
    signals text[];
    jobs uuid[];
    scenario uuid;
    anchor text;
    finding bigint;
    refs integer;
    prior text;
    step integer:=0;
    endpoint jsonb;
    part_count integer:=0;
    xml_bytes bigint:=0;
    total integer;
begin
    if p_cutoff is null or not isfinite(p_cutoff) or p_cutoff>statement_timestamp()
       or (p_cutoff<=(select cutoff from public.hot_processing_watermark548 where singleton)) is not true
       or (select setting::integer from pg_settings where name='statement_timeout') not between 1 and 2000 then
        raise exception 'password_episode_retention602_limits' using errcode='22023';
    end if;
    outcome:='held'; removed:=0;
    select * into cur from public.password_retention_cursor602 where singleton for update nowait;
    if p_ticket is null then
        if cur.due_at>statement_timestamp() then outcome:='idle'; return next; return; end if;
        -- A small index-ordered page even if all remaining ledgers are
        -- ineligible. Revisit skipped rows at most once a day.
        for selected in
            select l.scope_digest,l.pin,l.episode_key,l.reserved_portions,l.frozen,l.predecessor_episode_key,
                   l.successor_episode_key,l.last_admitted_as_of,l.admitted_revision
            from public.semantic_password_episode_budgets l
            where (l.scope_digest,l.pin,l.episode_key)>(cur.scope_digest,cur.pin,cur.episode_key)
            order by l.scope_digest,l.pin,l.episode_key limit 32
        loop
            outcome:='advanced';
            if selected.frozen is not false or (selected.reserved_portions>=2) is not true or selected.predecessor_episode_key is not null
               or selected.successor_episode_key is not null or selected.last_admitted_as_of is null
               or selected.last_admitted_as_of>=p_cutoff then continue; end if;
            if not exists(select from public.password_retired602 r
                 where (r.scope_digest,r.pin,r.episode_key)=(selected.scope_digest,selected.pin,selected.episode_key))
               and exists(select 1 from public.semantic_password_checkpoints c
               where (c.scope_digest,c.pin)=(selected.scope_digest,selected.pin)
                 and c.state_revision>selected.admitted_revision
                 and c.active_token=c.last_observed_token
                 and least(c.watermark,c.last_successful_cutoff)>selected.last_admitted_as_of+interval '10 minutes'
                 and c.last_successful_cutoff is not null and c.watermark is not null)
               and exists(select 1 from public.semantic_qw_signals q
                  where q.password_scope_digest=selected.scope_digest
                    and q.document_json#>>'{password_context,pin}'=selected.pin
                    and q.document_json#>>'{password_context,episode_key}'=selected.episode_key offset 1) then
                outcome:='candidate'; ticket:=gen_random_uuid(); exit;
            end if;
        end loop;
        if outcome='held' then
            update public.password_retention_cursor602 c set scope_digest=''::bytea,pin='',episode_key='',ticket=null,
                due_at=statement_timestamp()+interval '1 day' where singleton;
            outcome:='complete';
        else
            update public.password_retention_cursor602 c set scope_digest=selected.scope_digest,pin=selected.pin,
                episode_key=selected.episode_key,ticket=prune_password_episode602.ticket where singleton;
        end if;
        return next; return;
    end if;

    if cur.ticket is distinct from p_ticket then outcome:='stale'; return next; return; end if;
    update public.password_retention_cursor602 set ticket=null where singleton;
    select * into cp from public.semantic_password_checkpoints c
        where (c.scope_digest,c.pin)=(cur.scope_digest,cur.pin) for share nowait;
    if not found then return next; return; end if;
    select * into b from public.semantic_password_episode_budgets l
        where (l.scope_digest,l.pin,l.episode_key)=(cur.scope_digest,cur.pin,cur.episode_key) for update nowait;
    if not found or b.frozen is not false or b.barrier_unresolved is not false or b.predecessor_episode_key is not null or b.successor_episode_key is not null
       or b.reserved_portions<2 or b.last_admitted_as_of is null or b.last_admitted_as_of>=p_cutoff
       or (cp.state_revision>b.admitted_revision and cp.active_token=cp.last_observed_token) is not true
       or cp.watermark is null or cp.last_successful_cutoff is null
       or least(cp.watermark,cp.last_successful_cutoff)<=b.last_admitted_as_of+interval '10 minutes'
       or (least(cp.watermark,cp.last_successful_cutoff)>(b.last_admitted_endpoint->>'at')::timestamptz
              +interval '10 minutes') is not true
       or cp.scope_json is distinct from b.scope_json or cp.execution_json is distinct from b.execution_json
       or jsonb_typeof(cp.state_document->'episodes') is distinct from 'array'
       or exists(select from public.password_state_episodes385(cp.state_document) e where e->>'key'=b.episode_key)
       or exists(select from public.password_episode_checks384 p
                 where (p.scope_digest,p.pin,p.episode_key)=(b.scope_digest,b.pin,b.episode_key))
       or exists(select from public.semantic_password_episode_budgets other
                 where (other.scope_digest,other.pin,other.entity)=(b.scope_digest,b.pin,b.entity) and other.barrier_unresolved)
       then return next; return; end if;
    if not pg_try_advisory_xact_lock(public.password_v2_entity_key(b.scope_digest,b.pin,b.entity)) then
        outcome:='busy'; return next; return;
    end if;

    select array_agg(q.signal_id) into signals from (
        select s.signal_id from public.semantic_qw_signals s
        where s.password_scope_digest=b.scope_digest and s.document_json#>>'{password_context,pin}'=b.pin
          and s.document_json#>>'{password_context,episode_key}'=b.episode_key
        order by s.signal_id limit 257 for update nowait
    ) q;
    if cardinality(signals) is distinct from b.reserved_portions
       or exists(select from public.semantic_qw_signals q where q.signal_id=any(signals)
         and (q.created_at>=p_cutoff or q.evaluation_mode<>'enabled'
           or ((q.document_json->>'occurred_at_utc')::timestamptz<p_cutoff) is not true
           or ((q.document_json->>'received_at_utc')::timestamptz<p_cutoff) is not true
           or q.signal_id<>encode(sha256(convert_to(public.password_v2_json_compact(q.document_json-'received_at_utc'),'UTF8')),'hex')))
       or exists(select from public.semantic_file_acl_portions p where p.signal_id=any(signals))
       then return next; return; end if;

    -- Require exactly one completed, enabled and observed result per part,
    -- one published scenario, and the original first job among those results.
    perform 1 from public.semantic_risk_evaluation_jobs j where j.qw_signal_id=any(signals) for update nowait;
    get diagnostics total=row_count;
    if total<>cardinality(signals) then return next; return; end if;
    perform 1 from public.semantic_risk_evaluation_results r join public.semantic_risk_evaluation_jobs j using(job_id)
       where j.qw_signal_id=any(signals) for update of r nowait;
    select r.scenario_id,array_agg(j.job_id) into scenario,jobs
      from public.semantic_risk_evaluation_jobs j join public.semantic_risk_evaluation_results r using(job_id)
      where j.qw_signal_id=any(signals) and j.source_kind='qw_signal' and j.source_reference=j.qw_signal_id
        and j.evaluation_status='completed' and j.completed_at<p_cutoff and j.updated_at<p_cutoff
        and j.evaluation_mode='enabled' and r.evaluation_mode='enabled' and r.conclusion_state='observed'
      group by r.scenario_id having count(distinct j.qw_signal_id)=cardinality(signals);
    if scenario is null then return next; return; end if;
    select fp.finding_id,j.qw_signal_id into finding,anchor
      from public.semantic_security_scenarios sc join public.semantic_finding_publications fp using(scenario_id)
      join public.findings f on f.id=fp.finding_id
      join public.semantic_risk_evaluation_jobs j on j.job_id=fp.first_job_id
      where sc.scenario_id=scenario and j.job_id=any(jobs)
        and sc.evidence_state='ready' and sc.last_seen_utc<p_cutoff
        and sc.scenario_kind=b.execution_json->>'rule_id' and f.rule_code='semantic.'||sc.scenario_kind
        and sc.strict_keys_json->>'episode'=b.episode_key and sc.strict_keys_json->>'entity'=b.entity
        and sc.partition_key=encode(b.scope_digest,'hex')
        and f.status in ('closed','false_positive','risk_accepted','suppressed')
      for update of sc,f nowait;
    if not found then return next; return; end if;
    if (select count(distinct s.qw_signal_id) from public.semantic_scenario_steps s where s.scenario_id=scenario and s.qw_signal_id=any(signals))<>cardinality(signals)
       or (select count(distinct r.qw_signal_id) from public.semantic_risk_contributions r where r.scenario_id=scenario and r.qw_signal_id=any(signals))<>cardinality(signals)
       or exists(select from public.semantic_finding_publications p where p.first_job_id=any(jobs) and p.scenario_id<>scenario)
       or exists(select from public.semantic_scenario_steps s where s.qw_signal_id=any(signals) and s.scenario_id is distinct from scenario)
       or exists(select from public.semantic_risk_contributions r where r.qw_signal_id=any(signals) and r.scenario_id is distinct from scenario)
       or exists(select from public.notification_outbox n where n.object_kind='semantic_finding' and n.object_id=scenario
                 and n.state in ('pending','sending','retry'))
       or exists(select from public.notification_deferred560 n where n.object_kind='semantic_finding' and n.object_id=scenario)
       then return next; return; end if;

    -- Verify the immutable chain and the durable, independently scoped copy
    -- for EVERY part, including the one that will remain as the anchor.
    -- The producer's session-bound decoder stays private to that login.
    -- Recheck committed immutable identities, totals and the ordered chain
    -- without opening any native source or exercising producer privileges.
    if b.scope_digest is distinct from public.password_v2_scope_key(b.scope_json)
       or b.pin is distinct from encode(public.password_v2_scope_key(b.execution_json),'hex')
       or b.episode_key is distinct from public.password_v2_episode_key(b.pin,b.coverage_epoch,b.entity,b.seed)
       or cp.owner_domain_id is null or b.execution_json->'scope' is distinct from b.scope_json
       or cp.state_document->>'pin' is distinct from b.pin
       or (cp.state_document->>'watermark')::timestamptz is distinct from cp.watermark then return next; return; end if;
    for selected in
        select part->>'emission_id' emission,part->>'previous_id' previous,(part->>'sequence')::integer seq,
               (part->>'portion_index')::integer idx,(part->>'portion_total')::integer parts,
               public.password_v2_tuple(b.scope_json,part#>'{occurrences,0}') head,
               public.password_v2_tuple(b.scope_json,part#>'{occurrences,-1}') tail,
               (select sum((w->>3)::bigint) from jsonb_array_elements(part->'occurrences') w) bytes,
               part->>'entity' entity,part->>'root_id' root,(part->>'epoch')::bigint epoch
          from public.semantic_qw_signals q cross join lateral (select q.document_json->'password_context' part) p
          where q.signal_id=any(signals) order by seq,idx
    loop
        if selected.entity is distinct from b.entity or selected.root is distinct from b.root_id
           or selected.epoch is distinct from b.coverage_epoch then return next; return; end if;
        if selected.idx=0 then
            if part_count<>0 or selected.seq is distinct from step+1 or selected.previous is distinct from prior
               or selected.head is distinct from coalesce(endpoint,b.seed)
               or (step=0 and selected.emission is distinct from b.root_id) then return next; return; end if;
            step:=selected.seq; prior:=selected.emission; part_count:=selected.parts;
        end if;
        if selected.idx is distinct from selected.parts-part_count or selected.seq is distinct from step
           or selected.emission is distinct from prior then return next; return; end if;
        endpoint:=selected.tail; xml_bytes:=xml_bytes+selected.bytes; part_count:=part_count-1;
    end loop;
    if step is distinct from b.last_sequence or part_count is distinct from 0 or prior is distinct from b.last_emission_id
       or endpoint is distinct from b.last_admitted_endpoint or xml_bytes is distinct from b.reserved_xml_bytes then
        return next; return;
    end if;
    if exists(select from public.semantic_qw_signals q where q.signal_id=any(signals)
              and public.qw_finding_proven584(finding,scenario,q.document_json) is not true)
       then return next; return; end if;
    perform 1 from public.semantic_qw_signals q
      cross join lateral jsonb_array_elements(q.document_json#>'{password_context,occurrences}') x(w)
      join public.finding_evidence_refs h on h.finding_id=finding and h.evidence_role='semantic_scenario'
        and h.installation_id=(b.scope_json->>'installation_id')::uuid and h.plugin_id=b.scope_json->>'plugin_id'
        and h.source_instance_id=b.scope_json->>'source_instance_id'
        and h.source_generation=b.scope_json->>'source_generation' and h.collection_scope_id=b.scope_json->>'collection_scope_id'
        and h.storage_kind='core_event' and h.native_id=w->>0 and h.sha256=w->>1
      join public.finding_event_copies337 e on e.finding_id=h.finding_id and e.event_id=(w->>0)::bigint
        and e.evidence_role=h.evidence_role and encode(e.source_sha256,'hex')=h.sha256
        and e.time_created_utc=(w->>2)::timestamptz and e.domain_id=cp.owner_domain_id
        and e.event_kind in (4624,4625,4771,4776)
        and e.method->>'$channel'='Security' and e.method->>'$provider'='Microsoft-Windows-Security-Auditing'
        and (e.method->'$origin')-'agent_id'-'log_source_id'=b.scope_json
      where q.signal_id=any(signals) and exists(
          select from public.finding_evidence_source_bindings z
          join pg_roles login on login.oid=z.principal_oid and login.rolname=z.principal_name
          where z.agent_id::text=e.method#>>'{$origin,agent_id}' and z.installation_id=h.installation_id
            and z.plugin_id=h.plugin_id and z.source_instance_id=h.source_instance_id
            and z.source_generation=h.source_generation and z.collection_scope_id=h.collection_scope_id
            and z.storage_kind='core_event' and public.semantic_source_active320(z.agent_id,z.plugin_id,'Security')
          for share of z nowait)
      for share of e nowait;
    get diagnostics refs=row_count;
    if refs<>b.reserved_ref_occurrences then return next; return; end if;

    signals:=array_remove(signals,anchor);
    insert into public.password_retired602(scope_digest,pin,episode_key,removed)
        values(b.scope_digest,b.pin,b.episode_key,cardinality(signals));
    perform set_config('sli.qw_signal_retention583','on',true);
    delete from public.semantic_risk_contributions where qw_signal_id=any(signals);
    delete from public.semantic_scenario_steps where qw_signal_id=any(signals);
    delete from public.semantic_risk_evaluation_results r using public.semantic_risk_evaluation_jobs j
        where r.job_id=j.job_id and j.qw_signal_id=any(signals);
    delete from public.semantic_risk_evaluation_jobs where qw_signal_id=any(signals);
    delete from public.semantic_qw_signals where signal_id=any(signals);
    get diagnostics removed=row_count;
    if removed<>cardinality(signals) then raise exception 'password_retention_incomplete602'; end if;
    perform set_config('sli.qw_signal_retention583','off',true);
    outcome:='retired'; return next;
exception when lock_not_available then outcome:='busy'; removed:=0; ticket:=null; return next;
end $$;
revoke all on function public.prune_password_episode602(timestamptz,uuid) from public,
    adlog_user,adlog_semantic_worker,adlog_storage_worker;
grant execute on function public.prune_password_episode602(timestamptz,uuid) to adlog_storage_lifecycle_delete;
reset role;
insert into public.schema_migrations(version,name) values(602,'password_episode_retention');
commit;
