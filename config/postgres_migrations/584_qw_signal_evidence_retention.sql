begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_qw_signal_evidence_retention584'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=583 and name='qw_and_update_package_retention')
       or exists(select 1 from public.schema_migrations where version>=584) then
        raise exception 'qw_signal_evidence_retention584_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Preserve the lifecycle entry point, ownership, grants and cursor contract.
create table public.qw_signal_retention_restore584(definition text not null);
revoke all on public.qw_signal_retention_restore584 from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;
insert into public.qw_signal_retention_restore584
select pg_get_functiondef('public.prune_qw_signals583(timestamptz,integer,timestamptz,text)'::regprocedure);

-- For a threshold campaign, publication intentionally samples events. Require
-- its own cumulative episode, the finding's summary and the retained sample.
-- Other QW documents need a full, hash-matched copy of EVERY referenced event.
-- A reference alone can point to an already expired source.
create function public.qw_finding_proven584(p_finding bigint,p_scenario uuid,p_doc jsonb)
returns boolean language plpgsql stable set search_path=pg_catalog,pg_temp as $$
declare
    facts jsonb:=p_doc#>'{password_threshold_context,facts}';
    saved jsonb;
    summary jsonb;
begin
    if jsonb_typeof(p_doc->'evidence_refs') is distinct from 'array'
       or jsonb_array_length(p_doc->'evidence_refs') not between 1 and 256 then
        return false;
    end if;
    if p_doc ? 'password_threshold_context' then
        select c.facts,f.password_threshold_facts418 into saved,summary
        from public.problem_campaign_sources444 c
        join public.findings f on f.id=c.finding_id
        where c.scenario_id=p_scenario and c.finding_id=p_finding
          and f.rule_code='semantic.'||(p_doc->>'rule_id')
          and f.rule_code in ('semantic.qw.password-brute-force','semantic.qw.password-spray');
        if not found then return false; end if;
        -- Publication keeps one cumulative snapshot per scenario (444), but
        -- only a bounded sample of events for the entire finding (418/557).
        -- A different source's snapshot cannot cover this episode.
        return case p_doc->>'rule_id'
                   when 'qw.password-spray' then saved->>'source'=facts->>'source'
                   else saved->>'account'=facts->>'account' and saved->>'domain_id'=facts->>'domain_id'
               end
           and (facts->>'attempts')::bigint>0
           and (saved->>'attempts')::bigint>=(facts->>'attempts')::bigint
           and (summary->>'attempts')::bigint>=(facts->>'attempts')::bigint
           and (saved->>'first')::timestamptz<=(facts->>'first')::timestamptz
           and (saved->>'last')::timestamptz>=(facts->>'last')::timestamptz
           and (summary->>'first')::timestamptz<=(facts->>'first')::timestamptz
           and (summary->>'last')::timestamptz>=(facts->>'last')::timestamptz
           and (facts->>'password_success'='false' or (summary->>'password_success'='true'
               and exists(select 1 from public.finding_event_copies337 success
                          where success.finding_id=p_finding and success.evidence_role='semantic_scenario'
                            and success.event_kind=4624)))
           and exists(
               select 1 from public.finding_event_copies337 e
               where e.finding_id=p_finding and e.evidence_role='semantic_scenario'
                 and e.event_kind in (4625,4776,4771)
                 and e.time_created_utc between (summary->>'first')::timestamptz and (summary->>'last')::timestamptz
           );
    end if;
    return not exists(
        select 1 from jsonb_array_elements(p_doc->'evidence_refs') ref
        where ref->>'storage_kind' is distinct from 'core_event'
           or not exists(
               select 1 from public.finding_event_copies337 e
               where e.finding_id=p_finding and e.evidence_role='semantic_scenario'
                 and e.event_id=case when ref->>'native_id' ~ '^[1-9][0-9]{0,18}$'
                     and pg_input_is_valid(ref->>'native_id','bigint') then (ref->>'native_id')::bigint end
                 and encode(e.source_sha256,'hex')=ref->>'sha256'
           )
    );
exception when data_exception then
    -- A malformed historical claim must neither authorize deletion nor stop the page.
    return false;
end $$;
revoke all on function public.qw_finding_proven584(bigint,uuid,jsonb)
    from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

create or replace function public.prune_qw_signals583(
    p_cutoff timestamptz,
    p_limit integer,
    p_after_time timestamptz,
    p_after_id text
)
returns table(
    scanned integer,
    deleted bigint,
    kept bigint,
    busy integer,
    next_time timestamptz,
    next_id text,
    jobs_deleted bigint,
    results_deleted bigint,
    steps_deleted bigint,
    contributions_deleted bigint
)
language plpgsql security definer set search_path=pg_catalog,pg_temp set lock_timeout='500ms' as $$
declare
    v_locked_ids text[];
    v_eligible_ids text[];
    v_locked integer;
    v_next_time timestamptz;
    v_next_id text;
begin
    if p_cutoff is null or not isfinite(p_cutoff) or p_cutoff>statement_timestamp()
       or p_limit is null or p_limit not between 1 and 10000
       or p_after_time is null or p_after_id is null then
        raise exception 'qw_signal_retention583_batch_invalid' using errcode='22023';
    end if;

    scanned:=0;
    deleted:=0;
    kept:=0;
    busy:=0;
    next_time:=p_after_time;
    next_id:=p_after_id;
    jobs_deleted:=0;
    results_deleted:=0;
    steps_deleted:=0;
    contributions_deleted:=0;

    with page as materialized (
        select q.created_at,q.signal_id,q.ctid as tid
        from public.semantic_qw_signals q
        where q.created_at<p_cutoff
          and (q.created_at,q.signal_id)>(p_after_time,p_after_id)
        order by q.created_at,q.signal_id
        limit p_limit
    ), locked as materialized (
        select q.signal_id
        from page p
        join public.semantic_qw_signals q on q.ctid=p.tid
        for update of q skip locked
    )
    select (select count(*) from page),p.created_at,p.signal_id,array(select signal_id from locked)
    into scanned,v_next_time,v_next_id,v_locked_ids
    from (select 1) one left join lateral (
        select * from page order by created_at desc,signal_id desc limit 1
    ) p on true;

    if scanned=0 then
        return next;
        return;
    end if;

    next_time:=v_next_time;
    next_id:=v_next_id;
    v_locked:=cardinality(v_locked_ids);
    busy:=scanned-v_locked;
    if v_locked=0 then
        return next;
        return;
    end if;

    -- The parent lock excludes new FK links. Also lock the jobs themselves:
    -- a concurrent requeue can change status without changing the FK.
    with locked_jobs as materialized (
        select j.job_id,j.qw_signal_id
        from public.semantic_risk_evaluation_jobs j
        where j.qw_signal_id=any(v_locked_ids)
          and (j.evaluation_status='completed'
               or (j.evaluation_status='quarantined' and j.attempt_count>=j.max_attempts
                   and j.updated_at<p_cutoff
                   and not exists(select 1 from public.semantic_risk_evaluation_results r where r.job_id=j.job_id)))
          and not exists(select 1 from public.semantic_finding_publications fp where fp.first_job_id=j.job_id)
        for update of j skip locked
    ), links as materialized (
        select st.qw_signal_id,st.scenario_id from public.semantic_scenario_steps st
        where st.qw_signal_id=any(v_locked_ids)
        union
        select rc.qw_signal_id,rc.scenario_id from public.semantic_risk_contributions rc
        where rc.qw_signal_id=any(v_locked_ids)
        union
        select j.qw_signal_id,r.scenario_id from locked_jobs j
        join public.semantic_risk_evaluation_results r on r.job_id=j.job_id
        where r.scenario_id is not null
    ), scenarios as materialized (
        select sc.scenario_id,sc.last_seen_utc,sc.evidence_state
        from public.semantic_security_scenarios sc
        where sc.scenario_id in (select scenario_id from links)
        for update of sc skip locked
    )
    select array_agg(s.signal_id)
    into v_eligible_ids
    from public.semantic_qw_signals s
    where s.signal_id=any(v_locked_ids)
      and not exists(
          select 1 from public.semantic_risk_evaluation_jobs j
          where j.qw_signal_id=s.signal_id and j.job_id not in (select job_id from locked_jobs)
      )
      and not exists(
          select 1 from public.semantic_file_acl_portions p
          where p.signal_id=s.signal_id
      )
      and (s.password_scope_digest is null
           or (
               s.document_json#>>'{password_context,pin}' is not null
               and s.document_json#>>'{password_context,episode_key}' is not null
               and not exists(
                   select 1 from public.semantic_password_episode_budgets b
                   where b.scope_digest=s.password_scope_digest
                     and b.pin=s.document_json#>>'{password_context,pin}'
                     and b.episode_key=s.document_json#>>'{password_context,episode_key}'
                     and (not b.frozen or b.barrier_unresolved)
               )
           ))
      and not exists(
          select 1
          from links l
          left join scenarios sc on sc.scenario_id=l.scenario_id
          left join public.semantic_finding_publications fp on fp.scenario_id=l.scenario_id
          left join public.findings f on f.id=fp.finding_id
          where l.qw_signal_id=s.signal_id
            and (
                sc.scenario_id is null
                or exists(
                    select 1 from public.notification_outbox o
                    where o.object_kind='semantic_finding'
                      and o.object_id=l.scenario_id
                      and o.state in ('pending','sending','retry')
                )
                or exists(
                    select 1 from public.notification_deferred560 d
                    where d.object_kind='semantic_finding' and d.object_id=l.scenario_id
                )
                or case
                    when fp.scenario_id is null then sc.last_seen_utc>=p_cutoff
                    when f.id is null then true
                    when f.status in ('closed','false_positive','risk_accepted','suppressed')
                        then sc.last_seen_utc>=p_cutoff
                    else sc.evidence_state is distinct from 'ready'
                        or public.qw_finding_proven584(f.id,l.scenario_id,s.document_json) is not true
                end
            )
      );

    if v_eligible_ids is null or cardinality(v_eligible_ids)=0 then
        kept:=v_locked;
        return next;
        return;
    end if;

    perform set_config('sli.qw_signal_retention583','on',true);

    delete from public.semantic_risk_contributions
    where qw_signal_id=any(v_eligible_ids);
    get diagnostics contributions_deleted=row_count;

    delete from public.semantic_scenario_steps
    where qw_signal_id=any(v_eligible_ids);
    get diagnostics steps_deleted=row_count;

    delete from public.semantic_risk_evaluation_results r
    using public.semantic_risk_evaluation_jobs j
    where r.job_id=j.job_id
      and j.qw_signal_id=any(v_eligible_ids);
    get diagnostics results_deleted=row_count;

    delete from public.semantic_risk_evaluation_jobs
    where qw_signal_id=any(v_eligible_ids);
    get diagnostics jobs_deleted=row_count;

    delete from public.semantic_qw_signals
    where signal_id=any(v_eligible_ids);
    get diagnostics deleted=row_count;

    perform set_config('sli.qw_signal_retention583','off',true);

    kept:=v_locked-deleted;
    return next;
end $$;

insert into public.schema_migrations(version,name) values(584,'qw_signal_evidence_retention');
reset role;
commit;
