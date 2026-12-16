begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_qw_signal_prune_fixes623'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=622 and name='workstation_protection')
       or exists(select 1 from public.schema_migrations where version>=623)
       or to_regprocedure('public.prune_qw_signals583(timestamptz,integer,timestamptz,text)') is null
       or to_regprocedure('public.password_schedule_episode384()') is null
       or to_regprocedure('public.qw_finding_proven623(bigint,uuid,jsonb)') is not null then
        raise exception 'qw_signal_prune_fixes623_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Preserve the pre-623 definitions for exact rollback parity.
create table public.qw_signal_retention_restore623(
    signature regprocedure primary key,
    definition text not null
);
revoke all on public.qw_signal_retention_restore623
    from public,adlog_user,adlog_storage_worker,adlog_semantic_worker,adlog_storage_lifecycle_delete;
insert into public.qw_signal_retention_restore623(signature,definition)
values
    ('public.prune_qw_signals583(timestamptz,integer,timestamptz,text)'::regprocedure,
     pg_get_functiondef('public.prune_qw_signals583(timestamptz,integer,timestamptz,text)'::regprocedure)),
    ('public.password_schedule_episode384()'::regprocedure,
     pg_get_functiondef('public.password_schedule_episode384()'::regprocedure));

-- Allow completed first_job_id anchor jobs of closed findings to detach their
-- qw_signal_id FK while preserving the immutable publication, result, job row,
-- idempotency_key, and original 64-hex signal_id in source_reference.
alter table public.semantic_risk_evaluation_jobs
    drop constraint semantic_risk_evaluation_source,
    add constraint semantic_risk_evaluation_source check (
        (source_kind='canonical_action' and canonical_action_id is not null
            and correlation_candidate_id is null and control_health_id is null and detection_match_id is null
            and qw_signal_id is null and source_reference=canonical_action_id::text)
        or (source_kind='correlation_candidate' and correlation_candidate_id is not null
            and canonical_action_id is null and control_health_id is null and detection_match_id is null
            and qw_signal_id is null and source_reference=correlation_candidate_id::text)
        or (source_kind='control_health' and control_health_id is not null
            and canonical_action_id is null and correlation_candidate_id is null and detection_match_id is null
            and qw_signal_id is null and source_reference=control_health_id::text)
        or (source_kind='detection_match' and detection_match_id is not null
            and canonical_action_id is null and correlation_candidate_id is null and control_health_id is null
            and qw_signal_id is null and source_reference=detection_match_id)
        or (source_kind='qw_signal'
            and canonical_action_id is null and correlation_candidate_id is null
            and control_health_id is null and detection_match_id is null
            and (
                (qw_signal_id is not null and source_reference=qw_signal_id)
                or (qw_signal_id is null and evaluation_status='completed' and source_reference ~ '^[a-f0-9]{64}$')
            ))
    );

-- SECURITY INVOKER so current_user enforces that only lifecycle retention
-- (executing as adlog_storage_owner under an adlog_storage_lifecycle_delete
-- session with the retention GUC set) may detach a closed-finding anchor job.
create or replace function public.guard_qw_job_signal_detach623() returns trigger
language plpgsql set search_path=pg_catalog,pg_temp as $$
begin
    if tg_op='INSERT' then
        if new.source_kind='qw_signal' and new.qw_signal_id is null then
            raise exception 'qw_job_signal_required623' using errcode='23514';
        end if;
        return new;
    end if;
    if (new.source_kind='qw_signal' or old.source_kind='qw_signal') and new.qw_signal_id is distinct from old.qw_signal_id then
        if old.qw_signal_id is not null
           and new.qw_signal_id is null
           and old.evaluation_status='completed'
           and new.evaluation_status='completed'
           and (new.policy_id,new.policy_version,new.source_kind,new.source_reference,new.evaluation_mode,new.idempotency_key)
               is not distinct from (old.policy_id,old.policy_version,old.source_kind,old.source_reference,old.evaluation_mode,old.idempotency_key)
           and current_user='adlog_storage_owner'
           and pg_has_role(session_user,'adlog_storage_lifecycle_delete','MEMBER')
           and current_setting('sli.qw_signal_retention583',true)='on'
           and exists(
               select 1
               from public.semantic_finding_publications fp
               join public.findings f on f.id=fp.finding_id
               where fp.first_job_id=old.job_id
                 and f.status in ('closed','false_positive','risk_accepted','suppressed')
           )
           and not exists(
               select 1
               from public.semantic_finding_publications fp
               left join public.findings f on f.id=fp.finding_id
               where fp.first_job_id=old.job_id
                 and (f.id is null or f.status not in ('closed','false_positive','risk_accepted','suppressed'))
           ) then
            return new;
        end if;
        raise exception 'qw_job_signal_detach_denied623' using errcode='42501';
    end if;
    return new;
end $$;
revoke all on function public.guard_qw_job_signal_detach623()
    from public,adlog_user,adlog_storage_worker,adlog_semantic_worker,adlog_storage_lifecycle_delete;
create or replace trigger qw_job_signal_detach_guard623
    before insert or update on public.semantic_risk_evaluation_jobs
    for each row execute function public.guard_qw_job_signal_detach623();

-- Skip password_v2 replay check rescheduling when lifecycle retention detaches
-- a completed anchor job belonging to a frozen, barrier-resolved episode.
create or replace function public.password_schedule_episode384() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare k bytea; p text; e text; d jsonb; previous public.semantic_password_episode_budgets; freeze_before bigint;
begin
    if tg_table_name='semantic_risk_evaluation_jobs'
       and current_user='adlog_storage_owner'
       and pg_has_role(session_user,'adlog_storage_lifecycle_delete','MEMBER')
       and current_setting('sli.qw_signal_retention583',true)='on' then
        if tg_op='DELETE' then
            return null;
        elsif tg_op='UPDATE' then
            if old.qw_signal_id is not null and new.qw_signal_id is null then
                return null;
            end if;
        end if;
    end if;
    if tg_table_name='semantic_password_episode_budgets' then
        k:=new.scope_digest; p:=new.pin; e:=new.episode_key;
        if tg_op='UPDATE' then
            previous:=old;
            if not old.frozen and new.frozen and new.last_sequence>0 then freeze_before:=old.admitted_revision; end if;
        end if;
    elsif tg_table_name='semantic_qw_signals' then
        d:=new.document_json;
    else
        select q.document_json into d from public.semantic_qw_signals q
            where q.signal_id=coalesce(new.qw_signal_id,old.qw_signal_id);
    end if;
    if tg_table_name<>'semantic_password_episode_budgets' then
        if not public.password_v2_managed(d) then return null; end if;
        k:=public.password_v2_scope_key(d#>'{evidence_refs,0,scope}');
        p:=d#>>'{password_context,pin}'; e:=d#>>'{password_context,episode_key}';
    end if;
    insert into public.password_episode_checks384 as q(scope_digest,pin,episode_key,previous_ledger,freeze_revision)
        values(k,p,e,previous,freeze_before) on conflict(scope_digest,pin,episode_key) do update
        set checked_ledger=null,freeze_revision=greatest(q.freeze_revision,excluded.freeze_revision);
    return null;
end $$;
revoke all on function public.password_schedule_episode384() from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

-- Standalone proof helper for prune_qw_signals583 (leaves qw_finding_proven584
-- and prune_password_episode602 untouched):
-- 1. Honor migration 557 password_success downgrades (summary.password_success='false'
--    with no 4624 copy retained in finding_event_copies337).
-- 2. Treat legacy NULL/blank facts.domain_id on brute-force signals as matching
--    while keeping exact domain_id comparison when present.
create function public.qw_finding_proven623(p_finding bigint,p_scenario uuid,p_doc jsonb)
returns boolean language plpgsql stable set search_path=pg_catalog,pg_temp as $$
declare
    facts jsonb:=p_doc#>'{password_threshold_context,facts}';
    saved jsonb;
    summary jsonb;
    has_4624 boolean;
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
        if not found or summary is null then return false; end if;

        select exists(
            select 1 from public.finding_event_copies337 success
            where success.finding_id=p_finding
              and success.evidence_role='semantic_scenario'
              and success.event_kind=4624
        ) into has_4624;

        return coalesce(
            case p_doc->>'rule_id'
                when 'qw.password-spray' then saved->>'source'=facts->>'source'
                else saved->>'account'=facts->>'account'
                     and (nullif(btrim(facts->>'domain_id'),'') is null
                          or saved->>'domain_id'=facts->>'domain_id')
            end
            and (facts->>'attempts')::bigint>0
            and (saved->>'attempts')::bigint>=(facts->>'attempts')::bigint
            and (summary->>'attempts')::bigint>=(facts->>'attempts')::bigint
            and (saved->>'first')::timestamptz<=(facts->>'first')::timestamptz
            and (saved->>'last')::timestamptz>=(facts->>'last')::timestamptz
            and (summary->>'first')::timestamptz<=(facts->>'first')::timestamptz
            and (summary->>'last')::timestamptz>=(facts->>'last')::timestamptz
            and (facts->>'password_success'='false'
                 or (facts->>'password_success'='true'
                     and ((summary->>'password_success'='true' and has_4624)
                          or (summary->>'password_success'='false' and not has_4624))))
            and exists(
                select 1 from public.finding_event_copies337 e
                where e.finding_id=p_finding and e.evidence_role='semantic_scenario'
                  and e.event_kind in (4625,4776,4771)
                  and e.time_created_utc between (summary->>'first')::timestamptz and (summary->>'last')::timestamptz
            ),
            false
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
revoke all on function public.qw_finding_proven623(bigint,uuid,jsonb)
    from public,adlog_user,adlog_storage_worker,adlog_semantic_worker,adlog_storage_lifecycle_delete;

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

    -- The parent lock excludes new FK links. Also lock candidate jobs, scenarios,
    -- and linked findings (all SKIP LOCKED to avoid blocking or deadlocks).
    with locked_jobs as materialized (
        select j.job_id,j.qw_signal_id,j.evaluation_status
        from public.semantic_risk_evaluation_jobs j
        where j.qw_signal_id=any(v_locked_ids)
          and (j.evaluation_status='completed'
               or (j.evaluation_status='quarantined' and (j.attempt_count>=j.max_attempts or (
                   j.last_error_code='semantic_retired_evidence_unconfirmed'
                   and exists(select 1 from public.dc_task_proof600 p
                              where p.job_id=j.job_id and p.signal_id=j.qw_signal_id
                                and (p.proof).event_id is null and p.prior_error='semantic_processing_failed'
                                and p.prior_detail is not null and p.prior_status='failed')))
                   and j.updated_at<p_cutoff
                   and not exists(select 1 from public.semantic_risk_evaluation_results r where r.job_id=j.job_id)))
          and (
              not exists(select 1 from public.semantic_finding_publications fp where fp.first_job_id=j.job_id)
              or (
                  j.evaluation_status='completed'
                  and not exists(
                      select 1
                      from public.semantic_finding_publications fp
                      left join public.findings f on f.id=fp.finding_id
                      where fp.first_job_id=j.job_id
                        and (f.id is null
                             or f.status not in ('closed','false_positive','risk_accepted','suppressed'))
                  )
              )
          )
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
        union
        select j.qw_signal_id,fp.scenario_id from locked_jobs j
        join public.semantic_finding_publications fp on fp.first_job_id=j.job_id
    ), scenarios as materialized (
        select sc.scenario_id,sc.last_seen_utc,sc.evidence_state
        from public.semantic_security_scenarios sc
        where sc.scenario_id in (select scenario_id from links)
        for update of sc skip locked
    ), locked_findings as materialized (
        select f.id,f.status
        from public.findings f
        where f.id in (
            select fp.finding_id
            from public.semantic_finding_publications fp
            where fp.scenario_id in (select scenario_id from links)
               or fp.first_job_id in (select job_id from locked_jobs)
        )
        for share of f skip locked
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
          select 1
          from locked_jobs j
          join public.semantic_finding_publications fp on fp.first_job_id=j.job_id
          left join locked_findings f on f.id=fp.finding_id
          where j.qw_signal_id=s.signal_id
            and (j.evaluation_status is distinct from 'completed'
                 or f.id is null
                 or f.status not in ('closed','false_positive','risk_accepted','suppressed'))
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
          left join locked_findings f on f.id=fp.finding_id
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
                        or public.qw_finding_proven623(f.id,l.scenario_id,s.document_json) is not true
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
      and j.qw_signal_id=any(v_eligible_ids)
      and not exists(
          select 1 from public.semantic_finding_publications fp
          where fp.first_job_id=j.job_id
      );
    get diagnostics results_deleted=row_count;

    -- Detach closed-finding first_job_id anchor jobs while preserving the
    -- immutable publication, evaluation result, and job record.
    update public.semantic_risk_evaluation_jobs j
    set qw_signal_id=null
    where j.qw_signal_id=any(v_eligible_ids)
      and exists(
          select 1 from public.semantic_finding_publications fp
          where fp.first_job_id=j.job_id
      );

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

insert into public.schema_migrations(version,name) values(623,'qw_signal_prune_fixes');
reset role;
commit;
