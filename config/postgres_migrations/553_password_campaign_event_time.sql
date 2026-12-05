begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_campaign_event_time553'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=548 and name='hot_processing_retention')
       or exists(select 1 from public.schema_migrations where version>=553) then
        raise exception 'password_campaign_event_time553_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create function public.password_campaign_sources_quiet553(p_finding bigint,p_last_failure timestamptz,p_at timestamptz) returns boolean
language sql stable set search_path=pg_catalog,pg_temp as $$
    -- Each spray signal is scoped to one controller. The campaign's scenario
    -- membership retains those scopes even when its finding evidence is capped.
    with proofs as materialized (
        select q.document_json#>'{evidence_refs,0}' as ref
        from public.problem_campaign_sources444 s
        left join public.semantic_scenario_steps step on step.scenario_id=s.scenario_id and step.source_kind='qw_signal'
        left join public.semantic_qw_signals q on q.signal_id=step.qw_signal_id
        where s.finding_id=p_finding
    ), contributors as (
        select distinct ref->'scope' as scope,
            encode(sha256(convert_to((ref->'scope')::text,'UTF8')),'hex') as scope_key
        from proofs
    )
    select coalesce(bool_and(case when scope->>'plugin_id'='sli.windows.ad-dc' then
        (exists (
            select 1 from public.event_hot h
            where (h.method->'$origin')-'agent_id'-'log_source_id'=scope and h.source_sha256 is not null
              and h.method->>'$channel'='Security' and h.time_created_utc>=p_at
        ) or exists (
            -- The compact path also publishes imported Security events. Resolve
            -- its server ID from the attested evidence, never from a host label.
            select 1 from public.failed_logon_counts n
            join public.servers dc on dc.id=n.server_id and dc.domain_id=n.domain_id
            where n.hour>=date_bin(interval '1 hour',p_at,'2000-01-01 00:00:00+00') and n.last_at>=p_at
              and dc.id in (
                select a.server_id from proofs p
                join public.storage_v2_event_identity_allocations a on a.id=(p.ref->>'native_id')::bigint
                    and a.normalized_hash=decode(p.ref->>'sha256','hex')
                where p.ref->'scope'=scope
                union
                select (e.method->>'$server_id')::bigint from public.finding_event_copies337 e
                where e.finding_id=p_finding and e.evidence_role='semantic_scenario'
                  and (e.method->'$origin')-'agent_id'-'log_source_id'=scope
              )
        )) and not exists (
            -- Import can commit a late continuation and a later event together,
            -- after the detector has read its batch. Let its history lane
            -- evaluate the continuation before treating that interval as quiet.
            select 1 from public.event_hot h
            left join public.semantic_identity_attack_episodes_v301 checkpoint
                on checkpoint.scope_key=contributors.scope_key and checkpoint.rule_id='qw.password-spray'
                and checkpoint.entity_key=repeat('0',64) and checkpoint.episode_key=repeat('0',64)
            where (h.method->'$origin')-'agent_id'-'log_source_id'=scope and h.source_sha256 is not null
              and h.method->>'$channel'='Security' and h.event_kind=4625
              and h.time_created_utc>p_last_failure and h.time_created_utc<p_at
              and (h.event_id>coalesce((checkpoint.password_state418->>'cursor')::bigint,0) or exists (
                select 1 from public.password_threshold_deferred539 d
                where d.scope_key=contributors.scope_key and d.rule_id='qw.password-spray' and not d.live and d.native_id=h.event_id
              ))
        ) else false end),false)
    from contributors
$$;
revoke all on function public.password_campaign_sources_quiet553(bigint,timestamptz,timestamptz) from public;

create or replace function public.close_quiet_password_campaigns444(p_key text,p_at timestamptz) returns integer
language sql set search_path=pg_catalog,pg_temp as $$
    with gaps as (
        select f.id,f.status,c.last_failure+c.quiet_seconds*interval '1 second' as ended
        from public.problem_campaigns444 c join public.findings f on f.id=c.finding_id
        where c.group_key=p_key and f.status in ('new','confirmed','repeated','active','review')
          and c.last_failure+c.quiet_seconds*interval '1 second'<=p_at
          -- Periodic expiry must see the risk queue in the same snapshot as the
          -- detector's checkpoint. Routing already owns the current risk job.
          and (p_at<>'infinity'::timestamptz or not exists (
              select 1 from public.semantic_risk_evaluation_jobs j
              where j.policy_id like 'default:qw.password-spray:%'
                and (j.evaluation_status in ('queued','leased') or j.evaluation_status='failed' and j.attempt_count<j.max_attempts)
          ))
          and public.password_campaign_sources_quiet553(c.finding_id,c.last_failure,c.last_failure+c.quiet_seconds*interval '1 second')
        for update of f
    ), closed as (
        update public.findings f set status='closed',closed_at=g.ended,updated_at=clock_timestamp()
        from gaps g where f.id=g.id returning f.id,g.status
    ), decisions as (
        insert into public.finding_status_history(finding_id,old_status,new_status,changed_by,note)
        select id,status,'closed','semantic-worker','password_campaign_quiet444' from closed returning 1
    )
    select count(*)::integer from decisions
$$;

create or replace function public.expire_password_campaigns444() returns integer
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare candidate text; expired integer:=0;
begin
    for candidate in
        select distinct c.group_key from public.problem_campaigns444 c join public.findings f on f.id=c.finding_id
        where c.quiet_seconds is not null and f.status in ('new','confirmed','repeated','active','review')
        order by c.group_key
    loop
        if pg_try_advisory_xact_lock(hashtextextended('problem-campaign:'||candidate,0)) then
            -- The shared closer checks every contributor under the campaign lock.
            expired:=expired+public.close_quiet_password_campaigns444(candidate,'infinity');
        end if;
    end loop;
    return expired;
end $$;

insert into public.schema_migrations(version,name) values(553,'password_campaign_event_time');
reset role;
commit;
