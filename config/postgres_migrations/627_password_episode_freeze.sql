begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_episode_freeze627'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select from public.schema_migrations where version=624 and name='cold_idx_and_domain_cache')
       or exists(select from public.schema_migrations where version>=627) then
        raise exception 'password_episode_freeze627_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create table public.password_restore627(signature regprocedure primary key, definition text not null);
revoke all on public.password_restore627 from public,adlog_user,adlog_semantic_worker,
    adlog_storage_worker,adlog_storage_lifecycle_delete;
insert into public.password_restore627
select oid,pg_get_functiondef(oid) from pg_proc where oid in (
    'public.password_schedule_episode384()'::regprocedure,
    'public.prune_qw_signals583(timestamptz,integer,timestamptz,text)'::regprocedure);

-- Expiry is a terminal ledger state, not a detector budget failure. Never
-- manufacture a barrier or change the producer's checkpoint to record it.
do $$ declare original name;
begin
    select conname into strict original from pg_constraint
    where conrelid='public.semantic_password_episode_budgets'::regclass and contype='c'
      and pg_get_constraintdef(oid) like '%episode_evidence_budget_exhausted%';
    execute format('alter table public.semantic_password_episode_budgets drop constraint %I',original);
    execute format($ddl$alter table public.semantic_password_episode_budgets add constraint %I check(
        (not frozen and frozen_at is null and frozen_reason is null and not barrier_unresolved)
        or (frozen and frozen_at is not null and (frozen_reason='episode_evidence_budget_exhausted'
            or (frozen_reason='retention_expired' and not barrier_unresolved and last_sequence>0))))$ddl$,original);
end $$;

-- Only the lifecycle's exact terminal transition is exempt from the producer
-- replay queue. Detector freezes still require a matching checkpoint revision.
do $$ declare body text; marker text;
begin
    select definition into strict body from public.password_restore627
        where signature='public.password_schedule_episode384()'::regprocedure;
    marker:='            previous:=old;';
    if strpos(body,marker)=0 then raise exception 'password_schedule627_shape'; end if;
    execute replace(body,marker,$patch$            if not old.frozen and new.frozen and new.frozen_reason='retention_expired'
               and not new.barrier_unresolved and new.frozen_at=statement_timestamp()
               and pg_has_role(session_user,'adlog_storage_lifecycle_delete','MEMBER')
               and current_setting('sli.password_retention627',true)='on'
               and (to_jsonb(new)-'frozen'-'frozen_at'-'frozen_reason')
                   =(to_jsonb(old)-'frozen'-'frozen_at'-'frozen_reason') then
                return null;
            end if;
$patch$||marker);

    -- Recheck at deletion as well: a finding can reopen between transactions.
    -- A durable copy never authorizes removal of a live v2 problem's signals.
    select definition into strict body from public.password_restore627
        where signature='public.prune_qw_signals583(timestamptz,integer,timestamptz,text)'::regprocedure;
    marker:='else sc.evidence_state is distinct from ''ready''';
    if strpos(body,marker)=0 or strpos(body,'(not b.frozen or b.barrier_unresolved)')=0
       or strpos(body,'and s.document_json#>>''{password_context,episode_key}'' is not null')=0 then
        raise exception 'password_prune627_shape';
    end if;
    body:=replace(body,marker,'when s.password_scope_digest is not null then true
                    '||marker);
    body:=replace(body,'(not b.frozen or b.barrier_unresolved)',
        '(not b.frozen or b.barrier_unresolved or b.last_admitted_as_of>=p_cutoff
                          or b.tracking_through>=p_cutoff
                          or (b.frozen_reason=''episode_evidence_budget_exhausted'' and b.frozen_at>=p_cutoff))');
    marker:='and s.document_json#>>''{password_context,episode_key}'' is not null';
    execute replace(body,marker,marker||$patch$
               and not exists(select from locked_jobs j where j.qw_signal_id=s.signal_id
                              and j.evaluation_status<>'completed')$patch$);
end $$;

-- The v2 ledger is finite. Resume a bounded ordered scan across cycles, independent
-- of the old multi-portion proof's daily timer. Keep the position owner-private.
update public.password_retention_cursor602 set scope_digest=''::bytea,pin='',episode_key='',ticket=null,due_at='-infinity';

create function public.freeze_password_episodes627(p_cutoff timestamptz)
returns table(outcome text,examined integer,frozen_count integer)
language plpgsql security definer set search_path=pg_catalog,pg_temp set lock_timeout='25ms' as $$
declare
    cur public.password_retention_cursor602;
    tail record;
begin
    if p_cutoff is null or not isfinite(p_cutoff) or p_cutoff>statement_timestamp()
       or (p_cutoff<=(select cutoff from public.hot_processing_watermark548 where singleton)) is not true
       or (select setting::integer from pg_settings where name='statement_timeout') not between 1 and 2000 then
        raise exception 'password_episode_freeze627_limits' using errcode='22023';
    end if;
    select * into strict cur from public.password_retention_cursor602 where singleton for update nowait;
    perform set_config('sli.password_retention627','on',true);
    with page as materialized (
        select b.scope_digest,b.pin,b.episode_key,b.entity,b.reserved_portions,b.last_admitted_endpoint,
               b.scope_json,b.execution_json,b.tracking_through,b.barrier_unresolved
        from public.semantic_password_episode_budgets b
        where (b.scope_digest,b.pin,b.episode_key)>(cur.scope_digest,cur.pin,cur.episode_key)
          and (not b.frozen or b.barrier_unresolved)
          and b.last_admitted_as_of<p_cutoff and b.last_sequence>0
        order by b.scope_digest,b.pin,b.episode_key limit 256 for update skip locked
    ), candidates as materialized (
        select b.scope_digest,b.pin,b.episode_key,b.reserved_portions
        from page b join public.semantic_password_checkpoints c using(scope_digest,pin)
        where not b.barrier_unresolved and c.active_token=c.last_observed_token
          and c.scope_json=b.scope_json and c.execution_json=b.execution_json
          and jsonb_typeof(c.state_document->'episodes')='array'
          and not exists(select from public.password_state_episodes385(c.state_document) e
                         where e->>'key'=b.episode_key)
          and (b.tracking_through is null or b.tracking_through<p_cutoff)
          and (b.last_admitted_endpoint->>'at')::timestamptz<p_cutoff
          and not exists(select from public.password_episode_checks384 d
                         where (d.scope_digest,d.pin,d.episode_key)=(b.scope_digest,b.pin,b.episode_key))
          and pg_try_advisory_xact_lock(public.password_v2_entity_key(b.scope_digest,b.pin,b.entity))
        for share of c skip locked
    ), parts as materialized (
        select b.scope_digest,b.pin,b.episode_key,q.signal_id
        from candidates b join public.semantic_qw_signals q on q.password_scope_digest=b.scope_digest
          and q.document_json#>>'{password_context,pin}'=b.pin
          and q.document_json#>>'{password_context,episode_key}'=b.episode_key
        where q.created_at<p_cutoff
          and (q.document_json->>'occurred_at_utc')::timestamptz<p_cutoff
          and (q.document_json->>'received_at_utc')::timestamptz<p_cutoff
        for update of q skip locked
    ), jobs as materialized (
        select j.job_id,j.qw_signal_id,j.evaluation_status
        from public.semantic_risk_evaluation_jobs j join parts p on j.qw_signal_id=p.signal_id
        for update of j nowait
    ), links as materialized (
        select p.signal_id,s.scenario_id from parts p join public.semantic_scenario_steps s on s.qw_signal_id=p.signal_id
        union
        select p.signal_id,r.scenario_id from parts p join public.semantic_risk_contributions r on r.qw_signal_id=p.signal_id
        union
        select j.qw_signal_id,r.scenario_id from jobs j join public.semantic_risk_evaluation_results r using(job_id)
        where r.scenario_id is not null
        union
        select j.qw_signal_id,f.scenario_id from jobs j join public.semantic_finding_publications f on f.first_job_id=j.job_id
    ), old_scenarios as materialized (
        select s.scenario_id from public.semantic_security_scenarios s
        where s.scenario_id in (select scenario_id from links) and s.last_seen_utc<p_cutoff
        for update skip locked
    ), closed as materialized (
        select f.id from public.findings f join public.semantic_finding_publications fp on fp.finding_id=f.id
        where fp.scenario_id in (select scenario_id from links)
          and f.status in ('closed','false_positive','risk_accepted','suppressed')
        for share of f skip locked
    ), blocked as (
        select qw_signal_id as signal_id from jobs where evaluation_status<>'completed'
        union
        select l.signal_id from links l left join old_scenarios s using(scenario_id)
        left join public.semantic_finding_publications fp using(scenario_id)
        left join closed f on f.id=fp.finding_id
        where s.scenario_id is null or (fp.scenario_id is not null and f.id is null)
    ), safe as (
        select p.scope_digest,p.pin,p.episode_key,count(*) as portions
        from parts p left join blocked h using(signal_id)
        where h.signal_id is null group by p.scope_digest,p.pin,p.episode_key
    ), changed as (
        update public.semantic_password_episode_budgets b
        set frozen=true,frozen_at=statement_timestamp(),frozen_reason='retention_expired'
        from safe s left join public.password_retired602 r using(scope_digest,pin,episode_key)
        where (b.scope_digest,b.pin,b.episode_key)=(s.scope_digest,s.pin,s.episode_key)
          and not b.frozen and not b.barrier_unresolved
          and s.portions+coalesce(r.removed,0)=b.reserved_portions
        returning 1
    )
    select (select count(*) from page) as scanned,(select count(*) from changed) as updated,
           p.scope_digest,p.pin,p.episode_key into tail
    from (select 1) one left join lateral (
        select * from page order by scope_digest desc,pin desc,episode_key desc limit 1
    ) p on true;
    perform set_config('sli.password_retention627','off',true);
    examined:=tail.scanned; frozen_count:=tail.updated;
    if examined<256 then
        update public.password_retention_cursor602 set scope_digest=''::bytea,pin='',episode_key='',ticket=null where singleton;
        outcome:='complete';
    else
        update public.password_retention_cursor602 set scope_digest=tail.scope_digest,pin=tail.pin,episode_key=tail.episode_key,
            ticket=null where singleton;
        outcome:='advanced';
    end if;
    return next;
exception when lock_not_available then outcome:='busy'; examined:=0; frozen_count:=0; return next;
end $$;
revoke all on function public.freeze_password_episodes627(timestamptz) from public,adlog_user,
    adlog_semantic_worker,adlog_storage_worker;
grant execute on function public.freeze_password_episodes627(timestamptz) to adlog_storage_lifecycle_delete;

insert into public.schema_migrations(version,name) values(627,'password_episode_freeze');
reset role;
commit;
