begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_qw_and_update_package_retention583'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=582 and name='rollover_ignores_inactive_agents')
       or exists(select 1 from public.schema_migrations where version>=583) then
        raise exception 'qw_and_update_package_retention583_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Part A: semantic_qw_signals (+ child cascade) retention.
create index semantic_qw_signals_retention583
    on public.semantic_qw_signals(created_at,signal_id);
create index semantic_risk_evaluation_jobs_qw_retention583
    on public.semantic_risk_evaluation_jobs(qw_signal_id)
    where qw_signal_id is not null;
create index semantic_scenario_steps_qw_retention583
    on public.semantic_scenario_steps(qw_signal_id)
    where qw_signal_id is not null;
create index semantic_risk_contributions_qw_retention583
    on public.semantic_risk_contributions(qw_signal_id)
    where qw_signal_id is not null;

create or replace function public.reject_qw_signal_mutation() returns trigger
language plpgsql set search_path=pg_catalog,pg_temp as $$ begin
    if tg_op='DELETE'
       and tg_table_name='semantic_qw_signals'
       and current_user='adlog_storage_owner'
       and pg_has_role(session_user,'adlog_storage_lifecycle_delete','MEMBER')
       and current_setting('sli.qw_signal_retention583',true)='on' then
        return old;
    end if;
    raise exception 'qw inputs are immutable';
end $$;
revoke all on function public.reject_qw_signal_mutation() from public;

-- Allow lifecycle retention to delete completed jobs belonging to fully frozen,
-- barrier-resolved password_v2 episodes without re-scheduling lifetime replay checks.
create or replace function public.password_schedule_episode384() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare k bytea; p text; e text; d jsonb; previous public.semantic_password_episode_budgets; freeze_before bigint;
begin
    if tg_op='DELETE'
       and tg_table_name='semantic_risk_evaluation_jobs'
       and current_user='adlog_storage_owner'
       and pg_has_role(session_user,'adlog_storage_lifecycle_delete','MEMBER')
       and current_setting('sli.qw_signal_retention583',true)='on' then
        return null;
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

create function public.prune_qw_signals583(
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

    -- Re-evaluate all retention guards after holding FOR UPDATE locks on the
    -- candidate QW signals so concurrent child FK inserts cannot race past.
    select array_agg(s.signal_id)
    into v_eligible_ids
    from public.semantic_qw_signals s
    where s.signal_id=any(v_locked_ids)
      and not exists(
          select 1 from public.semantic_risk_evaluation_jobs j
          where j.qw_signal_id=s.signal_id
            and (j.evaluation_status<>'completed'
                 or exists(select 1 from public.semantic_finding_publications fp
                           where fp.first_job_id=j.job_id))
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
          from public.semantic_scenario_steps st
          join public.semantic_security_scenarios sc on sc.scenario_id=st.scenario_id
          left join public.semantic_finding_publications fp on fp.scenario_id=sc.scenario_id
          left join public.findings f on f.id=fp.finding_id
          where st.qw_signal_id=s.signal_id
            and (
                sc.last_seen_utc>=p_cutoff
                or exists(
                    select 1 from public.notification_outbox o
                    where o.object_kind='semantic_finding'
                      and o.object_id=sc.scenario_id
                      and o.state in ('pending','sending','retry')
                )
                or exists(
                    select 1 from public.notification_deferred560 d
                    where d.object_kind='semantic_finding'
                      and d.object_id=sc.scenario_id
                )
                or (fp.scenario_id is not null
                    and (f.id is null or f.status not in ('closed','false_positive','risk_accepted','suppressed')))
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

revoke all on function public.prune_qw_signals583(timestamptz,integer,timestamptz,text) from public;
grant execute on function public.prune_qw_signals583(timestamptz,integer,timestamptz,text)
    to adlog_storage_lifecycle_delete;

-- Part B: sli_agent_update_packages old MSI archive pruning.
alter table public.sli_agent_update_packages
    alter column archive drop not null,
    drop constraint sli_agent_update_packages_archive_check,
    add constraint sli_agent_update_packages_archive_check
        check(archive is null or octet_length(archive) between 1 and 268435456);

create function public.prune_agent_update_packages583(p_keep integer default 3)
returns table(waves_completed bigint,packages_pruned bigint)
language plpgsql security definer set search_path=pg_catalog,pg_temp set lock_timeout='500ms' as $$
declare
    v_keep integer:=greatest(coalesce(p_keep,3),1);
begin
    perform pg_advisory_xact_lock(hashtext('sli_agent_update_waves'));

    update public.sli_agent_update_waves w
    set status='completed',finished_at=clock_timestamp()
    where w.status='running'
      and w.created_by='native:shipped-agent'
      and w.package_sha256 is distinct from (
          select ps.value from public.platform_settings ps where ps.key='agents.shipped_update'
      );
    get diagnostics waves_completed=row_count;

    update public.sli_agent_update_packages p
    set archive=null
    where p.archive is not null
      and p.sha256 is distinct from (
          select ps.value from public.platform_settings ps where ps.key='agents.shipped_update'
      )
      and not exists(
          select 1 from public.sli_agent_update_policy pol
          where pol.package_sha256=p.sha256
      )
      and not exists(
          select 1 from public.sli_agent_update_waves w
          where w.package_sha256=p.sha256 and w.status='running'
      )
      and p.sha256 not in (
          select k.sha256 from public.sli_agent_update_packages k
          order by k.created_at desc,k.sha256 desc
          limit v_keep
      );
    get diagnostics packages_pruned=row_count;

    return next;
end $$;

revoke all on function public.prune_agent_update_packages583(integer) from public;
grant execute on function public.prune_agent_update_packages583(integer)
    to adlog_storage_lifecycle_delete;

create function public.restore_agent_update_package_archive583(p_sha256 text,p_archive bytea)
returns boolean
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare
    restored integer;
begin
    if p_sha256 is null or p_sha256 !~ '^[0-9a-f]{64}$'
       or p_archive is null or octet_length(p_archive) not between 1 and 268435456
       or encode(sha256(p_archive),'hex') is distinct from p_sha256 then
        raise exception 'agent_update_package_archive_mismatch' using errcode='22023';
    end if;

    update public.sli_agent_update_packages
    set archive=p_archive
    where sha256=p_sha256 and archive is null;
    get diagnostics restored=row_count;
    return restored>0;
end $$;

revoke all on function public.restore_agent_update_package_archive583(text,bytea) from public;
grant execute on function public.restore_agent_update_package_archive583(text,bytea) to adlog_user;

insert into public.schema_migrations(version,name) values(583,'qw_and_update_package_retention');
reset role;
commit;
