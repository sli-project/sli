begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_problem_autoclose571'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=570 and name='short_event_batch_admission')
       or exists(select 1 from public.schema_migrations where version>=571) then
        raise exception 'problem_autoclose571_preflight' using errcode='55000';
    end if;
end $$;

grant update(status_reason) on public.findings to adlog_storage_owner;
grant select(finding_id,new_status,changed_at,changed_by,note) on public.finding_status_history to adlog_storage_owner;
set local role adlog_storage_owner;

create function public.close_inactive_problems571(p_after bigint,p_started timestamptz)
returns table(last_id bigint,closed_count integer)
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare
    setting text;
    cutoff timestamptz;
    candidates bigint[];
begin
    select coalesce((select value from public.platform_settings
        where key='security.problem_autoclose_days'),'14') into setting;
    if setting !~ '^[1-9][0-9]{0,2}$' then
        return query select 0::bigint,0;
        return;
    end if;
    if setting::integer>365 then
        return query select 0::bigint,0;
        return;
    end if;
    cutoff:=least(p_started,statement_timestamp()) - setting::integer * interval '24 hours';
    select array(
        select f.id from public.findings f
        where f.id>p_after and f.status not in ('closed','false_positive','risk_accepted','suppressed')
          and (case when f.last_seen_utc is null then f.updated_at
                    when pg_input_is_valid(f.last_seen_utc,'timestamp with time zone') then f.last_seen_utc::timestamptz
               end) < cutoff
        order by f.id limit 500 for update of f skip locked
    ) into candidates;

    -- Risk acceptance locks the finding before writing. Read its decision in
    -- a fresh statement once the batch holds the same row locks.
    return query
    with closed as (
        update public.findings f set status='closed',closed_at=statement_timestamp(),
            status_reason='problem_autoclose:'||setting,
            -- Preserve the fallback evidence time when no event timestamp exists.
            updated_at=case when f.last_seen_utc is null then f.updated_at else statement_timestamp() end
        from public.findings prior
        where prior.id=any(candidates) and f.id=prior.id
          and not exists (select 1 from public.semantic_suppressions s
            where s.finding_id=f.id and s.kind='risk_acceptance' and s.state='active')
          and not case when exists (select 1 from public.semantic_suppressions s
            where s.semantic_type=f.rule_code and s.kind='suppression' and s.state='active' and s.expires_at>statement_timestamp())
            then public.semantic_finding_suppressed_v160(f.id,f.rule_code) else false end
        returning f.id,prior.status,f.status_reason
    ), decisions as (
        insert into public.finding_status_history(finding_id,old_status,new_status,changed_at,changed_by,note)
        select id,status,'closed',statement_timestamp(),'SLI',status_reason from closed returning finding_id
    )
    select coalesce(candidates[cardinality(candidates)],0),count(*)::integer from decisions;
end;
$$;
revoke all on function public.close_inactive_problems571(bigint,timestamptz) from public;
grant execute on function public.close_inactive_problems571(bigint,timestamptz) to adlog_storage_lifecycle_worker;

create function public.was_auto_closed571(p_id bigint,p_closed text,p_reason text) returns boolean
language sql stable set search_path=pg_catalog,pg_temp as $$
    select coalesce(p_reason ~ '^problem_autoclose:[1-9][0-9]{0,2}$' and exists (
        select 1 from public.finding_status_history h
        where h.finding_id=p_id and h.new_status='closed' and h.changed_by='SLI'
          and h.note=p_reason and h.changed_at=p_closed::timestamptz
    ),false)
$$;
revoke all on function public.was_auto_closed571(bigint,text,text) from public;

create function public.reopen_inactive_problem571() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    if not public.was_auto_closed571(old.id,old.closed_at,old.status_reason) then
        return new;
    end if;
    if new.last_seen_utc::timestamptz>coalesce(old.last_seen_utc::timestamptz,old.updated_at) then
        new.status:='repeated';
        new.closed_at:=null;
        new.status_reason:=null;
        new.repeat_count:=greatest(new.repeat_count,old.repeat_count+1);
        new.last_repeat_detected_at:=new.last_seen_utc;
        -- Publishers apply normal live/replay notification admission for this transition.
        insert into public.finding_status_history(finding_id,old_status,new_status,changed_by)
        values(old.id,'closed','repeated','semantic-worker');
    else
        new.last_seen_utc:=old.last_seen_utc;
        if old.last_seen_utc is null then new.updated_at:=old.updated_at; end if;
    end if;
    return new;
end $$;
revoke all on function public.reopen_inactive_problem571() from public;

-- Brute-force and audit-disabled campaigns have a stable identity across quiet
-- periods. Spray retains its existing event-time window for a matching episode.
create table public.problem_autoclose_restore571(signature regprocedure primary key,definition text not null);
revoke all on table public.problem_autoclose_restore571 from public;
do $patch$
declare
    signature constant regprocedure:='public.problem_campaign_route444(uuid,bigint)';
    original text:=pg_get_functiondef(signature);
    match_open constant text:=$old$where c.group_key=key and f.status in ('new','confirmed','repeated','active','review')$old$;
begin
    if strpos(original,match_open)=0 then
        raise exception 'problem_autoclose571_campaign_route_shape' using errcode='55000';
    end if;
    insert into public.problem_autoclose_restore571 values(signature,original);
    execute replace(original,match_open,$new$where c.group_key=key and
          (f.status in ('new','confirmed','repeated','active','review') or
           (f.status='closed' and observed_last>coalesce(f.last_seen_utc::timestamptz,f.updated_at)
               and public.was_auto_closed571(f.id,f.closed_at,f.status_reason)))$new$);
end $patch$;

-- Event time can precede the sweep when the agent delivers a new attack late.
-- Keep the stricter time boundary for a human decision or a campaign ending.
do $patch$
declare
    signature constant regprocedure:='public.read_password_threshold_episodes418(jsonb,text,timestamptz)';
    original text:=pg_get_functiondef(signature);
    closed_at constant text:=$old$case when f.status in ('closed','false_positive') then coalesce(f.closed_at::timestamptz,e.last_at) end$old$;
begin
    if strpos(original,closed_at)=0 then
        raise exception 'problem_autoclose571_episode_reader_shape' using errcode='55000';
    end if;
    insert into public.problem_autoclose_restore571 values(signature,original);
    execute replace(original,closed_at,$new$case
        when f.status='closed' and public.was_auto_closed571(f.id,f.closed_at,f.status_reason)
            then coalesce(f.last_seen_utc::timestamptz,f.updated_at)
        when f.status in ('closed','false_positive') then coalesce(f.closed_at::timestamptz,e.last_at) end$new$);
end $patch$;

reset role;
create trigger reopen_inactive_problem571 before update of last_seen_utc on public.findings
    for each row when (old.status='closed' and new.status='closed' and old.status_reason like 'problem_autoclose:%'
                       and old.last_seen_utc is distinct from new.last_seen_utc)
    execute function public.reopen_inactive_problem571();
set local role adlog_storage_owner;
insert into public.schema_migrations(version,name) values(571,'problem_autoclose');
commit;
