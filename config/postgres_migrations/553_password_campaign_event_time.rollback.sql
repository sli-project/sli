begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_campaign_event_time553'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=553 and name='password_campaign_event_time')
       or exists(select 1 from public.schema_migrations where version>553) then
        raise exception 'password_campaign_event_time553_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create or replace function public.close_quiet_password_campaigns444(p_key text,p_at timestamptz) returns integer
language sql set search_path=pg_catalog,pg_temp as $$
    with gaps as (
        select f.id,f.status,c.last_failure+c.quiet_seconds*interval '1 second' as ended
        from public.problem_campaigns444 c join public.findings f on f.id=c.finding_id
        where c.group_key=p_key and f.status in ('new','confirmed','repeated','active','review')
          and c.last_failure+c.quiet_seconds*interval '1 second'<=p_at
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
declare candidate text; expired integer:=0; cutoff timestamptz:=statement_timestamp();
begin
    -- A delayed risk job may carry a contribution that keeps a campaign open.
    if exists (
        select 1 from public.semantic_risk_evaluation_jobs j
        where j.policy_id like 'default:qw.password-spray:%'
          and (j.evaluation_status in ('queued','leased') or j.evaluation_status='failed' and j.attempt_count<j.max_attempts)
    ) then return 0; end if;
    for candidate in
        select distinct c.group_key from public.problem_campaigns444 c join public.findings f on f.id=c.finding_id
        where c.last_failure+c.quiet_seconds*interval '1 second'<=cutoff
          and f.status in ('new','confirmed','repeated','active','review')
        order by c.group_key
    loop
        if pg_try_advisory_xact_lock(hashtextextended('problem-campaign:'||candidate,0)) then
            expired:=expired+public.close_quiet_password_campaigns444(candidate,cutoff);
        end if;
    end loop;
    return expired;
end $$;

drop function public.password_campaign_sources_quiet553(bigint,timestamptz,timestamptz);
delete from public.schema_migrations where version=553 and name='password_campaign_event_time';
reset role;
commit;
