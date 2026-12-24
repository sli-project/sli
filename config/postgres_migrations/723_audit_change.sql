begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_audit_change723'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=720 and name='file_outside_hours')
       or exists(select 1 from public.schema_migrations where version>=723) then
        raise exception 'audit_change723_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create table public.audit_restore723(signature regprocedure primary key,definition text not null);
revoke all on public.audit_restore723 from public;
insert into public.audit_restore723
select signature,pg_get_functiondef(signature) from (values
    ('public.audit_campaign_key444(jsonb,jsonb)'::regprocedure),
    ('public.sli_audit_apply421(bigint,timestamptz)'::regprocedure),
    ('public.insert_problem_notification423(uuid,text,text,text,timestamptz)'::regprocedure),
    ('public.notification_route681(uuid,bigint,jsonb,text,text,text,integer,timestamptz,timestamptz,boolean)'::regprocedure)
) targets(signature);

-- Keep every finding and source. Route444 locks the computer key and picks
-- the most recently active eligible finding, breaking ties by finding ID.
create table public.audit_keys723(finding_id bigint primary key references public.findings(id) on delete cascade,old_key text not null);
revoke all on public.audit_keys723 from public;
insert into public.audit_keys723
-- A newer auto-closed campaign must never compete with an open one.
select finding_id,group_key from (
    select c.finding_id,c.group_key,f.status,
        row_number() over (partition by split_part(c.group_key,':',2)
            order by (f.status='closed'),c.last_failure desc,c.finding_id) as priority
    from public.problem_campaigns444 c join public.findings f on f.id=c.finding_id
    where f.rule_code='semantic.qw.audit-disabled' and (f.status in ('new','confirmed','repeated','active','review')
        or f.status='closed' and public.was_auto_closed571(f.id,f.closed_at,f.status_reason))
        and c.group_key ~ '^audit:[0-9]+:'
) eligible where status<>'closed' or priority=1;
update public.problem_campaigns444 c set group_key=split_part(k.old_key,':',1)||':'||split_part(k.old_key,':',2)
from public.audit_keys723 k where k.finding_id=c.finding_id;

create or replace function public.audit_campaign_key444(method jsonb,fields jsonb) returns text
language sql immutable set search_path=pg_catalog,pg_temp as $$
    select 'audit:'||(method->>'$server_id') where method->>'$server_id' ~ '^[1-9][0-9]{0,18}$'
$$;

-- Classify the individual admitted event, independent of producer order.
create function public.audit_removed723(p_event bigint,p_at timestamptz)
returns boolean language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    select exists(select from public.semantic_event_source355 e
        where e.id=p_event and e.time_created_utc=p_at and e.event_id=4719
          and e.channel='Security' and e.provider_name='Microsoft-Windows-Security-Auditing'
          and e.source_origin->>'plugin_id'='sli.windows.ad-dc'
          and e.event_data_json->>'AuditPolicyChanges' ~ '%%(8448|8450)\M')
$$;
revoke all on function public.audit_removed723(bigint,timestamptz) from public;
grant execute on function public.audit_removed723(bigint,timestamptz) to adlog_semantic_worker;

-- A gap greater than the policy application window starts a new change.
-- The queue uses the latest change. A leased delivery selects its own change.
create function public.audit_change723(fid bigint,anchor_at timestamptz)
returns table(first_at timestamptz,last_at timestamptz,settings jsonb,change_actor text)
language sql stable set search_path=pg_catalog,pg_temp as $$
    -- The primary key starts with (finding_id,time_created_utc). Seek one
    -- distinct timestamp per step, then include all ties in the bounded read.
    with recursive seed(t) as (
        select time_created_utc from public.finding_event_copies337
        where finding_id=fid and event_kind=4719 and evidence_role='semantic_scenario'
          and time_created_utc<=coalesce(anchor_at,'infinity'::timestamptz)
        order by time_created_utc desc limit 1
    ), earlier(t) as (
        select t from seed
        union all
        select n.time_created_utc from earlier e cross join lateral (
            select time_created_utc from public.finding_event_copies337
            where finding_id=fid and event_kind=4719 and evidence_role='semantic_scenario'
              and time_created_utc<e.t and time_created_utc>=e.t-interval '15 seconds'
            order by time_created_utc desc limit 1
        ) n
    ), later(t) as (
        select t from seed
        union all
        select n.time_created_utc from later e cross join lateral (
            select time_created_utc from public.finding_event_copies337
            where finding_id=fid and event_kind=4719 and evidence_role='semantic_scenario'
              and time_created_utc>e.t and time_created_utc<=e.t+interval '15 seconds'
            order by time_created_utc limit 1
        ) n
    ), members as (
        select time_created_utc,event_id,fields,
            nullif(nullif(nullif(btrim(method#>>'{$principals,SubjectUserSid}'),''),'-'),'—') as sid,
            nullif(nullif(nullif(btrim(method#>>'{$principals,SubjectDomainName}'),''),'-'),'—') as domain_name,
            nullif(nullif(nullif(btrim(method#>>'{$principals,SubjectUserName}'),''),'-'),'—') as user_name
        from public.finding_event_copies337
        where finding_id=fid and event_kind=4719 and evidence_role='semantic_scenario'
          and time_created_utc between (select min(t) from earlier) and (select max(t) from later)
    )
    select min(time_created_utc),max(time_created_utc),jsonb_agg(distinct jsonb_build_object(
        'guid',lower(btrim(fields->>'SubcategoryGuid','{} ')),'category',fields->>'CategoryId')),
        case when count(distinct case when sid is not null then jsonb_build_array(lower(sid))
            when user_name is not null then jsonb_build_array(lower(domain_name),lower(user_name)) end)=1
        then (array_agg(left(concat_ws('\',domain_name,user_name),512) order by time_created_utc desc,event_id desc)
            filter(where user_name is not null))[1] end
    from members
    having max(time_created_utc)>=coalesce(anchor_at,'-infinity'::timestamptz)
$$;
revoke all on function public.audit_change723(bigint,timestamptz) from public;
grant execute on function public.audit_change723(bigint,timestamptz) to adlog_user;

create function public.notification_audit723(job uuid,lease uuid)
returns jsonb language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    select jsonb_build_object('audit_settings',a.settings,'actor',a.change_actor)
    from public.notification_alert_finding(job,lease) brief
    join public.notification_outbox j on j.id=job
    cross join lateral public.audit_change723((brief->>'id')::bigint,j.evidence_at) a
    where brief->>'rule_code'='semantic.qw.audit-disabled'
$$;
revoke all on function public.notification_audit723(uuid,uuid) from public;
grant execute on function public.notification_audit723(uuid,uuid) to adlog_notification_worker;

-- Collapse unsent parts if an out-of-order event connects two previously
-- separate changes. An already delivered message cannot be withdrawn.
create function public.audit_join723(fid bigint,stamp timestamptz) returns boolean
language plpgsql set search_path=pg_catalog,pg_temp as $$
declare span record;
begin
    select * into span from public.audit_change723(fid,stamp);
    if not found then return false; end if;
    if not exists(select from public.finding_event_copies337 c where c.finding_id=fid
        and c.event_kind=4719 and c.evidence_role='semantic_scenario'
        and c.time_created_utc between span.first_at and span.last_at offset 1) then return false; end if;
    if span.last_at-span.first_at>interval '15 seconds' then
        with intents as (
            select j.id,j.channel,j.recipient_user_id,j.rule_stage,j.created_at,j.state
            from public.notification_outbox j join public.semantic_finding_publications p on p.scenario_id=j.object_id
            where p.finding_id=fid and j.evidence_at between span.first_at and span.last_at
              and j.state<>'cancelled' and j.severity_raised is not true and j.object_kind='semantic_finding'
            union all
            select j.id,j.channel,j.recipient_user_id,j.row_json->>'rule_stage',j.created_at,'pending'
            from public.notification_deferred560 j join public.semantic_finding_publications p on p.scenario_id=j.object_id
            where p.finding_id=fid and (j.row_json->>'evidence_at')::timestamptz between span.first_at and span.last_at
              and (j.row_json->>'severity_raised')::boolean is not true and j.object_kind='semantic_finding'
        ), ranked as (
            select id,row_number() over(partition by channel,recipient_user_id,rule_stage
                order by case when state in ('accepted','sending','delivery_unknown') then 0
                              when state in ('pending','retry') then 1
                              else 2 end,created_at,id) as position from intents
        ), duplicates as (select id from ranked where position>1),
        parked as (delete from public.notification_deferred560 where id in(select id from duplicates))
        update public.notification_outbox set state='cancelled',updated_at=clock_timestamp()
        where id in(select id from duplicates) and state in ('pending','retry');
    end if;
    return true;
end $$;
revoke all on function public.audit_join723(bigint,timestamptz) from public;

do $patch$
declare original text; patched text;
begin
    select definition into strict original from public.audit_restore723
        where signature='public.sli_audit_apply421(bigint,timestamptz)'::regprocedure;
    patched:=replace(original,$old$btrim(event.event_data_json->>'AuditPolicyChanges')$old$,
        $new$regexp_replace(btrim(event.event_data_json->>'AuditPolicyChanges'),'\s*,\s*',' ','g')$new$);
    if original=patched then raise exception 'audit_apply723_shape'; end if;
    execute patched;

    select definition into strict original from public.audit_restore723
        where signature='public.insert_problem_notification423(uuid,text,text,text,timestamptz)'::regprocedure;
    patched:=replace(original,'if not raised then',
        $new$if not raised and reason='repeat' and exists(
                select from public.findings where id=finding and rule_code='semantic.qw.audit-disabled'
            ) then
                if public.audit_join723(finding,p_at) then return 0; end if;
                -- Separate undelivered changes can still be joined by late evidence.
                if at_now-prior.notified_at<interval '24 hours' and exists (
                    select from public.notification_outbox j
                    join public.semantic_finding_publications p on p.scenario_id=j.object_id
                    where p.finding_id=finding and j.object_kind='semantic_finding' and j.state='accepted'
                ) then return 0; end if;
            elsif not raised then$new$);
    if original=patched then raise exception 'audit_admission723_shape'; end if;
    execute patched;

    select definition into strict original from public.audit_restore723
        where signature='public.notification_route681(uuid,bigint,jsonb,text,text,text,integer,timestamptz,timestamptz,boolean)'::regprocedure;
    patched:=replace(original,$old$live and why<>'repeat'$old$,
        $new$live and (why<>'repeat' or exists(select from public.findings where id=fid and rule_code='semantic.qw.audit-disabled'))$new$);
    if original=patched then raise exception 'audit_route723_shape'; end if;
    patched:=replace(patched,'where m.legacy or raised is not true or not exists (',
        $new$where (why<>'repeat' or m.legacy or p.stage='initial') and (m.legacy or raised is not true or not exists ($new$);
    patched:=replace(patched,$old$prior.row_json->>'rule_stage' is not null)$old$,
        $new$prior.row_json->>'rule_stage' is not null))$new$);
    execute patched;
end $patch$;
insert into public.schema_migrations(version,name) values(723,'audit_change');
reset role;
commit;
