begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_notification_incidents667'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=659 and name='workstation_folder_audit_journal')
       or exists(select 1 from public.schema_migrations where version>=667) then
        raise exception 'notification_incidents667_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create table public.notification_restore667(signature regprocedure primary key, definition text not null);
revoke all on public.notification_restore667 from public;
insert into public.notification_restore667
select signature,pg_get_functiondef(signature) from (values
    ('public.insert_problem_notification423(uuid,text,text,text,timestamptz)'::regprocedure),
    ('public.publish_system_status534(text,jsonb,timestamptz,interval)'::regprocedure)
) targets(signature);

-- One admission clock per open problem, independent of outbox pruning and
-- provider retries. A parked delivery starts the same clock as a pending one.
create table public.notification_problem667(
    identity_key bytea primary key,
    finding_id bigint not null references public.findings(id) on delete cascade,
    severity integer not null,
    notified_at timestamptz not null
);
create index notification_problem_finding667 on public.notification_problem667(finding_id);
revoke all on public.notification_problem667 from public;
alter table public.notification_outbox add column severity_raised boolean;

-- 4702 episodes include the native record ID. Scope the alert to the task
-- on this host, without changing the individual findings or their proof.
create function public.notification_identity667(finding bigint,kind text,partition_name text,keys jsonb)
returns bytea language sql immutable set search_path=pg_catalog,pg_temp as $$
    select sha256(convert_to(case when kind='qw.dc-task-updated'
            and nullif(keys->>'entity','') is not null and nullif(keys->>'target_entity','') is not null
        then jsonb_build_array(kind,partition_name,keys->>'entity',lower(keys->>'target_entity'))::text
        else finding::text end,'UTF8'))
$$;
revoke all on function public.notification_identity667(bigint,text,text,jsonb) from public;

-- Preserve the last admission for incidents already open at upgrade.
insert into public.notification_problem667
select distinct on (identity_key) public.notification_identity667(f.id,s.scenario_kind,s.partition_key,s.strict_keys_json) as identity_key,
       f.id,coalesce(array_position(array['low','medium','high','critical'],j.object_severity),0),j.created_at
from public.notification_outbox j
join public.semantic_finding_publications p on p.scenario_id=j.object_id
join public.findings f on f.id=p.finding_id
join public.semantic_security_scenarios s on s.scenario_id=p.scenario_id
where j.object_kind='semantic_finding' and j.state<>'cancelled' and f.status not in ('closed','false_positive')
order by identity_key,j.created_at desc,j.id;

create or replace function public.insert_problem_notification423(p_scenario uuid,p_key text,p_severity text,p_reason text,p_at timestamptz)
returns integer language plpgsql set search_path=pg_catalog,pg_temp as $$
declare
    added integer;
    at_now timestamptz:=clock_timestamp();
    reason text:=p_reason;
    minutes integer:=0;
    finding bigint;
    identity_value bytea;
    prior public.notification_problem667;
    importance integer:=coalesce(array_position(array['low','medium','high','critical'],p_severity),0);
    raised boolean:=false;
    live boolean:=p_reason in ('live','repeat','pipeline_delay');
begin
    if p_at<at_now-interval '24 hours' then return 0; end if;
    perform pg_advisory_xact_lock(hashtext('notification_outbox_admission'));
    select p.finding_id,public.notification_identity667(p.finding_id,s.scenario_kind,s.partition_key,s.strict_keys_json)
    into finding,identity_value from public.semantic_finding_publications p
    join public.semantic_security_scenarios s on s.scenario_id=p.scenario_id where p.scenario_id=p_scenario;

    if live and finding is not null and p_key not like 'reopen:%' then
        select a.* into prior from public.notification_problem667 a join public.findings f on f.id=a.finding_id
        where a.identity_key=identity_value and f.status not in ('closed','false_positive');
        if found then
            raised:=importance>prior.severity;
            if not raised then
                -- Only the repeat publisher and subsequent task episodes
                -- qualify, using the existing 24-hour resumption interval.
                if (reason<>'repeat' and prior.finding_id=finding)
                   or at_now-prior.notified_at<interval '24 hours' or p_at<=prior.notified_at then return 0; end if;
                reason:='repeat';
            end if;
        elsif reason='repeat' then
            reason:='live';
        end if;
    end if;
    if reason='live' and p_at<at_now-interval '15 minutes' then
        reason:='pipeline_delay';
        minutes:=floor(extract(epoch from (at_now-p_at))/60)::integer;
    end if;

    perform 1 from public.notification_subscriptions where enabled and object_kind='semantic_finding' order by id for share;
    insert into public.notification_outbox(id,subscription_id,subscription_revision,object_kind,object_id,
        publication_scenario_id,recipient_user_id,channel,change_key,object_severity,delivery_reason,delay_minutes,
        state,result_code,evidence_at,created_at,severity_raised)
    select distinct on(s.recipient_user_id,s.channel) gen_random_uuid(),s.id,s.revision,'semantic_finding',p_scenario,
        p_scenario,s.recipient_user_id,s.channel,p_key,p_severity,reason,minutes,
        case when live then 'pending' else 'cancelled' end,case when not live then reason end,p_at,at_now,raised
    from public.notification_subscriptions s join public.notification_channels c on c.kind=s.channel
    where s.enabled and s.object_kind='semantic_finding'
      and (c.minimum_severity='low' or importance>=array_position(array['low','medium','high','critical'],c.minimum_severity))
    order by s.recipient_user_id,s.channel,s.id
    on conflict(object_kind,object_id,recipient_user_id,channel,change_key) do nothing;
    get diagnostics added=row_count;
    if live and finding is not null and (added>0 or exists(
        select 1 from public.notification_deferred560 where object_kind='semantic_finding'
            and object_id=p_scenario and change_key=p_key and created_at=at_now)) then
        insert into public.notification_problem667 values(identity_value,finding,importance,at_now)
        on conflict(identity_key) do update set finding_id=excluded.finding_id,severity=excluded.severity,notified_at=excluded.notified_at;
    end if;
    return added;
end $$;

-- Clear the clock on closure, including automatic reopening of the same ID.
create function public.notification_close667() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    delete from public.notification_problem667 where finding_id=new.finding_id;
    return new;
end $$;
revoke all on function public.notification_close667() from public;
reset role;
create trigger notification_close667 after insert on public.finding_status_history for each row
when (new.new_status in ('closed','false_positive')) execute function public.notification_close667();
set local role adlog_storage_owner;

-- Keep the incident key stable as measurements change. Restart the reminder
-- clock only when a reminder is admitted, never on an ordinary observation.
do $$ declare original text; patched text; begin
    select definition into strict original from public.notification_restore667
        where signature='public.publish_system_status534(text,jsonb,timestamptz,interval)'::regprocedure;
    patched:=replace(original,'not issue.reminded and p_at-issue.opened_at>=p_reminder',
        'p_at-issue.opened_at>=p_reminder');
    if patched=original then raise exception 'notification_reminder667_shape'; end if;
    original:=patched;
    patched:=replace(original,'reminded=incident.reminded or excluded.reminded',
        'opened_at=case when excluded.reminded then p_at else incident.opened_at end, reminded=excluded.reminded');
    if patched=original then raise exception 'notification_clock667_shape'; end if;
    execute patched;
end $$;

insert into public.schema_migrations(version,name) values(667,'notification_incidents');
commit;
