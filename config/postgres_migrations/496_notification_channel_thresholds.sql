begin;
select pg_advisory_xact_lock(hashtext('sli_notification_channel_thresholds496'));

do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=467 and name='problem_notification_freshness')
       or exists(select 1 from public.schema_migrations where version>=496) then
        raise exception 'notification_channel_thresholds496_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create table public.notification_channel_threshold_restore496(definition text not null);
insert into public.notification_channel_threshold_restore496
select pg_get_functiondef('public.insert_problem_notification423(uuid,text,text,text,timestamptz)'::regprocedure);
revoke all on public.notification_channel_threshold_restore496 from public;

alter table public.notification_channels add column minimum_severity text not null default 'low'
    check (minimum_severity in ('low','medium','high','critical'));
grant update(minimum_severity) on public.notification_channels to adlog_user;

create or replace function public.insert_problem_notification423(p_scenario uuid,p_key text,p_severity text,p_reason text,p_at timestamptz)
returns integer language plpgsql set search_path=pg_catalog,pg_temp as $$
declare added integer; required integer; minutes integer:=0; reason text:=p_reason; at_now timestamptz:=clock_timestamp();
    eligible_channels text[];
begin
    if reason='live' and p_at<at_now-interval '24 hours' then
        reason:='historical_replay';
    elsif reason='live' and p_at<at_now-interval '15 minutes' then
        reason:='pipeline_delay';
        minutes:=least(2147483647,floor(extract(epoch from (at_now-p_at))/60))::integer;
    end if;

    perform pg_advisory_xact_lock(hashtext('notification_outbox_admission'));
    perform 1 from public.notification_subscriptions where enabled order by id for share;
    select array(select kind from public.notification_channels
        where minimum_severity = 'low' or
            array_position(array['low','medium','high','critical'],p_severity) >=
            array_position(array['low','medium','high','critical'],minimum_severity))
        into eligible_channels;
    if reason in ('live','pipeline_delay') then
        select count(distinct (s.recipient_user_id,s.channel)) into required
        from public.notification_subscriptions s where enabled and s.channel=any(eligible_channels) and not exists (
            select 1 from public.notification_outbox j where j.object_kind='semantic_finding'
                and j.object_id=p_scenario and j.recipient_user_id=s.recipient_user_id
                and j.channel=s.channel and j.change_key=p_key);
        if required+(select count(*) from public.notification_outbox where state in ('pending','sending','retry'))>10000 then
            raise exception 'notification_queue_full';
        end if;
    end if;

    insert into public.notification_outbox(id,subscription_id,subscription_revision,object_kind,object_id,
        publication_scenario_id,recipient_user_id,channel,change_key,object_severity,delivery_reason,delay_minutes,state,result_code,evidence_at,created_at)
    select gen_random_uuid(),s.id,s.revision,'semantic_finding',p_scenario,p_scenario,s.recipient_user_id,s.channel,
        p_key,p_severity,reason,minutes,case when reason in ('live','pipeline_delay') then 'pending' else 'cancelled' end,
        case when reason not in ('live','pipeline_delay') then reason end,p_at,at_now
    from (select distinct on(recipient_user_id,channel) * from public.notification_subscriptions
          where enabled and channel=any(eligible_channels) order by recipient_user_id,channel,id) s
    on conflict(object_kind,object_id,recipient_user_id,channel,change_key) do nothing;
    get diagnostics added=row_count;
    return added;
end $$;

insert into public.schema_migrations(version,name) values(496,'notification_channel_thresholds');
commit;
