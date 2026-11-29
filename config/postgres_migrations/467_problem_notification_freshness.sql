begin;
select pg_advisory_xact_lock(hashtext('sli_problem_notification_freshness467'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=466 and name='file_action_groups')
       or exists(select 1 from public.schema_migrations where version>=467) then
        raise exception 'problem_notification_freshness467_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create table public.problem_notification_restore467(signature regprocedure primary key, definition text not null);
insert into public.problem_notification_restore467
select signature,pg_get_functiondef(signature)
from (values ('public.insert_problem_notification423(uuid,text,text,text,timestamptz)'::regprocedure),
             ('public.enqueue_problem_notification423(uuid,uuid)'::regprocedure)) targets(signature);
revoke all on public.problem_notification_restore467 from public;

alter table public.notification_outbox add column evidence_at timestamptz;

create or replace function public.insert_problem_notification423(p_scenario uuid,p_key text,p_severity text,p_reason text,p_at timestamptz)
returns integer language plpgsql set search_path=pg_catalog,pg_temp as $$
declare added integer; required integer; minutes integer:=0; reason text:=p_reason; at_now timestamptz:=clock_timestamp();
begin
    if reason='live' and p_at<at_now-interval '24 hours' then
        reason:='historical_replay';
    elsif reason='live' and p_at<at_now-interval '15 minutes' then
        reason:='pipeline_delay';
        minutes:=least(2147483647,floor(extract(epoch from (at_now-p_at))/60))::integer;
    end if;

    perform pg_advisory_xact_lock(hashtext('notification_outbox_admission'));
    perform 1 from public.notification_subscriptions where enabled order by id for share;
    if reason in ('live','pipeline_delay') then
        select count(distinct (s.recipient_user_id,s.channel)) into required
        from public.notification_subscriptions s where enabled and not exists (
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
          where enabled order by recipient_user_id,channel,id) s
    on conflict(object_kind,object_id,recipient_user_id,channel,change_key) do nothing;
    get diagnostics added=row_count;
    return added;
end $$;

-- A detector checkpoint describes scheduling. Only the signal records
-- explicit replay provenance. Keep the publication and native proof checks.
do $$ declare original text; patched text; begin
    select definition into strict original from public.problem_notification_restore467
        where signature='public.enqueue_problem_notification423(uuid,uuid)'::regprocedure;
    patched:=replace(original,$old$case when signal.document_json->>'rule_id' in ('qw.password-brute-force','qw.password-spray')
                    and public.password_is_catchup388(current_job.definition_json#>'{source_selector,execution}')
                    then 'historical_replay' else coalesce(signal.document_json->>'processing_mode','live') end$old$,
        $new$coalesce(signal.document_json->>'processing_mode','live')$new$);
    if patched=original then
        raise exception 'problem_notification_freshness467_shape' using errcode='55000';
    end if;
    execute patched;
end $$;

insert into public.schema_migrations(version,name) values(467,'problem_notification_freshness');
commit;
