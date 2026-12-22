begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_telegram_problem_actions708'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=707 and name='detection_read_cost')
       or exists(select 1 from public.schema_migrations where version>=708) then
        raise exception 'telegram_problem_actions708_preflight' using errcode='55000';
    end if;
end $$;

-- Grant only to the function owner. The delivery login cannot update findings or write audit rows.
do $$
declare
    original_role text := current_setting('role');
begin
    perform set_config('role',pg_get_userbyid((select relowner from pg_class where oid='public.auth_users'::regclass)),true);
    grant select(username,role,is_active,is_service) on public.auth_users to adlog_storage_owner;
    perform set_config('role',pg_get_userbyid((select relowner from pg_class where oid='public.access_audit_v4'::regclass)),true);
    grant insert(actor_type,actor_id,action,target_type,target_key,outcome,details_json) on public.access_audit_v4 to adlog_storage_owner;
    grant usage on sequence public.access_audit_v4_id_seq to adlog_storage_owner;
    perform set_config('role',original_role,true);
end $$;

set local role adlog_storage_owner;
create table public.telegram_problem_actions708 (
    job_id uuid primary key references public.notification_outbox(id) on delete cascade,
    bot_generation text not null,
    chat_id bigint not null,
    message_id bigint not null check(message_id>0),
    take_nonce uuid not null,
    defer_nonce uuid not null,
    normal_nonce uuid not null,
    issued_at timestamptz not null default transaction_timestamp(),
    unique(bot_generation,chat_id,message_id)
);
create index telegram_problem_expiry708 on public.telegram_problem_actions708(issued_at);
revoke all on public.telegram_problem_actions708 from public,adlog_user;
grant insert(job_id,bot_generation,chat_id,message_id,take_nonce,defer_nonce,normal_nonce),
    select(issued_at),delete on public.telegram_problem_actions708 to adlog_notification_worker;

-- A private Telegram chat has the same id as its sender. The poller verifies that
-- identity, the live binding and investigations.manage before passing the queue scope.
create function public.telegram_problem_decision708(
    p_bot text,p_chat bigint,p_message bigint,p_nonce uuid,p_user bigint,p_domains bigint[])
returns table(actor text,button text,pressed_at timestamptz,denied boolean)
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare
    delivery uuid;
    issued timestamptz;
    fid bigint;
    previous text;
    next_state text;
    classification text;
    expiry timestamptz;
    old_expiry timestamptz;
    decision jsonb;
begin
    denied := false;
    select a.job_id,a.issued_at,p.finding_id,u.username,
        case p_nonce when a.take_nonce then 'take' when a.defer_nonce then 'defer' when a.normal_nonce then 'normal' end
    into delivery,issued,fid,actor,button
    from public.telegram_problem_actions708 a
    join public.notification_outbox j on j.id=a.job_id
    join public.semantic_finding_publications p on p.scenario_id=j.object_id
    left join public.auth_users u on u.id=j.recipient_user_id and u.id=p_user
        and u.is_active and not u.is_service and u.role in ('admin','operator')
    where a.bot_generation=p_bot and a.chat_id=p_chat and p_chat>0 and a.message_id=p_message
      and p_nonce in (a.take_nonce,a.defer_nonce,a.normal_nonce)
      and j.channel='telegram' and j.object_kind='semantic_finding' and j.state='accepted'
    for update of a;
    if not found then return; end if;
    if actor is null then
        denied := true;
        return next;
        return;
    end if;

    select f.status into previous from public.findings f
    where f.id=fid and f.status in ('new','confirmed','repeated')
      and public.is_semantic_finding_published_v1(f.id)
      and (f.rule_code<>'semantic.qw.file-acl-broad-write' or public.semantic_finding_in_domains_v265(f.id,null))
    for update of f;
    if not found then return; end if;
    if p_domains is not null and public.semantic_finding_in_domains_v265(fid,p_domains) is not true then
        denied := true;
        return next;
        return;
    end if;
    pressed_at := clock_timestamp();
    if issued<=pressed_at-interval '24 hours' or exists(
        select 1 from public.finding_status_history where finding_id=fid and changed_at>=issued
    ) then return; end if;

    select until_at into old_expiry from public.finding_queue_deferrals where finding_id=fid;
    if old_expiry>pressed_at then return; end if;
    if old_expiry is not null then
        insert into public.finding_status_history(finding_id,old_status,new_status,changed_at,changed_by)
        values(fid,'deferred',previous,old_expiry,'system');
        delete from public.finding_queue_deferrals where finding_id=fid;
    end if;

    -- Consume the whole keyboard in the same transaction as the queue decision.
    delete from public.telegram_problem_actions708 where job_id=delivery;
    case button
        when 'take' then next_state := 'active';
        when 'defer' then
            next_state := 'deferred';
            expiry := pressed_at+interval '1 hour';
            insert into public.finding_queue_deferrals(finding_id,until_at) values(fid,expiry);
        when 'normal' then
            next_state := 'closed';
            classification := 'expected';
    end case;
    update public.findings set status=case when next_state='deferred' then 'new' else next_state end,
        status_reason=classification,closed_at=case when next_state='closed' then pressed_at::text end,
        updated_at=pressed_at where id=fid;
    decision := jsonb_build_object('classification',classification,'until',expiry,'assignment_changed',false,
        'telegram_user_id',p_chat,'sli_user_id',p_user,'button',button);
    -- The queue history trigger also cancels the rule timers on acceptance.
    insert into public.finding_status_history(finding_id,old_status,new_status,changed_at,changed_by,note)
        values(fid,previous,next_state,pressed_at,actor,'sli.queue:'||decision::text);
    insert into public.access_audit_v4(actor_type,actor_id,action,target_type,target_key,outcome,details_json)
        values('telegram',p_user,'finding_queue_decision','finding',fid::text,'ok',
            jsonb_build_object('from',previous,'to',next_state,'decision',decision));
    insert into public.action_journal673(actor_kind,actor_name,section,action,object_kind,object_key,object_name,link,result)
        values('telegram',p_chat::text||' · '||actor,'notifications','telegram_problem_'||button,
            'finding',fid::text,'#'||fid::text,'/app/report/security.problems?id='||fid::text,'done');
    return next;
end $$;
revoke all on function public.telegram_problem_decision708(text,bigint,bigint,uuid,bigint,bigint[]) from public,adlog_user;
grant execute on function public.telegram_problem_decision708(text,bigint,bigint,uuid,bigint,bigint[]) to adlog_notification_worker;
reset role;
insert into public.schema_migrations(version,name) values(708,'telegram_problem_actions');
commit;
