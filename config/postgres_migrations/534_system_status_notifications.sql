begin;
select pg_advisory_xact_lock(hashtext('sli_system_status_notifications534'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=530 and name='live_kerberos_problem_resumption')
       or exists(select 1 from public.schema_migrations where version>=534) then
        raise exception 'system_status_notifications534_preflight' using errcode='55000';
    end if;
end $$;
grant select(user_id,owner_key) on public.access_platform_owners to adlog_storage_owner;
set local role adlog_storage_owner;

alter table public.notification_subscriptions add column object_kind text not null default 'semantic_finding'
    check(object_kind in ('semantic_finding','system_status'));
grant update(object_kind) on public.notification_subscriptions to adlog_user;
create unique index notification_system_recipient534 on public.notification_subscriptions(recipient_user_id,channel)
    where object_kind='system_status';

alter table public.notification_outbox
    add column system_status jsonb,
    drop constraint notification_outbox_object_kind_check,
    drop constraint notification_outbox_publication,
    drop constraint notification_outbox_change_key_check;
alter table public.notification_outbox
    add constraint notification_outbox_object_kind_check check(object_kind in ('test_problem','semantic_finding','report_schedule','system_status')),
    add constraint notification_outbox_publication check (
        (object_kind in ('test_problem','report_schedule','system_status') and publication_scenario_id is null)
        or (object_kind='semantic_finding' and publication_scenario_id is not null and object_id=publication_scenario_id)
    ),
    add constraint notification_outbox_change_key_check check(
        change_key ~ '^(initial|low|medium|high|critical)(:(historical_replay|history_import))?$'
        or (object_kind='semantic_finding' and change_key ~ '^(problem:[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|reopen:[1-9][0-9]*)$')
        or (object_kind='system_status' and change_key ~ '^(agents|storage|workers):[a-zA-Z0-9_.:-]{1,180}$')
    ),
    add constraint notification_system_payload534 check((object_kind='system_status')=(system_status is not null));

create table public.notification_system_restore534(signature regprocedure primary key, definition text not null);
revoke all on public.notification_system_restore534 from public;
insert into public.notification_system_restore534
select signature,pg_get_functiondef(signature) from (values
    ('public.insert_problem_notification423(uuid,text,text,text,timestamptz)'::regprocedure),
    ('public.enqueue_qw_finding_notifications(uuid)'::regprocedure),
    ('public.enqueue_dc_catalog_notifications401(uuid)'::regprocedure),
    ('public.notification_claim_fair()'::regprocedure)
) targets(signature);

do $$ declare saved record; patched text; begin
    for saved in select * from public.notification_system_restore534 where signature<>'public.notification_claim_fair()'::regprocedure loop
        patched:=replace(saved.definition,'where enabled order by id for share',
            'where enabled and object_kind=''semantic_finding'' order by id for share');
        patched:=regexp_replace(patched,'(where enabled)(\s+and (not exists|s.channel))',
            '\1 and s.object_kind=''semantic_finding''\2','g');
        patched:=replace(patched,'where enabled order by recipient_user_id',
            'where enabled and object_kind=''semantic_finding'' order by recipient_user_id');
        patched:=replace(patched,'where enabled and channel=any(eligible_channels)',
            'where enabled and object_kind=''semantic_finding'' and channel=any(eligible_channels)');
        if patched=saved.definition then raise exception 'system_status_notifications534_publisher_shape'; end if;
        execute patched;
    end loop;
end $$;

create table public.notification_system_observations534(area text primary key, observed_at timestamptz not null);
create table public.notification_system_incidents534(
    area text not null, row_key text not null, title text not null, subject text not null,
    opened_at timestamptz not null, reminded boolean not null default false,
    primary key(area,row_key)
);
revoke all on public.notification_system_observations534,public.notification_system_incidents534 from public;

create function public.publish_system_status534(p_area text,p_rows jsonb,p_at timestamptz,p_reminder interval)
returns integer language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare issue record; transition text; event_id uuid; queued integer; added integer:=0; capacity integer;
begin
    if p_area not in ('agents','storage','workers') or jsonb_typeof(p_rows) is distinct from 'array'
       or p_at is null or p_reminder is null or p_reminder<=interval '0' then
        raise exception 'invalid_system_status_observation' using errcode='22023';
    end if;
    if not exists(select 1 from public.notification_subscriptions where enabled and object_kind='system_status') then return 0; end if;

    insert into public.notification_system_observations534 as prior values(p_area,p_at)
    on conflict(area) do update set observed_at=excluded.observed_at where prior.observed_at<excluded.observed_at;
    if not found then return 0; end if;
    perform pg_advisory_xact_lock(hashtext('notification_outbox_admission'));
    perform 1 from public.notification_subscriptions where enabled and object_kind='system_status' order by id for share;
    select 10000-count(*) into capacity from public.notification_outbox where state in ('pending','sending','retry');

    for issue in
        select coalesce(old.row_key,seen.row_key) as row_key,
            coalesce(seen.title,old.title) as title,coalesce(seen.subject,old.subject) as subject,
            old.opened_at,old.reminded,seen.row_key is not null as failing
        from (select * from public.notification_system_incidents534 where area=p_area) old
        full join jsonb_to_recordset(p_rows) as seen(row_key text,title text,subject text) using(row_key)
        order by row_key
    loop
        transition:=case when not issue.failing then 'recovered' when issue.opened_at is null then 'failed'
                         when not issue.reminded and p_at-issue.opened_at>=p_reminder then 'reminder' end;
        if transition is not null then
            event_id:=gen_random_uuid();
            insert into public.notification_outbox(id,subscription_id,subscription_revision,object_kind,object_id,
                recipient_user_id,channel,change_key,system_status)
            select gen_random_uuid(),s.id,s.revision,'system_status',event_id,s.recipient_user_id,s.channel,
                p_area||':'||issue.row_key,jsonb_build_object('title',issue.title,'subject',issue.subject,'transition',transition)
            from public.notification_subscriptions s join public.notification_channels c on c.kind=s.channel
            where s.enabled and s.object_kind='system_status' and c.enabled;
            get diagnostics queued=row_count;
            if queued>capacity then raise exception 'notification_queue_full'; end if;
            if queued=0 then continue; end if;
            capacity:=capacity-queued;
            added:=added+queued;
        end if;

        if issue.failing then
            insert into public.notification_system_incidents534 as incident(area,row_key,title,subject,opened_at,reminded)
            values(p_area,issue.row_key,issue.title,issue.subject,coalesce(issue.opened_at,p_at),coalesce(transition='reminder',false))
            on conflict(area,row_key) do update set title=excluded.title,subject=excluded.subject,
                reminded=incident.reminded or excluded.reminded;
        else
            delete from public.notification_system_incidents534 where area=p_area and row_key=issue.row_key;
        end if;
    end loop;
    return added;
end $$;
revoke all on function public.publish_system_status534(text,jsonb,timestamptz,interval) from public;
grant execute on function public.publish_system_status534(text,jsonb,timestamptz,interval) to adlog_user;

-- A connected Telegram channel has both enabled metadata and a self binding
-- created by the successful chat-binding flow.
create function public.ensure_system_status_default534() returns void
language sql security definer set search_path=pg_catalog,pg_temp as $$
    insert into public.notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled,object_kind)
    select gen_random_uuid(),owner.user_id,owner.user_id,'telegram',true,'system_status'
    from public.access_platform_owners owner
    where owner.owner_key='primary' and exists(select 1 from public.notification_channels where kind='telegram' and enabled)
      and exists(select 1 from public.notification_subscriptions binding where binding.channel='telegram'
          and binding.owner_user_id=owner.user_id and binding.recipient_user_id=owner.user_id)
      and not exists(select 1 from public.notification_subscriptions where object_kind='system_status')
    on conflict do nothing
$$;
revoke all on function public.ensure_system_status_default534() from public;
select public.ensure_system_status_default534();

create function public.system_status_on_telegram_enable534() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    perform public.ensure_system_status_default534();
    return new;
end $$;
revoke all on function public.system_status_on_telegram_enable534() from public;
create trigger system_status_on_telegram_enable534 after update of enabled on public.notification_channels
for each row when(new.kind='telegram' and new.enabled) execute function public.system_status_on_telegram_enable534();

reset role;
do $$ declare original text; patched text; begin
    original:=pg_get_functiondef('public.notification_claim_fair()'::regprocedure);
    patched:=replace(original,$old$in ('test_problem','semantic_finding','report_schedule')$old$,
        $new$in ('test_problem','semantic_finding','report_schedule','system_status')$new$);
    if patched=original then raise exception 'system_status_notifications534_claim_shape'; end if;
    execute patched;
end $$;
set local role adlog_storage_owner;
insert into public.schema_migrations(version,name) values(534,'system_status_notifications');
commit;
