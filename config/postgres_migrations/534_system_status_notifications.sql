begin;
select pg_advisory_xact_lock(hashtext('sli_system_status_notifications534'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=530 and name='live_kerberos_problem_resumption')
       or exists(select 1 from public.schema_migrations where version>=534) then
        raise exception 'system_status_notifications534_preflight' using errcode='55000';
    end if;
end $$;
-- Native upgrades enter as the storage owner; the peer session grants access
-- to the two owner identity columns on the legacy table.
reset role;
grant select(user_id,owner_key) on public.access_platform_owners to adlog_storage_owner;
grant select(fqdn,is_archived) on public.domains to adlog_storage_owner;
grant select(worker_name,worker_id,process_pid,status,phase,expected_interval_seconds,started_at,heartbeat_at)
    on public.runtime_worker_heartbeats to adlog_notification_worker;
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
        patched:=replace(patched,$old$where state in ('pending','sending','retry')$old$,
            $new$where state in ('pending','sending','retry') and object_kind<>'system_status'$new$);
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
    perform pg_advisory_xact_lock(hashtext('notification_system_outbox534'));
    perform 1 from public.notification_subscriptions where enabled and object_kind='system_status' order by id for share;
    select 1000-count(*) into capacity from public.notification_outbox
    where object_kind='system_status' and state in ('pending','sending','retry');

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
grant execute on function public.publish_system_status534(text,jsonb,timestamptz,interval) to adlog_notification_worker;

-- Status inputs for the health mapper. The delivery identity sees collection
-- metadata without packet bodies, credential material or agent audit details.
create view public.notification_domains534 as
    select fqdn,is_archived from public.domains;

create view public.notification_agent_health534 as
    select a.id::text,a.host_id::text,a.instance_name,a.status,a.last_seen,a.created_at,
           a.registration_host_name,a.policy_revision,a.applied_policy_revision,a.applied_collection_state,
           jsonb_build_object('state',a.collection_policy->'state',
                              'interval_seconds',a.collection_policy->'interval_seconds') as collection_policy,
           coalesce((select jsonb_agg(jsonb_build_object('module_id',m->'module_id','enabled',m->'enabled',
                   'config',jsonb_build_object('domain_dns',m#>'{config,domain_dns}',
                        'source_name',m#>'{config,source_name}','paused',m#>'{config,paused}',
                        'channels',m#>'{config,channels}','schedule',m#>'{config,schedule}',
                        'capture_seconds',m#>'{config,capture_seconds}','policy_revision',m#>'{config,policy_revision}')))
               from jsonb_array_elements(a.assigned_modules) m), '[]'::jsonb) as assigned_modules,
           (select max(occurred_at) from public.sli_agent_audit
            where target=a.id::text and action='policy_ack' and details->>'revision'=a.policy_revision::text) as policy_applied_at
    from public.sli_agents a;

create function public.notification_collection_health534(requested jsonb)
returns table(agent_id text,module_id text,revision text,channel text,last_packet_at timestamptz,
    last_import_at timestamptz,pending_since timestamptz,read_error boolean,import_failure_reason text)
language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    with wanted as materialized (
        select * from jsonb_to_recordset(requested) as x(agent_id uuid,module_id text,revision text,channel text,snapshot boolean)
        where module_id in ('sli.windows.ad-dc','sli.ad-snapshot','sli.gpo-snapshot')
    ), queued as materialized (
        select s.agent_id,s.module_id,s.received_at,i.collection_revision,i.collection_channel,q.reason_code
        from public.sli_agent_packet_inbox i
        cross join lateral (
            select r.agent_id,r.module_id,r.received_at from public.sli_agent_receipts r
            where r.packet_id=i.packet_id offset 0
        ) s
        left join public.sli_agent_packet_quarantine q on q.packet_id=i.packet_id
        where i.imported_at is null and s.module_id in ('sli.windows.ad-dc','sli.windows.ad-dc-history')
    )
    select w.agent_id::text,w.module_id,w.revision,w.channel,r.received_at,h.last_import_at,
           pending.received_at,r.collection_read_error,pending.failure
    from wanted w
    left join lateral (
        select s.received_at,s.collection_read_error from public.sli_agent_stream_receipts s
        where s.agent_id=w.agent_id and s.module_id=w.module_id and s.collection_revision=w.revision
          and (s.collection_channel is null)=(w.channel is null)
          and coalesce(s.collection_channel,'')=coalesce(w.channel,'')
        order by s.received_at desc,s.sequence desc limit 1
    ) r on true
    left join public.sli_agent_stream_import_health h on h.agent_id=w.agent_id and h.module_id=w.module_id
        and h.revision=w.revision and h.channel is not distinct from w.channel and r.received_at is not null
    left join lateral (
        select min(q.received_at) filter(where q.reason_code is null) as received_at,max(q.reason_code) as failure
        from queued q where q.agent_id=w.agent_id and (
           (q.module_id=w.module_id and q.collection_revision=w.revision and q.collection_channel is not distinct from w.channel)
           or q.reason_code is not null)
    ) pending on true
    where not w.snapshot
    union all
    select w.agent_id::text,w.module_id,w.revision,w.channel,max(coalesce(c.completed_at,c.created_at)),
           max(c.published_at),min(c.created_at) filter(where c.publication_state='pending'),false,null::text
    from wanted w left join public.sli_agent_snapshot_cycles c on c.agent_id=w.agent_id and c.module_id=w.module_id
        and c.policy->>'policy_revision'=w.revision
    where w.snapshot
    group by w.agent_id,w.module_id,w.revision,w.channel
$$;
revoke all on public.notification_domains534,public.notification_agent_health534 from public;
revoke all on function public.notification_collection_health534(jsonb) from public;
grant select on public.notification_domains534,public.notification_agent_health534 to adlog_notification_worker;
grant execute on function public.notification_collection_health534(jsonb) to adlog_notification_worker;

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
    patched:=replace(patched,'order by case when streak>=3',
        'order by (j.object_kind=''system_status''),case when streak>=3');
    patched:=replace(patched,$old$case when job.object_kind='report_schedule' then 0 else least(3,streak+1) end$old$,
        $new$case job.object_kind when 'system_status' then streak when 'report_schedule' then 0 else least(3,streak+1) end$new$);
    execute patched;
end $$;
set local role adlog_storage_owner;
insert into public.schema_migrations(version,name) values(534,'system_status_notifications');
commit;
