begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_notification_deferred_intents560'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=559 and name='password_success_grants')
       or exists(select 1 from public.schema_migrations where version>=560) then
        raise exception 'notification_deferred560_preflight' using errcode='55000';
    end if;
    if (select pg_get_userbyid(relowner) from pg_catalog.pg_class where oid='public.notification_outbox'::regclass)
       is distinct from 'adlog_storage_owner' then
        raise exception 'notification_deferred560_outbox_owner' using errcode='42501';
    end if;
end $$;

set local role adlog_storage_owner;

-- A full delivery queue must never cancel the finding that produced the
-- notification. Over the cap the intent is parked here under the outbox
-- idempotency key and moved to the outbox by the delivery worker, oldest first.
create table public.notification_deferred560(
    id uuid not null unique,
    object_kind text not null,
    object_id uuid not null,
    recipient_user_id bigint not null,
    channel text not null,
    change_key text not null,
    created_at timestamptz not null,
    row_json jsonb not null,
    primary key(object_kind,object_id,recipient_user_id,channel,change_key)
);
create index notification_deferred560_order on public.notification_deferred560(created_at,id);
-- Intents lost because even the deferred backlog was full. Reset when the
-- backlog drains; System Status reads it through adlog_user.
create table public.notification_deferred_state560(
    singleton boolean primary key default true check(singleton),
    dropped bigint not null default 0 check(dropped>=0),
    last_dropped_at timestamptz
);
insert into public.notification_deferred_state560 values(true,0,null);
revoke all on public.notification_deferred560,public.notification_deferred_state560 from public;
grant select on public.notification_deferred_state560 to adlog_user;
-- The cap check counts these rows on every insert.
create index notification_outbox_active560 on public.notification_outbox(object_kind)
    where state in ('pending','sending','retry');

create function public.notification_defer_over_cap560() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare active bigint; backlog bigint;
begin
    if new.state<>'pending' or new.object_kind='system_status'
       or current_setting('sli.notification_promoting',true)='on' then
        return new;
    end if;
    select count(*) into active from public.notification_outbox
    where state in ('pending','sending','retry') and object_kind<>'system_status';
    if active<10000 then return new; end if;
    -- A key already in the outbox stays the caller's duplicate to handle.
    if exists(select 1 from public.notification_outbox o where o.object_kind=new.object_kind
              and o.object_id=new.object_id and o.recipient_user_id=new.recipient_user_id
              and o.channel=new.channel and o.change_key=new.change_key) then
        return new;
    end if;
    select count(*) into backlog from (select 1 from public.notification_deferred560 limit 100000) bounded;
    if backlog>=100000 then
        update public.notification_deferred_state560 set dropped=dropped+1,last_dropped_at=clock_timestamp();
        return null;
    end if;
    insert into public.notification_deferred560(id,object_kind,object_id,recipient_user_id,channel,change_key,created_at,row_json)
    values(new.id,new.object_kind,new.object_id,new.recipient_user_id,new.channel,new.change_key,new.created_at,to_jsonb(new))
    on conflict do nothing;
    return null;
end $$;
revoke all on function public.notification_defer_over_cap560() from public;
-- Trigger order is by name: this one must see rows the severity gate keeps.
create trigger notification_zdefer560 before insert on public.notification_outbox
for each row execute function public.notification_defer_over_cap560();

-- Called by the claim function only. First an interrupted send (expired lease)
-- becomes an unknown outcome instead of a second provider call; then deferred
-- intents move to the outbox while active jobs are below the cap.
create function public.notification_maintain560() returns void
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare expired record; free integer;
begin
    for expired in
        select id,channel,attempts+1 as next_attempt from public.notification_outbox
        where state='sending' and lease_until<=clock_timestamp() and channel in ('smtp','telegram')
        order by lease_until,id limit 100 for update skip locked
    loop
        update public.notification_outbox set state='delivery_unknown',result_code=expired.channel||'_outcome_unknown',
            attempts=expired.next_attempt,lease_token=null,lease_until=null,updated_at=clock_timestamp()
        where id=expired.id;
        insert into public.notification_attempts(job_id,attempt,state,result_code)
        values(expired.id,expired.next_attempt,'delivery_unknown',expired.channel||'_outcome_unknown')
        on conflict do nothing;
    end loop;

    if not exists(select 1 from public.notification_deferred560) then
        update public.notification_deferred_state560 set dropped=0 where dropped<>0;
        return;
    end if;
    perform pg_advisory_xact_lock(hashtext('notification_outbox_admission'));
    select 10000-count(*) into free from public.notification_outbox
    where state in ('pending','sending','retry') and object_kind<>'system_status';
    if free>0 then
        perform set_config('sli.notification_promoting','on',true);
        with moved as (
            delete from public.notification_deferred560 where id in (
                select id from public.notification_deferred560 order by created_at,id limit least(free,1000) for update skip locked)
            returning id,created_at,row_json
        )
        insert into public.notification_outbox
        select (jsonb_populate_record(null::public.notification_outbox,
            moved.row_json||jsonb_build_object('state','pending','available_at',clock_timestamp(),
                'updated_at',clock_timestamp(),'attempts',0,'lease_token',null,'lease_until',null,'result_code',null))).*
        from moved order by moved.created_at,moved.id
        on conflict(object_kind,object_id,recipient_user_id,channel,change_key) do nothing;
        perform set_config('sli.notification_promoting','off',true);
    end if;
    if not exists(select 1 from public.notification_deferred560) then
        update public.notification_deferred_state560 set dropped=0 where dropped<>0;
    end if;
end $$;
revoke all on function public.notification_maintain560() from public;
grant execute on function public.notification_maintain560() to adlog_report_producer_owner;

create table public.notification_deferred_restore560(signature regprocedure primary key, definition text not null);
revoke all on public.notification_deferred_restore560 from public;
insert into public.notification_deferred_restore560
select signature,pg_get_functiondef(signature) from (values
    ('public.insert_problem_notification423(uuid,text,text,text,timestamptz)'::regprocedure),
    ('public.enqueue_qw_finding_notifications(uuid)'::regprocedure),
    ('public.enqueue_dc_catalog_notifications401(uuid)'::regprocedure),
    ('public.notification_claim_fair()'::regprocedure)
) targets(signature);

do $$ declare saved record; patched text; begin
    for saved in select * from public.notification_deferred_restore560
        where signature<>'public.notification_claim_fair()'::regprocedure loop
        patched:=regexp_replace(saved.definition,
            '\mif\M[^;]*?raise exception ''notification_queue_full''\s*;\s*end if\s*;','','g');
        if patched=saved.definition or patched like '%notification_queue_full%' then
            raise exception 'notification_deferred560_publisher_shape';
        end if;
        execute patched;
    end loop;
end $$;

-- Verified, not assumed: the web role reads the counter, the claim function's
-- owner runs the maintenance, and nobody else touches the parked intents.
do $$ begin
    if not has_table_privilege('adlog_user','public.notification_deferred_state560','SELECT')
       or not has_function_privilege('adlog_report_producer_owner','public.notification_maintain560()','EXECUTE')
       or has_function_privilege('adlog_notification_worker','public.notification_maintain560()','EXECUTE')
       or has_table_privilege('adlog_notification_worker','public.notification_deferred560','SELECT')
       or has_table_privilege('adlog_user','public.notification_deferred560','SELECT') then
        raise exception 'notification_deferred560_grants' using errcode='42501';
    end if;
end $$;

reset role;
do $$ declare original text; patched text; begin
    original:=pg_get_functiondef('public.notification_claim_fair()'::regprocedure);
    patched:=replace(original,'perform public.report_delivery_identity();',
        'perform public.report_delivery_identity();'||chr(10)||'    perform public.notification_maintain560();');
    if patched=original then raise exception 'notification_deferred560_claim_shape'; end if;
    original:=patched;
    patched:=regexp_replace(original,
        '\s+or \(j\.state=''sending'' and j\.lease_until<=clock_timestamp\(\)\)\)',')');
    if patched=original or patched like '%j.state=''sending''%' then
        raise exception 'notification_deferred560_claim_shape';
    end if;
    execute patched;
end $$;
set local role adlog_storage_owner;
insert into public.schema_migrations(version,name) values(560,'notification_deferred_intents');
reset role;
commit;
