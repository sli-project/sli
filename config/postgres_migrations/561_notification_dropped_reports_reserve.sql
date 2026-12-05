begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_notification_dropped_reports_reserve561'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=560 and name='notification_deferred_intents')
       or exists(select 1 from public.schema_migrations where version>=561) then
        raise exception 'notification_dropped_reports_reserve561_preflight' using errcode='55000';
    end if;
end $$;

set local role adlog_storage_owner;
create table public.notification_restore561(
    singleton boolean primary key default true check(singleton),
    maintenance text not null,
    report_publish text not null,
    status_publish text not null,
    counter_select_added boolean not null
);
revoke all on public.notification_restore561 from public;
insert into public.notification_restore561(maintenance,report_publish,status_publish,counter_select_added)
values(pg_get_functiondef('public.notification_maintain560()'::regprocedure),
       pg_get_functiondef('public.report_schedule_publish(uuid,uuid,jsonb)'::regprocedure),
       pg_get_functiondef('public.publish_system_status534(text,jsonb,timestamptz,interval)'::regprocedure),
       not has_column_privilege('adlog_notification_worker','public.notification_deferred_state560','dropped','SELECT'));

do $$ begin
    if (select counter_select_added from public.notification_restore561) then
        grant select(dropped) on public.notification_deferred_state560 to adlog_notification_worker;
    end if;
    if not has_column_privilege('adlog_notification_worker','public.notification_deferred_state560','dropped','SELECT')
       or has_any_column_privilege('adlog_notification_worker','public.notification_deferred560','SELECT') then
        raise exception 'notification_dropped_reports_reserve561_grants' using errcode='42501';
    end if;
end $$;

-- Parked intents refill only to the normal admission ceiling. The report
-- publisher can use the remaining capacity, up to the existing hard cap.
create function public.notification_admission_limits561()
returns table(refill_ceiling integer,hard_cap integer)
language sql immutable set search_path=pg_catalog,pg_temp as $$
    select 9000,10000
$$;
revoke all on function public.notification_admission_limits561() from public;
grant execute on function public.notification_admission_limits561() to adlog_report_producer_owner;

do $$
declare original text; patched text;
begin
    select maintenance into strict original from public.notification_restore561;
    patched:=replace(original,$old$select 10000-count(*) into free from public.notification_outbox
    where state in ('pending','sending','retry') and object_kind<>'system_status';$old$,
        $new$select refill_ceiling-(
        select count(*) from public.notification_outbox
        where state in ('pending','sending','retry') and object_kind<>'system_status'
    ) into free from public.notification_admission_limits561();$new$);
    if patched=original then raise exception 'notification_dropped_reports_reserve561_maintenance_shape'; end if;
    execute patched;

    -- An unreadable counter opens its own incident without closing a prior loss.
    select status_publish into strict original from public.notification_restore561;
    patched:=replace(original,$old$        order by row_key
    loop$old$,
        $new$        where not (p_area='workers' and old.row_key is not distinct from 'notification_delivery'
            and seen.row_key is null and p_rows @> '[{"row_key":"notification_counter_unreadable"}]'::jsonb)
        order by row_key
    loop$new$);
    if patched=original then raise exception 'notification_dropped_reports_reserve561_status_shape'; end if;
    execute patched;
end $$;

-- This existing definer belongs to adlog_report_producer_owner. Use the peer
-- migration session to replace it while retaining its owner and grants.
reset role;
do $$
declare original text; patched text;
begin
    select report_publish into strict original from public.notification_restore561;
    patched:=replace(original,$old$        from public.notification_outbox where state in ('pending','sending','retry');
    -- Explicit proposed admission policy, not a promise about delivery latency.
    if live_total+jobs>9000 or live_reports+jobs>1000 then$old$,
        $new$        from public.notification_outbox where state in ('pending','sending','retry') and object_kind<>'system_status';
    if exists(select 1 from public.notification_admission_limits561()
        where live_total+jobs>hard_cap or live_reports+jobs>hard_cap-refill_ceiling) then$new$);
    if patched=original then raise exception 'notification_dropped_reports_reserve561_report_shape'; end if;
    execute patched;
end $$;

set local role adlog_storage_owner;
insert into public.schema_migrations(version,name) values(561,'notification_dropped_reports_reserve');
reset role;
commit;
