begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_notification_deferred_intents560'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=560 and name='notification_deferred_intents')
       or exists(select 1 from public.schema_migrations where version>560) then
        raise exception 'notification_deferred560_rollback_preflight' using errcode='55000';
    end if;
end $$;
do $$ begin
    execute (select definition from public.notification_deferred_restore560 where signature='public.notification_claim_fair()'::regprocedure);
end $$;

set local role adlog_storage_owner;
do $$ declare saved record; begin
    for saved in select definition from public.notification_deferred_restore560
        where signature<>'public.notification_claim_fair()'::regprocedure loop
        execute saved.definition;
    end loop;
end $$;
drop trigger notification_zdefer560 on public.notification_outbox;
-- Parked intents go back to the outbox; the old code has no deferral.
insert into public.notification_outbox
select (jsonb_populate_record(null::public.notification_outbox,
    d.row_json||jsonb_build_object('state','pending','available_at',clock_timestamp(),
        'updated_at',clock_timestamp(),'attempts',0,'lease_token',null,'lease_until',null,'result_code',null))).*
from public.notification_deferred560 d order by d.created_at,d.id
on conflict(object_kind,object_id,recipient_user_id,channel,change_key) do nothing;
drop function public.notification_maintain560();
drop function public.notification_defer_over_cap560();
drop index public.notification_outbox_active560;
drop table public.notification_deferred560,public.notification_deferred_state560,public.notification_deferred_restore560;
delete from public.schema_migrations where version=560 and name='notification_deferred_intents';
reset role;
commit;
