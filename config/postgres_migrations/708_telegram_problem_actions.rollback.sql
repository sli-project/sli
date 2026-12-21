begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_telegram_problem_actions708'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=708 and name='telegram_problem_actions')
       or exists(select 1 from public.schema_migrations where version>708) then
        raise exception 'telegram_problem_actions708_preflight' using errcode='55000';
    end if;
end $$;

set local role adlog_storage_owner;
drop function public.telegram_problem_decision708(text,bigint,bigint,uuid,bigint,bigint[]);
drop table public.telegram_problem_actions708;
reset role;

do $$
declare
    original_role text := current_setting('role');
begin
    perform set_config('role',pg_get_userbyid((select relowner from pg_class where oid='public.auth_users'::regclass)),true);
    revoke select(username,role,is_active,is_service) on public.auth_users from adlog_storage_owner;
    perform set_config('role',pg_get_userbyid((select relowner from pg_class where oid='public.access_audit_v4'::regclass)),true);
    revoke insert(actor_type,actor_id,action,target_type,target_key,outcome,details_json) on public.access_audit_v4 from adlog_storage_owner;
    revoke usage on sequence public.access_audit_v4_id_seq from adlog_storage_owner;
    perform set_config('role',original_role,true);
end $$;

delete from public.schema_migrations where version=708 and name='telegram_problem_actions';
commit;
