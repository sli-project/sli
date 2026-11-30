begin;
select pg_advisory_xact_lock(hashtext('sli_password_threshold418'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=519 and name='password_threshold_live')
       or exists(select 1 from public.schema_migrations where version>519) then
        raise exception 'password_threshold_live519_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
drop function public.complete_password_threshold_live519(jsonb,text,bigint);
drop function public.password_threshold_episodes519(jsonb,text,boolean,jsonb);
drop function public.password_threshold_pass519(jsonb,text,timestamptz,boolean);
drop table public.password_threshold_live_checkpoints519;
alter table public.semantic_identity_attack_episodes_v301 drop column password_live519;
drop index public.event_hot_password_cursor519;
drop index public.semantic_risk_fresh519;
delete from public.schema_migrations where version=519;
commit;
