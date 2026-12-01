begin;
select pg_advisory_xact_lock(hashtext('sli_password_threshold418'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=526 and name='password_threshold_windows')
       or exists(select 1 from public.schema_migrations where version>526) then
        raise exception 'password_threshold_windows526_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
drop function public.password_threshold_episodes519(jsonb,text,boolean,jsonb);
alter function public.password_threshold_episodes_before526(jsonb,text,boolean,jsonb) rename to password_threshold_episodes519;
grant execute on function public.password_threshold_episodes519(jsonb,text,boolean,jsonb) to adlog_semantic_worker;
drop table public.password_threshold_episode_writes526;
drop function public.read_password_threshold_events526(jsonb,text,boolean,timestamptz,timestamptz,bigint,timestamptz,bigint,integer);
drop function public.password_threshold_pass526(jsonb,text,timestamptz,boolean);
alter table public.password_threshold_deferred526 rename to password_threshold_deferred_rollback526;
delete from public.schema_migrations where version=526 and name='password_threshold_windows';
commit;
