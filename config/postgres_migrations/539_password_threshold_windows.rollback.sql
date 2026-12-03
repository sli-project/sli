begin;
select pg_advisory_xact_lock(hashtext('sli_password_threshold418'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=539 and name='password_threshold_windows')
       or exists(select 1 from public.schema_migrations where version>539) then
        raise exception 'password_threshold_windows539_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
drop function public.read_password_threshold_events539(jsonb,text,boolean,timestamptz,timestamptz,bigint,timestamptz,bigint,integer);
drop function public.password_threshold_pass539(jsonb,text,timestamptz,boolean);
alter table public.password_threshold_deferred539 rename to password_threshold_deferred_rollback539;
delete from public.schema_migrations where version=539 and name='password_threshold_windows';
commit;
