begin;
select pg_advisory_xact_lock(hashtext('sli_password_threshold418'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=517 and name='password_threshold_catchup')
       or exists(select 1 from public.schema_migrations where version>517) then
        raise exception 'password_threshold_catchup517_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
do $$ declare original text; begin
    select definition into strict original from public.password_threshold_publication_restore517;
    execute original;
end $$;
drop table public.password_threshold_publication_restore517;
drop function public.read_password_threshold_events517(jsonb,text,timestamptz,timestamptz,bigint,timestamptz,bigint,integer);
drop function public.write_password_threshold_pass517(jsonb,text,bigint,text,jsonb);
drop index public.event_hot_password_threshold517;
delete from public.schema_migrations where version=517 and name='password_threshold_catchup';
commit;
