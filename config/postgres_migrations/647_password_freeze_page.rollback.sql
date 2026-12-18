begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_episode_freeze627'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select from public.schema_migrations where version=647 and name='password_freeze_page')
       or exists(select from public.schema_migrations where version>647) then
        raise exception 'password_freeze_page647_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
do $$ declare body text;
begin
    select definition into strict body from public.password_restore647;
    execute body;
end $$;
drop table public.password_restore647;
delete from public.schema_migrations where version=647 and name='password_freeze_page';
reset role;
commit;
