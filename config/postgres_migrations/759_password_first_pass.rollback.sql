begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_threshold418'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=759 and name='password_first_pass')
       or exists(select 1 from public.schema_migrations where version>759) then
        raise exception 'password_first_pass759_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
do $$ declare saved record; begin
    for saved in select definition from public.password_first_pass_restore759 loop execute saved.definition; end loop;
end $$;
drop table public.password_first_pass_restore759;
delete from public.schema_migrations where version=759 and name='password_first_pass';
reset role;
commit;
