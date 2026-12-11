begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_guess_address_cohort576'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=576 and name='password_guess_address_cohort')
       or exists(select 1 from public.schema_migrations where version>576) then
        raise exception 'password_guess_address_cohort576_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

drop trigger store_password_guess_address576 on public.problem_queue_rows;
drop function public.store_password_guess_address576();
update public.problem_queue_rows set password_aliases=password_aliases-'guess_address_key'
where password_aliases ? 'guess_address_key';

delete from public.schema_migrations where version=576 and name='password_guess_address_cohort';
commit;
