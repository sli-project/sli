begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_autoclose_journal710'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=710 and name='autoclose_journal')
       or exists(select 1 from public.schema_migrations where version>710) then
        raise exception 'autoclose_journal710_preflight' using errcode='55000';
    end if;
end $$;

set local role adlog_storage_owner;
drop function public.record_problem_autoclose710(bigint);
reset role;
delete from public.schema_migrations where version=710 and name='autoclose_journal';
commit;
