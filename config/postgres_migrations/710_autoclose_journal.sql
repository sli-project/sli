begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_autoclose_journal710'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=708 and name='telegram_problem_actions')
       or exists(select 1 from public.schema_migrations where version>=710) then
        raise exception 'autoclose_journal710_preflight' using errcode='55000';
    end if;
end $$;

set local role adlog_storage_owner;
create function public.record_problem_autoclose710(p_closed bigint) returns void
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    if p_closed is null or p_closed < 1 then
        raise exception 'invalid_autoclose_count' using errcode='22023';
    end if;
    insert into public.action_journal673(actor_kind,actor_name,section,action,object_kind,object_key,object_name,link,result,changes)
    values('sli','SLI','problems','problems_autoclosed','problem_autoclose','sweep','SLI',null,'done',
        jsonb_build_array(jsonb_build_object('field','closed','after',p_closed::text)));
end $$;
revoke all on function public.record_problem_autoclose710(bigint) from public,adlog_user;
grant execute on function public.record_problem_autoclose710(bigint) to adlog_storage_lifecycle_delete;
reset role;
insert into public.schema_migrations(version,name) values(710,'autoclose_journal');
commit;
