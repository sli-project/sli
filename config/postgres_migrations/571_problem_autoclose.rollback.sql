begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_problem_autoclose571'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=571 and name='problem_autoclose')
       or exists(select 1 from public.schema_migrations where version>571) then
        raise exception 'problem_autoclose571_rollback_preflight' using errcode='55000';
    end if;
end $$;

drop trigger reopen_inactive_problem571 on public.findings;
set local role adlog_storage_owner;
do $$
declare original text;
begin
    for original in select definition from public.problem_autoclose_restore571 order by signature loop
        execute original;
    end loop;
end $$;
drop table public.problem_autoclose_restore571;
drop function public.reopen_inactive_problem571(),public.was_auto_closed571(bigint,text,text),
    public.close_inactive_problems571(bigint,timestamptz);
delete from public.schema_migrations where version=571 and name='problem_autoclose';
reset role;
revoke update(status_reason) on public.findings from adlog_storage_owner;
revoke select(finding_id,new_status,changed_at,changed_by,note) on public.finding_status_history from adlog_storage_owner;
commit;
