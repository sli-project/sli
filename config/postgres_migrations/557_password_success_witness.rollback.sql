begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_success_witness557'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=557 and name='password_success_witness')
       or exists(select 1 from public.schema_migrations where version>557) then
        raise exception 'password_success_witness557_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
do $$
declare original text;
begin
    for original in select definition from public.password_success_functions557 loop
        execute original;
    end loop;
end $$;
drop function public.repair_password_success557(),public.password_success_pair557(bigint,jsonb,boolean),
    public.password_account557(text,text,text),public.password_address557(text);
drop table public.password_success_functions557,public.password_success_repair557;
delete from public.schema_migrations where version=557 and name='password_success_witness';
reset role;
revoke update(severity) on public.findings from adlog_storage_owner;
commit;
