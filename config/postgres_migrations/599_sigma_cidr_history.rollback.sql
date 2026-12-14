begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_sigma_cidr_history599'));

do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=598 and name='workstation_sessions')
       or not exists(select 1 from public.schema_migrations where version=599 and name='sigma_cidr_history')
       or exists(select 1 from public.schema_migrations where version>599)
       or (select count(*) from pg_proc where proowner='adlog_storage_owner'::regrole and oid in (
           'public.sigma_test_cidr_scope599(jsonb,integer[])'::regprocedure,
           'public.sigma_test_cidr_candidates599(jsonb,timestamptz,timestamptz,integer[])'::regprocedure,
           'public.sigma_test_cidr_ceiling599(jsonb,timestamptz,timestamptz,integer[])'::regprocedure,
           'public.sigma_test_cidr_next599(jsonb,timestamptz,timestamptz,integer[],bigint,bigint)'::regprocedure
       ))<>4 then
        raise exception 'sigma_cidr_history599_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
drop function public.sigma_test_cidr_next599(jsonb,timestamptz,timestamptz,integer[],bigint,bigint);
drop function public.sigma_test_cidr_ceiling599(jsonb,timestamptz,timestamptz,integer[]);
drop function public.sigma_test_cidr_candidates599(jsonb,timestamptz,timestamptz,integer[]);
drop function public.sigma_test_cidr_scope599(jsonb,integer[]);
reset role;
delete from public.schema_migrations where version=599 and name='sigma_cidr_history';
commit;
