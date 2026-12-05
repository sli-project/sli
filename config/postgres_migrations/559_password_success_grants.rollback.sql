begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_success_grants559'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=559 and name='password_success_grants')
       or exists(select 1 from public.schema_migrations where version>559) then
        raise exception 'password_success_grants559_rollback_preflight' using errcode='55000';
    end if;
end $$;

set local role adlog_storage_owner;
do $$
declare
    findings_owner name;
    column_list text;
begin
    select string_agg(quote_ident(column_name),', ') into column_list
    from public.password_success_granted_columns559;
    if column_list is null then return; end if;

    select pg_get_userbyid(relowner) into strict findings_owner
    from pg_catalog.pg_class where oid='public.findings'::regclass;
    if not pg_has_role(session_user,findings_owner,'SET') then
        raise exception 'password_success_grants559_findings_owner_required' using errcode='42501';
    end if;
    execute format('set local role %I',findings_owner);
    lock table public.findings in access share mode;
    if findings_owner <> (select pg_get_userbyid(relowner) from pg_catalog.pg_class where oid='public.findings'::regclass) then
        raise exception 'password_success_grants559_findings_owner_changed' using errcode='55000';
    end if;
    execute format('revoke update(%s) on public.findings from adlog_storage_owner',column_list);
end $$;
set local role adlog_storage_owner;
drop table public.password_success_granted_columns559;
delete from public.schema_migrations where version=559 and name='password_success_grants';
reset role;
commit;
