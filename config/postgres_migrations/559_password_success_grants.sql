begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_success_grants559'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=558 and name='event_retention_setting')
       or exists(select 1 from public.schema_migrations where version>=559) then
        raise exception 'password_success_grants559_preflight' using errcode='55000';
    end if;
end $$;

set local role adlog_storage_owner;
-- Record only new grants so rollback preserves existing column rights.
create table public.password_success_granted_columns559(column_name name primary key);
revoke all on public.password_success_granted_columns559 from public;
do $$
declare
    findings_owner name;
    required_columns constant text[] := array['severity','updated_at','password_threshold_facts418'];
    added_columns text[];
    column_list text;
begin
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

    select array_agg(col),string_agg(quote_ident(col),', ') into added_columns,column_list
    from unnest(required_columns) as cols(col)
    where not has_column_privilege('adlog_storage_owner','public.findings',col,'UPDATE');
    if column_list is not null then
        execute format('grant update(%s) on public.findings to adlog_storage_owner',column_list);
    end if;
    if exists(select 1 from unnest(required_columns) as cols(col)
              where not has_column_privilege('adlog_storage_owner','public.findings',col,'UPDATE')) then
        raise exception 'password_success_grants559_column_update_missing' using errcode='42501';
    end if;

    set local role adlog_storage_owner;
    insert into public.password_success_granted_columns559(column_name) select unnest(added_columns);
end $$;
insert into public.schema_migrations(version,name) values(559,'password_success_grants');
reset role;
commit;
