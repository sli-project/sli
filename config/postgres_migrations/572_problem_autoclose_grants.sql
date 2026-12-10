begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_problem_autoclose_grants572'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','SET')
       or not exists(select 1 from public.schema_migrations where version=571 and name='problem_autoclose')
       or exists(select 1 from public.schema_migrations where version>=572) then
        raise exception 'problem_autoclose_grants572_preflight' using errcode='55000';
    end if;
end $$;

set local role adlog_storage_owner;
-- Some installations already received these privileges from 571. Preserve them on rollback.
create table public.problem_autoclose_granted_columns572(
    relation regclass not null,
    privilege text not null,
    column_name name not null,
    primary key(relation,privilege,column_name)
);
revoke all on public.problem_autoclose_granted_columns572 from public;
do $$
declare
    target record;
    relation_owner name;
    added_columns text[];
    column_list text;
begin
    for target in select * from (values
        ('public.findings'::regclass,'UPDATE',array['status_reason']),
        ('public.finding_status_history'::regclass,'SELECT',array['finding_id','new_status','changed_at','changed_by','note'])
    ) as grants(relation,privilege,requested_columns) loop
        select pg_get_userbyid(relowner) into strict relation_owner from pg_class where oid=target.relation;
        if not pg_has_role(session_user,relation_owner,'SET') then
            raise exception 'problem_autoclose_grants572_table_owner_required' using errcode='42501';
        end if;
        execute format('set local role %I',relation_owner);
        execute format('lock table %s in access share mode',target.relation);
        if relation_owner <> (select pg_get_userbyid(relowner) from pg_class where oid=target.relation) then
            raise exception 'problem_autoclose_grants572_table_owner_changed' using errcode='55000';
        end if;

        select array_agg(col),string_agg(quote_ident(col),', ') into added_columns,column_list
        from unnest(target.requested_columns) as cols(col)
        where not has_column_privilege('adlog_storage_owner',target.relation,col,target.privilege);
        if column_list is not null then
            execute format('grant %s(%s) on %s to adlog_storage_owner',target.privilege,column_list,target.relation);
        end if;
        if exists(select 1 from unnest(target.requested_columns) as cols(col)
                  where not has_column_privilege('adlog_storage_owner',target.relation,col,target.privilege)) then
            raise exception 'problem_autoclose_grants572_column_privilege_missing' using errcode='42501';
        end if;

        set local role adlog_storage_owner;
        insert into public.problem_autoclose_granted_columns572(relation,privilege,column_name)
        select target.relation,target.privilege,unnest(added_columns);
    end loop;
end $$;
insert into public.schema_migrations(version,name) values(572,'problem_autoclose_grants');
reset role;
commit;
