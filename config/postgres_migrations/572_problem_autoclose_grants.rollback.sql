begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_problem_autoclose_grants572'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','SET')
       or not exists(select 1 from public.schema_migrations where version=572 and name='problem_autoclose_grants')
       or exists(select 1 from public.schema_migrations where version>572) then
        raise exception 'problem_autoclose_grants572_rollback_preflight' using errcode='55000';
    end if;
end $$;

set local role adlog_storage_owner;
do $$
declare
    target record;
    relation_owner name;
begin
    for target in select relation,privilege,string_agg(quote_ident(column_name),', ') as column_list
        from public.problem_autoclose_granted_columns572 group by relation,privilege loop
        select pg_get_userbyid(relowner) into strict relation_owner from pg_class where oid=target.relation;
        if not pg_has_role(session_user,relation_owner,'SET') then
            raise exception 'problem_autoclose_grants572_table_owner_required' using errcode='42501';
        end if;
        execute format('set local role %I',relation_owner);
        execute format('lock table %s in access share mode',target.relation);
        if relation_owner <> (select pg_get_userbyid(relowner) from pg_class where oid=target.relation) then
            raise exception 'problem_autoclose_grants572_table_owner_changed' using errcode='55000';
        end if;
        execute format('revoke %s(%s) on %s from adlog_storage_owner',target.privilege,target.column_list,target.relation);
    end loop;
end $$;
set local role adlog_storage_owner;
drop table public.problem_autoclose_granted_columns572;
delete from public.schema_migrations where version=572 and name='problem_autoclose_grants';
reset role;
commit;
