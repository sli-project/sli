begin;
select pg_advisory_xact_lock(hashtext('sli_file_outside_hours726'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=726 and name='file_outside_hours')
       or exists(select 1 from public.schema_migrations where version>726) then
        raise exception 'file_outside_hours726_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

drop function public.file_outside_hours726(jsonb,timestamptz,timestamptz,text,boolean,text,text,jsonb,integer);
delete from public.schema_migrations where version=726 and name='file_outside_hours';
reset role;
commit;
