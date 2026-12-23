begin;
select pg_advisory_xact_lock(hashtext('sli_file_ransom_check722'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=722 and name='file_ransom_check')
       or exists(select 1 from public.schema_migrations where version>722) then
        raise exception 'file_ransom_check722_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

drop function public.file_ransom_check722(bigint,bigint[],text);
drop index public.file_ransom_check722_episode;
delete from public.schema_migrations where version=722 and name='file_ransom_check';
reset role;
commit;
