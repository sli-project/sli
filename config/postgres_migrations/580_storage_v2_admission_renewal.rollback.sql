begin;
select pg_advisory_xact_lock(hashtext('sli_storage_v2_admission_renewal580'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=580 and name='storage_v2_admission_renewal')
       or exists(select 1 from public.schema_migrations where version>580) then
        raise exception 'storage_v2_admission_renewal580_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

drop function public.renew_storage_v2_admission580();
drop function public.storage_v2_admission_canonical580(jsonb,integer);
drop function public.storage_v2_admission_timestamp580(timestamptz);
delete from public.schema_migrations where version=580;
commit;
