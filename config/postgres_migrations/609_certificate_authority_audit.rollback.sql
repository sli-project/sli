begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_certificate_authority609'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=608 and name='workstation_sigma')
       or not exists(select 1 from public.schema_migrations where version=609 and name='certificate_authority_audit')
       or exists(select 1 from public.schema_migrations where version>609) then
        raise exception 'certificate_authority609_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
-- No persistent Windows changes or client leases to restore. Rollback discards all CA subscriptions.
drop function public.expire_certificate_authority609();
drop table public.sli_certificate_authority609;
reset role;
delete from public.schema_migrations where version=609 and name='certificate_authority_audit';
commit;
