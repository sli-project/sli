begin;
select pg_advisory_xact_lock(hashtext('sli_password_success_evidence502'));
set local role adlog_storage_owner;

do $$ begin
    execute (select definition from public.password_success_evidence_restore502);
end $$;
drop table public.password_success_evidence_restore502;
delete from public.schema_migrations where version=502 and name='password_success_evidence';
commit;
