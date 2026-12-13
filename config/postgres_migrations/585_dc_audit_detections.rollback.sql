begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_dc_audit_detections585'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=585 and name='dc_audit_detections')
       or exists(select 1 from public.schema_migrations where version>585) then
        raise exception 'dc_audit_detections585_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Preserve findings, evidence, and the previous choices of administrators.
update public.semantic_policy_admission set enabled=false,updated_by='system:dc-audit-rollback585',updated_at=now()
where enabled and policy_id like 'default:qw.dc-%';

do $$
declare original text;
begin
    for original in select definition from public.dc_audit_restore585 loop
        execute original;
    end loop;
end $$;
drop table public.dc_audit_restore585;

delete from public.schema_migrations where version=585 and name='dc_audit_detections';
reset role;
commit;
