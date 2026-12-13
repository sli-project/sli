begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_qw_signal_evidence_retention584'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=584 and name='qw_signal_evidence_retention')
       or exists(select 1 from public.schema_migrations where version>584) then
        raise exception 'qw_signal_evidence_retention584_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Restore the policy. Previously expired inputs cannot be recreated.
do $$
declare original text;
begin
    select definition into strict original from public.qw_signal_retention_restore584;
    execute original;
end $$;
drop function public.qw_finding_proven584(bigint,uuid,jsonb);
drop table public.qw_signal_retention_restore584;

delete from public.schema_migrations where version=584 and name='qw_signal_evidence_retention';
reset role;
commit;
