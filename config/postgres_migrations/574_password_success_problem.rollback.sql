begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_threshold418'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','SET')
       or not exists(select 1 from public.schema_migrations where version=574 and name='password_success_problem')
       or exists(select 1 from public.schema_migrations where version>574) then
        raise exception 'password_success_problem574_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Suspend pending publications on the older worker and retain stored findings.
update public.semantic_policy_admission set enabled=false,updated_by='system:password-success-rollback',updated_at=now()
where enabled and policy_id like 'default:qw.password-success:%';

drop function public.verify_password_success574(bigint,jsonb);
do $$
declare
    signature regprocedure := 'public.ensure_default_qw_policy_v262(text,integer,text)'::regprocedure;
    original text := pg_get_functiondef(signature);
    patched text := replace(original,'''qw.disabled-account-logon'',''qw.password-success'',',
        '''qw.disabled-account-logon'',');
begin
    patched := replace(patched,$guard$or (pin->>'rule_id'='qw.password-success' and
           (s->>'plugin_id' is distinct from 'sli.windows.ad-dc' or s->>'collection_scope_id' is distinct from ''
            or pin->>'kind' is distinct from 'threshold' or pin->>'rule_version' is distinct from '1'
            or d->>'scenario_kind' is distinct from 'qw.password-success' or d#>>'{risk,class}' is distinct from 'critical'))
       or public.finding_evidence_scope_allowed($guard$,'or public.finding_evidence_scope_allowed(');
    if patched=original or strpos(patched,'''qw.password-success''')<>0 then
        raise exception 'password_success_problem574_rollback_policy_shape' using errcode='55000';
    end if;
    execute patched;
end $$;

delete from public.schema_migrations where version=574 and name='password_success_problem';
commit;
