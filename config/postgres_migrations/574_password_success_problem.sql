begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_threshold418'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','SET')
       or not exists(select 1 from public.schema_migrations where version=573 and name='password_kerberos_failures')
       or exists(select 1 from public.schema_migrations where version>=574) then
        raise exception 'password_success_problem574_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

do $$
declare
    signature regprocedure := 'public.ensure_default_qw_policy_v262(text,integer,text)'::regprocedure;
    original text := pg_get_functiondef(signature);
    patched text := replace(original,'''qw.disabled-account-logon'',',
        '''qw.disabled-account-logon'',''qw.password-success'',');
begin
    patched := replace(patched,'or public.finding_evidence_scope_allowed(',
        $guard$or (pin->>'rule_id'='qw.password-success' and
           (s->>'plugin_id' is distinct from 'sli.windows.ad-dc' or s->>'collection_scope_id' is distinct from ''
            or pin->>'kind' is distinct from 'threshold' or pin->>'rule_version' is distinct from '1'
            or d->>'scenario_kind' is distinct from 'qw.password-success' or d#>>'{risk,class}' is distinct from 'critical'))
       or public.finding_evidence_scope_allowed($guard$);
    if patched=original or strpos(patched,'''qw.disabled-account-logon'',''qw.password-success'',')=0 then
        raise exception 'password_success_problem574_policy_shape' using errcode='55000';
    end if;
    execute patched;
end $$;

-- Only the two exact records of this proposal can prove the account and client.
create function public.verify_password_success574(p_finding bigint,p_document jsonb) returns boolean
language sql stable security definer set search_path=pg_catalog,public,pg_temp as $$
    with context as (select p_document->'password_success_context' as data),
    witness as (
        select c.event_id,c.time_created_utc as at,c.event_kind,c.domain_id,c.outcome,c.fields,c.method,
            ref.value=context.data->'success_ref' as success,
            public.password_account557(coalesce(c.method#>>'{$principals,TargetUserName}',c.fields->>'TargetUserName'),
                coalesce(d.netbios_name,''),coalesce(d.fqdn,'')) as account,
            public.password_address557(btrim(coalesce(c.method#>>'{$principals,IpAddress}',c.fields->>'IpAddress'))) as address
        from context cross join lateral jsonb_array_elements(p_document->'evidence_refs') ref
        join public.finding_event_copies337 c on c.finding_id=p_finding and c.evidence_role='semantic_scenario'
            and c.event_id=(ref.value->>'native_id')::bigint and c.source_sha256=decode(ref.value->>'sha256','hex')
        join public.domains d on d.id=c.domain_id
    )
    select p_document->>'rule_id'='qw.password-success'
        and public.qw_signal_evidence_allowed_v228(p_document,false)
        and exists (
            select 1 from context cross join witness s join witness f on f.domain_id=s.domain_id and f.account=s.account
            where s.success and not f.success and s.event_kind=4624 and s.domain_id=(context.data->>'domain_id')::bigint
                and s.account=context.data->>'account' and s.at=(p_document->>'occurred_at_utc')::timestamptz
                and s.at>f.at and s.at<=f.at+make_interval(secs=>(context.data#>>'{policy,window_seconds}')::integer)
                and host(coalesce(s.address,f.address))=context.data->>'source'
                and (f.event_kind=4771 and public.password_kerberos_bad_password573(f.outcome,f.fields,f.method)
                    and (f.method->'$origin')-'agent_id'-'log_source_id'=(s.method->'$origin')-'agent_id'-'log_source_id'
                    or s.address=f.address and (f.event_kind=4625 or f.event_kind=4776 and
                        coalesce(f.outcome->>'Status',f.fields->>'Status',f.method->>'Status') ~* '^(0x)?[0-9a-f]*[1-9a-f][0-9a-f]*$')))
$$;
revoke all on function public.verify_password_success574(bigint,jsonb) from public;
grant execute on function public.verify_password_success574(bigint,jsonb) to adlog_semantic_worker;

update public.semantic_policy_admission set enabled=true,updated_by='system:defaults',updated_at=now()
where not enabled and updated_by='system:password-success-rollback' and policy_id like 'default:qw.password-success:%';

insert into public.schema_migrations(version,name) values(574,'password_success_problem');
commit;
