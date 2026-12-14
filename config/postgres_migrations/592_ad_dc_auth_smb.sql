begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_agent_ad_binding_issuer_v274'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER') then
        raise exception 'agent_ad_auth_smb592_preflight' using errcode='42501';
    end if;
    if not exists(select 1 from public.schema_migrations where version=591 and name='ad_dc_ntlm')
       or exists(select 1 from public.schema_migrations where version>591)
       or not exists(select 1 from pg_proc p where p.oid=to_regprocedure('public.agent_ad_issue_binding()')
           and p.proowner='adlog_storage_owner'::regrole and p.prosecdef
           and p.proconfig=array['search_path=pg_catalog, pg_temp']
           and not exists(select 1 from aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a where a.grantee<>p.proowner)) then
        raise exception 'agent_ad_auth_smb592_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Channel assignments retain the exact 3, 6, 7 or 9 base names.
-- The issuer's boolean and generation checks still apply to every key.
do $migration$
declare
    issuer text := pg_get_functiondef('public.agent_ad_issue_binding()'::regprocedure);
    anchor constant text := $nine$
               and not ((c->'channels') ?& array['Security','System','Directory Service',
                   'Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-TaskScheduler/Operational',
                   'DNS Server','DFS Replication','Microsoft-Windows-LAPS/Operational','Microsoft-Windows-DNSServer/Audit']
                   and (select count(*) from jsonb_object_keys(c->'channels'))=9)$nine$;
    extension constant text := $extra$
               and not ((c->'channels') ?| array['Microsoft-Windows-Authentication/AuthenticationPolicyFailures-DomainController',
                          'Microsoft-Windows-SMBServer/Audit']
                   and (select array_agg(k order by k collate "C")
                        from jsonb_object_keys((c->'channels') - array['Microsoft-Windows-NTLM/Operational',
                          'Microsoft-Windows-Authentication/AuthenticationPolicyFailures-DomainController',
                          'Microsoft-Windows-SMBServer/Audit']) k)
                       in (array['Directory Service','Security','System'],
                           array['DNS Server','Directory Service','Microsoft-Windows-PowerShell/Operational',
                                 'Microsoft-Windows-TaskScheduler/Operational','Security','System'],
                           array['DFS Replication','DNS Server','Directory Service','Microsoft-Windows-PowerShell/Operational',
                                 'Microsoft-Windows-TaskScheduler/Operational','Security','System'],
                           array['DFS Replication','DNS Server','Directory Service','Microsoft-Windows-DNSServer/Audit',
                                 'Microsoft-Windows-LAPS/Operational','Microsoft-Windows-PowerShell/Operational',
                                 'Microsoft-Windows-TaskScheduler/Operational','Security','System']))$extra$;
    retained constant text := $keep$
               and not ((c->'channels') ?| array['Microsoft-Windows-Authentication/AuthenticationPolicyFailures-DomainController',
                          'Microsoft-Windows-SMBServer/Audit']
                   and (coalesce(c->'channels'=o#>'{config,channels}',false) or c is not distinct from prior->'config'))$keep$;
begin
    if length(issuer)-length(replace(issuer,anchor,''))<>2*length(anchor)
       or length(issuer)-length(replace(issuer,'not ((c->''channels'') ? v.key)',''))<>2*length('not ((c->''channels'') ? v.key)') then
        raise exception 'agent_ad_auth_smb592_shape';
    end if;
    if length(issuer)-length(replace(issuer,retained,''))=2*length(retained) then
        execute replace(issuer,retained,extension);
    elsif position('Microsoft-Windows-Authentication/AuthenticationPolicyFailures-DomainController' in issuer)=0
      and position('Microsoft-Windows-SMBServer/Audit' in issuer)=0 then
        execute replace(issuer,anchor,anchor||extension);
    else
        raise exception 'agent_ad_auth_smb592_unexpected_issuer';
    end if;
end $migration$;

insert into public.schema_migrations(version,name) values(592,'ad_dc_auth_smb');
commit;
