begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_agent_ad_binding_issuer_v274'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER') then
        raise exception 'agent_ad_auth_smb592_preflight' using errcode='42501';
    end if;
    if not exists(select 1 from public.schema_migrations where version=591 and name='ad_dc_ntlm')
       or not exists(select 1 from public.schema_migrations where version=592 and name='ad_dc_auth_smb')
       or exists(select 1 from public.schema_migrations where version>592)
       or not exists(select 1 from pg_proc p where p.oid=to_regprocedure('public.agent_ad_issue_binding()')
           and p.proowner='adlog_storage_owner'::regrole and p.prosecdef
           and p.proconfig=array['search_path=pg_catalog, pg_temp']
           and not exists(select 1 from aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a where a.grantee<>p.proowner)) then
        raise exception 'agent_ad_auth_smb592_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

lock table public.sli_agents, public.sli_agent_policy_history in share mode;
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
    if length(issuer)-length(replace(issuer,extension,''))<>2*length(extension) then
        raise exception 'agent_ad_auth_smb592_rollback_shape';
    end if;
    if exists (
        select 1 from (select assigned_modules from public.sli_agents
            union all select assigned_modules from public.sli_agent_policy_history) assignments
        cross join lateral jsonb_array_elements(assignments.assigned_modules) module
        where module->>'module_id'='sli.windows.ad-dc' and (module#>'{config,channels}') ?| array['Microsoft-Windows-Authentication/AuthenticationPolicyFailures-DomainController',
                          'Microsoft-Windows-SMBServer/Audit']
    ) then
        execute replace(issuer,extension,retained);
    else
        execute replace(issuer,extension,'');
    end if;
end $migration$;

delete from public.schema_migrations where version=592 and name='ad_dc_auth_smb';
commit;
