begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_agent_ad_binding_issuer_v274'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER') then
        raise exception 'agent_ad_optional_logs590_preflight' using errcode='42501';
    end if;
    if not exists(select 1 from public.schema_migrations where version=589 and name='gpo_policy_event_reads')
       or not exists(select 1 from public.schema_migrations where version=590 and name='ad_dc_optional_logs')
       or exists(select 1 from public.schema_migrations where version>590)
       or not exists(select 1 from pg_proc p where p.oid=to_regprocedure('public.agent_ad_issue_binding()')
           and p.proowner='adlog_storage_owner'::regrole and p.prosecdef
           and p.proconfig=array['search_path=pg_catalog, pg_temp']
           and not exists(select 1 from aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a where a.grantee<>p.proowner)) then
        raise exception 'agent_ad_optional_logs590_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

lock table public.sli_agents, public.sli_agent_policy_history in share mode;
-- Keep the exact 3, 6 and 7 channel contracts and their generation checks.
-- Both optional booleans must be present; neither defaults to enabled.
do $migration$
declare
    issuer text := pg_get_functiondef('public.agent_ad_issue_binding()'::regprocedure);
    sentinel constant text := $seven$
               and not ((c->'channels') ?& array['Security','System','Directory Service',
                   'Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-TaskScheduler/Operational',
                   'DNS Server','DFS Replication']
                   and (select count(*) from jsonb_object_keys(c->'channels'))=7)$seven$;
    extended constant text := $extended$
               and not ((c->'channels') ?& array['Security','System','Directory Service',
                   'Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-TaskScheduler/Operational',
                   'DNS Server','DFS Replication','Microsoft-Windows-LAPS/Operational','Microsoft-Windows-DNSServer/Audit']
                   and (select count(*) from jsonb_object_keys(c->'channels'))=9)$extended$;
    retained constant text := left(extended,-1) || $keep$
                   and (coalesce(c->'channels' = o#>'{config,channels}',false) or c is not distinct from prior->'config'))$keep$;
begin
    if length(issuer)-length(replace(issuer,sentinel,''))<>2*length(sentinel)
       or length(issuer)-length(replace(issuer,'not ((c->''channels'') ? v.key)',''))<>2*length('not ((c->''channels'') ? v.key)') then
        raise exception 'agent_ad_optional_logs590_shape';
    end if;
    if length(issuer)-length(replace(issuer,sentinel||extended,''))<>2*length(sentinel||extended) then
        raise exception 'agent_ad_optional_logs590_rollback_shape';
    end if;
    -- Keep the exact prior channel mask, without enabling a second log.
    if exists (
        select 1 from (select assigned_modules from public.sli_agents
            union all select assigned_modules from public.sli_agent_policy_history) assignments
        cross join lateral jsonb_array_elements(assignments.assigned_modules) module
        where module->>'module_id'='sli.windows.ad-dc' and (module#>'{config,channels}') ? 'Microsoft-Windows-LAPS/Operational'
    ) then
        execute replace(issuer,sentinel||extended,sentinel||retained);
    else
        execute replace(issuer,sentinel||extended,sentinel);
    end if;
end $migration$;

delete from public.schema_migrations where version=590 and name='ad_dc_optional_logs';
commit;
