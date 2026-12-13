begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_agent_ad_binding_issuer_v274'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER') then
        raise exception 'agent_ad_dfs_channel588_preflight' using errcode='42501';
    end if;
    if not exists(select 1 from public.schema_migrations where version=587 and name='disabled_account_refusal_reads')
       or not exists(select 1 from public.schema_migrations where version=588 and name='ad_dc_dfs_replication')
       or exists(select 1 from public.schema_migrations where version>588)
       or not exists(select 1 from pg_proc p where p.oid=to_regprocedure('public.agent_ad_issue_binding()')
           and p.proowner='adlog_storage_owner'::regrole and p.prosecdef
           and p.proconfig=array['search_path=pg_catalog, pg_temp']
           and not exists(select 1 from aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a where a.grantee<>p.proowner)) then
        raise exception 'agent_ad_dfs_channel588_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

lock table public.sli_agents, public.sli_agent_policy_history in share mode;
-- Both assignments and retained signed policies use the same issuer check.
-- Never add DFS Replication to an existing policy. Keep the exact three-
-- and six-channel shapes, generation membership checks and all issuer ACLs.
do $migration$
declare
    issuer text := pg_get_functiondef('public.agent_ad_issue_binding()'::regprocedure);
    six constant text := $six$is distinct from array['Directory Service','Security','System']
               and not ((c->'channels') ?& array['Security','System','Directory Service',
                   'Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-TaskScheduler/Operational','DNS Server']
                   and (select count(*) from jsonb_object_keys(c->'channels'))=6)$six$;
    seven constant text := $seven$
               and not ((c->'channels') ?& array['Security','System','Directory Service',
                   'Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-TaskScheduler/Operational',
                   'DNS Server','DFS Replication']
                   and (select count(*) from jsonb_object_keys(c->'channels'))=7)$seven$;
    retained constant text := $retained$
               and not ((c->'channels') ?& array['Security','System','Directory Service',
                   'Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-TaskScheduler/Operational',
                   'DNS Server','DFS Replication']
                   and (select count(*) from jsonb_object_keys(c->'channels'))=7
                   and (coalesce((o#>'{config,channels}') ? 'DFS Replication',false)
                        or c is not distinct from prior->'config'))$retained$;
begin
    if length(issuer)-length(replace(issuer,six,''))<>2*length(six)
       or length(issuer)-length(replace(issuer,'not ((c->''channels'') ? v.key)',''))<>2*length('not ((c->''channels'') ? v.key)') then
        raise exception 'agent_ad_issuer_shape_migration_unexpected';
    end if;
    if length(issuer)-length(replace(issuer,six||seven,''))<>2*length(six||seven) then
        raise exception 'agent_ad_dfs_channel588_rollback_shape';
    end if;
    -- A retained signed assignment must stay usable. During a rollback restrict
    -- the optional shape to already assigned controllers or the previous policy.
    if exists (
        select 1 from (select assigned_modules from public.sli_agents
            union all select assigned_modules from public.sli_agent_policy_history) assignments
        cross join lateral jsonb_array_elements(assignments.assigned_modules) module
        where module->>'module_id'='sli.windows.ad-dc' and (module#>'{config,channels}') ? 'DFS Replication'
    ) then
        execute replace(issuer,six||seven,six||retained);
    else
        execute replace(issuer,six||seven,six);
    end if;
end $migration$;

delete from public.schema_migrations where version=588 and name='ad_dc_dfs_replication';
commit;
