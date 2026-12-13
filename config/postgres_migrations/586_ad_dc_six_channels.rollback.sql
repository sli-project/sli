begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_agent_ad_binding_issuer_v274'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER') then
        raise exception 'agent_ad_six_channels586_rollback_preflight' using errcode='42501';
    end if;
    if not exists(select 1 from public.schema_migrations where version=585 and name='dc_audit_detections')
       or not exists(select 1 from public.schema_migrations where version=586 and name='ad_dc_six_channels')
       or exists(select 1 from public.schema_migrations where version>586)
       or not exists(select 1 from pg_proc p where p.oid=to_regprocedure('public.agent_ad_issue_binding()')
           and p.proowner='adlog_storage_owner'::regrole and p.prosecdef
           and p.proconfig=array['search_path=pg_catalog, pg_temp']
           and not exists(select 1 from aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a where a.grantee<>p.proowner)) then
        raise exception 'agent_ad_six_channels586_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

lock table public.sli_agents, public.sli_agent_policy_history in share mode;
do $migration$
declare
    issuer text := pg_get_functiondef('public.agent_ad_issue_binding()'::regprocedure);
    legacy_shape constant text := $old$is distinct from array['Directory Service','Security','System']$old$;
    shape constant text := $new$is distinct from array['Directory Service','Security','System']
               and not ((c->'channels') ?& array['Security','System','Directory Service',
                   'Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-TaskScheduler/Operational','DNS Server']
                   and (select count(*) from jsonb_object_keys(c->'channels'))=6)$new$;
    retained_shape constant text := $retained$is distinct from array['Directory Service','Security','System']
               and not ((c->'channels') ?& array['Security','System','Directory Service',
                   'Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-TaskScheduler/Operational','DNS Server']
                   and (select count(*) from jsonb_object_keys(c->'channels'))=6
                   and (coalesce((o#>'{config,channels}') ?& array['Microsoft-Windows-PowerShell/Operational',
                       'Microsoft-Windows-TaskScheduler/Operational','DNS Server'],false) or c is not distinct from prior->'config'))$retained$;
    legacy_generations constant text := $old$v.key not in('Security','System','Directory Service')$old$;
    generations constant text := $new$not ((c->'channels') ? v.key)$new$;
begin
    if length(issuer)-length(replace(issuer,shape,''))<>2*length(shape)
       or length(issuer)-length(replace(issuer,generations,''))<>2*length(generations) then
        raise exception 'agent_ad_issuer_shape_migration_unexpected';
    end if;
    -- Already issued policies and signed history remain readable and editable for those DCs.
    -- Fresh assignments use the previous three-channel contract until reapplying the migration.
    if exists (
        select 1 from (select assigned_modules from public.sli_agents
            union all select assigned_modules from public.sli_agent_policy_history) assignments
        cross join lateral jsonb_array_elements(assignments.assigned_modules) module
        where module->>'module_id'='sli.windows.ad-dc'
          and (module#>'{config,channels}') ?| array['Microsoft-Windows-PowerShell/Operational',
              'Microsoft-Windows-TaskScheduler/Operational','DNS Server']
    ) then
        execute replace(issuer,shape,retained_shape);
    else
        execute replace(replace(issuer,shape,legacy_shape),generations,legacy_generations);
    end if;
end $migration$;

delete from public.schema_migrations where version=586 and name='ad_dc_six_channels';
commit;
