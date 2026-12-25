begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_file_audit_restore_keeps_others755'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=754 and name='detection_backlog_pages')
       or exists(select 1 from public.schema_migrations where version>=755) then
        raise exception 'file_audit_restore_keeps_others755_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- A folder that failed or never answered must not take the work away from the other folders.
create or replace function public.file_permissions_allowed405(p_agent uuid,p_revision text,p_scope text,p_verified boolean)
returns boolean language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    select public.file_permissions_single457(p_agent,p_revision,p_scope,p_verified) or exists(
        select 1
        from public.sli_agents a
        cross join lateral jsonb_array_elements(a.assigned_modules) m
        cross join lateral (select a.file_audit->'request' as request) r
        cross join lateral (
            select coalesce(jsonb_agg(root order by n) filter (where not removed), '[]'::jsonb) as remaining,
                   coalesce(jsonb_agg(root->>'collection_scope_id' order by n), '[]'::jsonb) as all_scopes,
                   coalesce(jsonb_agg(root->>'collection_scope_id' order by n) filter (where removed), '[]'::jsonb) as restored,
                   bool_and(coalesce(jsonb_typeof(a.file_audit#>array['permissions_retained',root->>'collection_scope_id','state'])='string',false))
                       filter (where not removed) as retained_listed,
                   bool_or(coalesce(a.file_audit#>>array['permissions_retained',root->>'collection_scope_id','state']='verified'
                       or (a.file_audit#>>array['permissions_retained',root->>'collection_scope_id','state']='failed'
                           and a.file_audit#>>array['permissions_retained',root->>'collection_scope_id','reason_code']='inventory_limit'),false))
                       filter (where not removed) as retained_working
            from jsonb_array_elements(r.request#>'{config,roots}') with ordinality items(root,n)
            cross join lateral (select coalesce((a.file_audit->'permissions_restore_scopes') ? (root->>'collection_scope_id'),false) as removed) s
        ) roots
        where a.id=p_agent and a.status='active' and p_verified is not null
          and a.collection_policy->'manage_windows_audit'='true'::jsonb
          and m->>'module_id'='sli.file-audit' and m->'enabled'='true'::jsonb
          and (select count(*) from jsonb_array_elements(a.assigned_modules) x where x->>'module_id'='sli.file-audit')=1
          and coalesce(m#>>'{config,source_kind}','server')='server'
          and m#>>'{config,policy_revision}'=r.request#>>'{command,policy_revision}'
          and (p_revision is null or p_revision=m#>>'{config,policy_revision}')
          and (p_scope is null or exists(select 1 from jsonb_array_elements(m#>'{config,roots}') scope
              where scope->>'collection_scope_id'=p_scope))
          and (
            (r.request#>>'{command,action}'='apply'
              and m->'config'=r.request->'config'
              and roots.all_scopes=a.file_audit->'permissions_scopes'
              and roots.all_scopes=r.request#>'{command,collection_scope_ids}'
              -- Events are taken once every folder of the command has answered and at least one is audited.
              and (not p_verified or (
                a.file_audit->>'state'<>'pending'
                and not exists(select 1 from jsonb_array_elements_text(roots.all_scopes) s(scope)
                    where a.file_audit#>>array['scopes',s.scope,'state'] is null)
                and exists(select 1 from jsonb_array_elements_text(roots.all_scopes) s(scope)
                    where a.file_audit#>>array['scopes',s.scope,'state']='verified'
                       or (a.file_audit#>>array['scopes',s.scope,'state']='failed'
                           and a.file_audit#>>array['scopes',s.scope,'reason_code']='inventory_limit')))))
            or
            (r.request#>>'{command,action}'='restore'
              and m->'config'=jsonb_set(r.request->'config','{roots}',roots.remaining)
              -- A held folder keeps the assignment. Events need every folder being turned off to have
              -- answered, whatever the answer, and one audited folder left: a failing turn-off stops nothing else.
              and roots.retained_listed
              and (not p_verified or (
                a.file_audit->>'state'<>'pending'
                and not exists(select 1 from jsonb_array_elements_text(roots.restored) s(scope)
                    where a.file_audit#>>array['scopes',s.scope,'state'] is null)
                and roots.retained_working))
              and jsonb_array_length(roots.remaining)>0
              and roots.restored=a.file_audit->'permissions_restore_scopes'
              and roots.restored=r.request#>'{command,collection_scope_ids}')
          )
    )
$$;

reset role;
insert into public.schema_migrations(version,name) values(755,'file_audit_restore_keeps_others');
commit;
