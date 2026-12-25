begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_file_audit_partial_folder757'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=756 and name='detection_shared_policy_lock')
       or exists(select 1 from public.schema_migrations where version>=757) then
        raise exception 'file_audit_partial_folder757_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_file_audit_owner;
create index file_audit_first_page757 on sli_plugin_file_audit.access_snapshots
    (agent_id,source_instance_id,collection_scope_id,observed_at desc,snapshot_id desc)
    where snapshot->'page_number'='0'::jsonb;
reset role;
set local role adlog_storage_owner;

create table public.file_audit_partial_folder_restore757(signature text primary key,definition text not null);
revoke all on public.file_audit_partial_folder_restore757 from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;
insert into public.file_audit_partial_folder_restore757
select s.signature,pg_get_functiondef(s.signature::regprocedure)
from (values ('public.file_permissions_allowed405(uuid,text,text,boolean)'),
             ('public.file_permissions_single457(uuid,text,text,boolean)')) s(signature);

-- The audit of a folder stands once page 0 of its walk shows the root itself with a written entry.
create function public.file_audit_folder_covered757(p_agent uuid,p_scope text,p_revision text)
returns boolean language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    select coalesce((
        select exists(select 1 from jsonb_array_elements(first.snapshot->'objects') o
            where o->>'object_type'='directory' and o->>'path'=r->>'path' and o->'sacl_missing'='false'::jsonb)
        from public.sli_agents a
        cross join lateral jsonb_array_elements(a.file_audit#>'{request,config,roots}') r
        -- The newest first page by file_audit_first_page757; only that one page is opened.
        cross join lateral (
            select h.snapshot from sli_plugin_file_audit.access_snapshots h
            where h.agent_id=a.id and h.source_instance_id=coalesce(a.source_host_id,a.host_id)::text
              and h.collection_scope_id=p_scope and h.snapshot->'page_number'='0'::jsonb
              and (p_revision is null or h.snapshot->>'policy_revision'=p_revision)
            order by h.observed_at desc,h.snapshot_id desc
            limit 1) first
        where a.id=p_agent and r->>'collection_scope_id'=p_scope),false)
$$;
revoke all on function public.file_audit_folder_covered757(uuid,text,text) from public;

-- The only audited folder may have some objects closed against inherited audit: its events are still taken.
create or replace function public.file_permissions_single457(p_agent uuid,p_revision text,p_scope text,p_verified boolean)
returns boolean language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    select exists(
        select 1 from public.sli_agents a
        cross join lateral jsonb_array_elements(a.assigned_modules) m
        where a.id=p_agent and a.status='active' and p_verified is not null
          and a.collection_policy->'manage_windows_audit'='true'::jsonb
          and m->>'module_id'='sli.file-audit' and m->'enabled'='true'::jsonb
          and (select count(*) from jsonb_array_elements(a.assigned_modules) x
               where x->>'module_id'='sli.file-audit')=1
          and a.file_audit#>>'{request,command,action}'='apply'
          and m->'config'=a.file_audit#>'{request,config}'
          and coalesce(m#>>'{config,source_kind}','server')='server'
          and m#>>'{config,policy_revision}'=a.file_audit#>>'{request,command,policy_revision}'
          and (p_revision is null or p_revision=m#>>'{config,policy_revision}')
          and a.file_audit->>'permissions_scope'=m#>>'{config,roots,0,collection_scope_id}'
          and m#>'{config,roots,1}' is null
          and a.file_audit#>'{request,command,collection_scope_ids}'=jsonb_build_array(a.file_audit->>'permissions_scope')
          and (p_scope is null or p_scope=a.file_audit->>'permissions_scope')
          and (not p_verified or a.file_audit->>'state'='verified'
              or case when a.file_audit#>>array['scopes',a.file_audit->>'permissions_scope','state']='partial'
                      and a.file_audit#>>array['scopes',a.file_audit->>'permissions_scope','reason_code']='coverage_incomplete'
                  then public.file_audit_folder_covered757(a.id,a.file_audit->>'permissions_scope',
                      a.file_audit#>>'{request,command,policy_revision}')
                  else false end)
    )
$$;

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
                       filter (where not removed) as retained_working,
                   coalesce(jsonb_agg(root->>'collection_scope_id') filter (where not removed
                       and a.file_audit#>>array['permissions_retained',root->>'collection_scope_id','state']='partial'
                       and a.file_audit#>>array['permissions_retained',root->>'collection_scope_id','reason_code']='coverage_incomplete'),
                       '[]'::jsonb) as retained_partial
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
                and case when exists(select 1 from jsonb_array_elements_text(roots.all_scopes) s(scope)
                        where a.file_audit#>>array['scopes',s.scope,'state']='verified'
                           or (a.file_audit#>>array['scopes',s.scope,'state']='failed'
                               and a.file_audit#>>array['scopes',s.scope,'reason_code']='inventory_limit')) then true
                    else exists(select 1 from jsonb_array_elements_text(roots.all_scopes) s(scope)
                        where case when a.file_audit#>>array['scopes',s.scope,'state']='partial'
                                and a.file_audit#>>array['scopes',s.scope,'reason_code']='coverage_incomplete'
                            then public.file_audit_folder_covered757(a.id,s.scope,r.request#>>'{command,policy_revision}')
                            else false end) end)))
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
                and case when roots.retained_working then true
                    else exists(select 1 from jsonb_array_elements_text(roots.retained_partial) s(scope)
                        where public.file_audit_folder_covered757(a.id,s.scope,null)) end))
              and jsonb_array_length(roots.remaining)>0
              and roots.restored=a.file_audit->'permissions_restore_scopes'
              and roots.restored=r.request#>'{command,collection_scope_ids}')
          )
    )
$$;

reset role;
insert into public.schema_migrations(version,name) values(757,'file_audit_partial_folder');
commit;
