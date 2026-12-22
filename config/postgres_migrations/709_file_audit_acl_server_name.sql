begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_file_audit_acl_server_name709'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=708 and name='telegram_problem_actions')
       or exists(select 1 from public.schema_migrations where version>=709) then
        raise exception 'file_audit_acl_server_name709_preflight' using errcode='55000';
    end if;
end $$;

set local role adlog_storage_owner;

create function public.file_audit_server_domain_709(p_agent uuid, p_source_name text)
returns bigint language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    with host as (
        select coalesce(a.registration_host_name,dc.source_name) as name
        from public.sli_agents a
        left join public.sli_agent_module_bindings dc on dc.agent_id=a.id and dc.module_id='sli.windows.ad-dc'
        where a.id=p_agent
    )
    select case when count(*)=1 then min(s.domain_id) end
    from public.servers s
    where s.is_active and case when p_source_name is not null then s.hostname=p_source_name
        else (select lower(name) from host) in (lower(s.hostname),lower(s.fqdn)) end
$$;
revoke all on function public.file_audit_server_domain_709(uuid,text) from public;

CREATE OR REPLACE FUNCTION public.file_audit_snapshot_provenance_v264(p_agent uuid, p_snapshot uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare snap sli_plugin_file_audit.access_snapshots%rowtype; doc jsonb;
    command sli_plugin_file_audit.audit_commands%rowtype; policy jsonb; root jsonb; current_config jsonb;
    current_root jsonb; object jsonb; group_row jsonb; actual_hash text; matches integer:=0;
    domain bigint; result jsonb;
begin
    select * into snap from sli_plugin_file_audit.access_snapshots where snapshot_id=p_snapshot and public.agent_source_identity_v296(agent_id)=public.agent_source_identity_v296(p_agent);
    if not found or snap.contract_version<>1 then return null; end if;
    doc:=snap.snapshot;
    if jsonb_typeof(doc) is distinct from 'object' or octet_length(doc::text)>98304
       or doc- array['contract_id','collection_scope_id','policy_revision','observed_at_utc','scan_id','page_number',
           'has_more','completeness','unread_objects','share','local_groups','objects','snapshot_sha256','snapshot_id']<>'{}'::jsonb
       or (select count(*) from jsonb_object_keys(doc))<>14
       or doc->>'contract_id' is distinct from 'sli.file-audit.inventory.v1'
       or doc->>'snapshot_id' is distinct from snap.snapshot_id::text
       or doc->>'snapshot_sha256' is distinct from snap.snapshot_sha256
       or doc->>'collection_scope_id' is distinct from snap.collection_scope_id
       or jsonb_typeof(doc->'policy_revision') is distinct from 'string'
       or jsonb_typeof(doc->'observed_at_utc') is distinct from 'string'
       or length(doc->>'observed_at_utc')>40
       or doc->>'observed_at_utc' !~ '(Z|\+00:00)$'
       or doc->>'policy_revision' !~ '^[1-9][0-9]{0,15}$'
       or (doc->>'observed_at_utc')::timestamptz is distinct from snap.observed_at
       or doc->>'completeness' is distinct from snap.completeness
       or doc->>'completeness' not in ('complete','partial')
       or jsonb_typeof(doc->'page_number') is distinct from 'number'
       or jsonb_typeof(doc->'unread_objects') is distinct from 'number'
       or (doc->>'page_number')::integer not between 0 and 100000
       or (doc->>'unread_objects')::integer is distinct from snap.unread_objects
       or snap.unread_objects not between 0 and 100000
       or jsonb_typeof(doc->'has_more') is distinct from 'boolean'
       or jsonb_typeof(doc->'objects') is distinct from 'array'
       or jsonb_array_length(doc->'objects')>100000
       or jsonb_typeof(doc->'share') is distinct from 'object'
       or jsonb_typeof(doc->'local_groups') is distinct from 'object'
       or jsonb_typeof(doc->'scan_id') is distinct from 'string'
       or doc->>'scan_id' !~ '^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$'
       or snap.completeness='complete' and (snap.unread_objects<>0 or doc->'has_more'<>'false'::jsonb or doc->>'page_number'<>'0')
    then return null; end if;
    -- Trigger-derived digest includes successful full-document canonical bounds.
    -- NULL never authorizes legacy/invalid content. All live authority stays below.
    actual_hash:=snap.canonical_body_sha256;
    if actual_hash is null or actual_hash is distinct from snap.snapshot_sha256 then return null; end if;
    select m->'config' into strict current_config from public.sli_agents agent
        cross join lateral jsonb_array_elements(agent.assigned_modules) m
        where agent.id=public.agent_current_runtime_v296(p_agent) and agent.status='active' and coalesce(agent.source_host_id,agent.host_id)::text=snap.source_instance_id
          and m->>'module_id'='sli.file-audit' and m->'enabled'='true'::jsonb;
    for command in select c.* from sli_plugin_file_audit.audit_commands c
        where c.agent_id=snap.agent_id and c.source_instance_id=snap.source_instance_id
          and c.policy_revision::text=doc->>'policy_revision' and snap.collection_scope_id=any(c.collection_scope_ids)
          and c.command_id ~ '^[a-zA-Z0-9_-]{1,128}$'
          and c.command_sha256=encode(sha256(convert_to(jsonb_build_object(
              'contract_id','sli.file-audit.audit-command.v1','command_id',c.command_id,
              'action',c.action,'policy_revision',c.policy_revision::text,
              'collection_scope_ids',to_jsonb(c.collection_scope_ids))::text,'UTF8')),'hex') limit 2 loop
        if public.file_audit_snapshot_uuid_v264(command.command_id,actual_hash)<>snap.snapshot_id then continue; end if;
        select p.policy into strict policy from sli_plugin_file_audit.policy_revisions p
            where p.agent_id=snap.agent_id and p.source_instance_id=snap.source_instance_id and p.revision=command.policy_revision
              and p.policy_sha256=encode(sha256(convert_to(p.policy::text,'UTF8')),'hex');
        if policy->>'policy_revision' is distinct from doc->>'policy_revision'
           or coalesce(policy->>'source_kind','server') is distinct from coalesce(current_config->>'source_kind','server')
           or policy->>'source_name' is distinct from current_config->>'source_name'
        then continue; end if;
        select value into strict root from jsonb_array_elements(policy->'roots') where value->>'collection_scope_id'=snap.collection_scope_id;
        select value into strict current_root from jsonb_array_elements(current_config->'roots') where value->>'collection_scope_id'=snap.collection_scope_id;
        if root->>'path' is distinct from current_root->>'path' or root->>'share_name' is distinct from current_root->>'share_name'
           or jsonb_typeof(root->'important') is distinct from 'boolean'
           or doc#>>'{share,path}' is distinct from root->>'path' or doc#>>'{share,name}' is distinct from root->>'share_name'
           or jsonb_typeof(doc#>'{share,complete}') is distinct from 'boolean'
           or jsonb_typeof(doc#>'{share,dacl}') is distinct from 'string'
           or (doc->'share')-array['name','path','dacl','complete']<>'{}'::jsonb
           or (select count(*) from jsonb_object_keys(doc->'share'))<>4
           or jsonb_typeof(doc#>'{local_groups,complete}') is distinct from 'boolean'
           or jsonb_typeof(doc#>'{local_groups,groups}') is distinct from 'array'
           or jsonb_array_length(doc#>'{local_groups,groups}')>100
           or (doc->'local_groups')-array['complete','groups']<>'{}'::jsonb
           or (select count(*) from jsonb_object_keys(doc->'local_groups'))<>2
        then continue; end if;
        for object in select value from jsonb_array_elements(doc->'objects') loop
            if jsonb_typeof(object) is distinct from 'object'
               or (select count(*) from jsonb_object_keys(object))<>8
               or object-array['path','object_id','object_type','owner_sid','dacl','sacl','sacl_protected','sacl_missing']<>'{}'::jsonb
               or public.file_audit_path_in_root_v264(object->>'path',root->>'path') is not true
               or jsonb_typeof(object->'object_type') is distinct from 'string'
               or jsonb_typeof(object->'owner_sid') is distinct from 'string'
               or object->>'object_type' not in ('file','directory')
               or object->>'owner_sid' !~ '^S-1-([0-9]+-)*[0-9]+$'
               or jsonb_typeof(object->'object_id') is distinct from 'string' or length(object->>'object_id') not between 1 and 256
               or jsonb_typeof(object->'dacl') is distinct from 'string' or length(object->>'dacl') not between 1 and 65536
               or jsonb_typeof(object->'sacl') is distinct from 'string' or length(object->>'sacl') not between 1 and 65536
               or jsonb_typeof(object->'sacl_protected') is distinct from 'boolean'
               or jsonb_typeof(object->'sacl_missing') is distinct from 'boolean'
            then return null; end if;
        end loop;
        if exists(select 1 from jsonb_array_elements(doc->'objects') o
            group by lower((o->>'path') collate pg_catalog."pg_unicode_fast") having count(*)>1) then return null; end if;
        for group_row in select value from jsonb_array_elements(doc#>'{local_groups,groups}') loop
            if jsonb_typeof(group_row) is distinct from 'object'
               or group_row-array['group_sid','member_sids']<>'{}'::jsonb
               or (select count(*) from jsonb_object_keys(group_row))<>2
               or jsonb_typeof(group_row->'group_sid') is distinct from 'string'
               or group_row->>'group_sid' !~ '^S-1-([0-9]+-)*[0-9]+$'
               or jsonb_typeof(group_row->'member_sids') is distinct from 'array'
               or jsonb_array_length(group_row->'member_sids')>100
               or exists(select 1 from jsonb_array_elements(group_row->'member_sids') member
                   where jsonb_typeof(member)<>'string' or member#>>'{}' !~ '^S-1-([0-9]+-)*[0-9]+$')
            then return null; end if;
        end loop;
        if not exists(select 1 from sli_plugin_file_audit.audit_receipts receipt
            where receipt.command_id=command.command_id and receipt.agent_id=snap.agent_id
              and receipt.source_instance_id=snap.source_instance_id and receipt.policy_revision=command.policy_revision
              and receipt.collection_scope_id=snap.collection_scope_id and receipt.state in ('verified','partial','blocked')
              and receipt.observed_at=snap.observed_at) then continue; end if;
        domain:=public.file_audit_server_domain_709(public.agent_current_runtime_v296(p_agent),policy->>'source_name');
        if domain is null then continue; end if;
        matches:=matches+1;
        result:=jsonb_build_object('command_id',command.command_id,'policy_revision',command.policy_revision,
            'domain_id',domain,'important',root->'important','snapshot_sha256',actual_hash,
            'source_instance_id',snap.source_instance_id,'collection_scope_id',snap.collection_scope_id);
    end loop;
    if matches=1 then return result; end if;
    return null;
exception when data_exception or no_data_found or too_many_rows then return null;
    when raise_exception then return null;
end $function$;
CREATE OR REPLACE FUNCTION public.file_acl_link_binding_v265(p_finding bigint, p_installation uuid, p_source text, p_generation text, p_collection text, p_native text, p_sha text)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare candidates jsonb; resource jsonb; episode_domain bigint; policy jsonb; current_config jsonb;
    old_root jsonb; current_root jsonb; provenance jsonb; current_domain bigint; command text;
begin
    if not public.is_semantic_finding_published_v1(p_finding) or not starts_with(p_generation,'audit-command:')
       or not exists(select 1 from public.finding_evidence_refs f where f.finding_id=p_finding
        and f.installation_id=p_installation and f.plugin_id='sli.file-audit' and f.source_instance_id=p_source
        and f.source_generation=p_generation and f.collection_scope_id=p_collection
        and f.storage_kind='file_audit_snapshot' and f.native_id=p_native and f.sha256=p_sha) then return null; end if;
    command:=substr(p_generation,15);
    select jsonb_agg(jsonb_build_object('resource',q.resource,'domain_id',q.domain_id)) into candidates from (
      select distinct e.resource,e.domain_id from public.semantic_file_acl_portions p join public.semantic_file_acl_episodes e using(resource_key)
      where p.manifest @> jsonb_build_array(jsonb_build_object('snapshot_id',p_native,'snapshot_sha256',p_sha,'command_id',command))
        and e.resource->>'installation_id'=p_installation::text and e.resource->>'source_instance_id'=p_source
        and e.resource->>'collection_scope_id'=p_collection order by e.resource limit 2) q;
    if jsonb_array_length(candidates) is distinct from 1 then return null; end if;
    resource:=candidates->0->'resource'; episode_domain:=(candidates->0->>'domain_id')::bigint;
    if not exists(select 1 from public.semantic_default_installation where installation_id=p_installation) then return null; end if;
    select m->'config' into strict current_config from public.sli_agents a
      cross join lateral jsonb_array_elements(a.assigned_modules) m
      where a.id::text=resource->>'agent_id' and coalesce(a.source_host_id,a.host_id)::text=p_source and a.status='active'
        and m->>'module_id'='sli.file-audit' and m->'enabled'='true'::jsonb;
    select pr.policy into strict policy from sli_plugin_file_audit.audit_commands c
      join sli_plugin_file_audit.policy_revisions pr on pr.agent_id=c.agent_id and pr.source_instance_id=c.source_instance_id and pr.revision=c.policy_revision
      where c.command_id=command and c.agent_id::text=resource->>'agent_id' and c.source_instance_id=p_source
        and p_collection=any(c.collection_scope_ids)
        and pr.policy_sha256=encode(sha256(convert_to(pr.policy::text,'UTF8')),'hex');
    select value into strict old_root from jsonb_array_elements(policy->'roots') where value->>'collection_scope_id'=p_collection;
    select value into strict current_root from jsonb_array_elements(current_config->'roots') where value->>'collection_scope_id'=p_collection;
    if policy->>'source_name' is distinct from current_config->>'source_name'
       or old_root->>'path' is distinct from current_root->>'path'
       or old_root->>'share_name' is distinct from current_root->>'share_name' then return null; end if;
    current_domain:=public.file_audit_server_domain_709((resource->>'agent_id')::uuid,policy->>'source_name');
    if current_domain is null or current_domain is distinct from episode_domain then return null; end if;
    if exists(select 1 from sli_plugin_file_audit.access_snapshots where snapshot_id=p_native::uuid) then
      provenance:=public.file_audit_snapshot_provenance_v264((resource->>'agent_id')::uuid,p_native::uuid);
      if provenance is null or provenance->>'command_id' is distinct from command
         or provenance->>'domain_id' is distinct from episode_domain::text
         or not exists(select 1 from sli_plugin_file_audit.access_snapshots s where s.snapshot_id=p_native::uuid and s.snapshot_sha256=p_sha) then return null; end if;
    end if;
    return jsonb_build_object('resource',resource,'domain_id',episode_domain);
exception when no_data_found or too_many_rows or invalid_text_representation then return null;
end $function$;
CREATE OR REPLACE FUNCTION public.file_acl_native_verdict_v265(resource jsonb, result_id text, result_sha256 text)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare r sli_plugin_file_audit.rule_results%rowtype; s sli_plugin_file_audit.access_snapshots%rowtype;
    provenance jsonb; config jsonb; current_config jsonb; details jsonb; native_details jsonb; object jsonb; descriptor text;
    native_mask jsonb; mask bigint; count_links integer; subject text; selected_snapshot uuid; expected_id text;
begin
    if public.file_acl_resource_allowed_v265(resource) is not true then return jsonb_build_object('status','source_unbound'); end if;
    select * into r from sli_plugin_file_audit.rule_results q
      where q.result_id=file_acl_native_verdict_v265.result_id
        and q.result_sha256=file_acl_native_verdict_v265.result_sha256
        and q.agent_id::text=resource->>'agent_id' and q.source_instance_id=resource->>'source_instance_id'
        and q.collection_scope_id=resource->>'collection_scope_id';
    if not found or r.result_sha256<>encode(sha256(convert_to(r.result::text,'UTF8')),'hex') then
      return jsonb_build_object('status','result_hash_mismatch'); end if;
    if r.rule_version<>1 or r.conclusion_state<>'observed'
       or r.rule_code not in ('file-audit.broad-write','file-audit.direct-user-rights')
       or r.result->>'result_id' is distinct from r.result_id
       or r.result->>'rule_code' is distinct from r.rule_code
       or jsonb_typeof(r.result->'rule_version') is distinct from 'number'
       or r.result->>'rule_version' is distinct from '1'
       or r.result->>'agent_id' is distinct from r.agent_id::text
       or r.result->>'source_instance_id' is distinct from r.source_instance_id
       or r.result->>'collection_scope_id' is distinct from r.collection_scope_id
       or r.result->>'conclusion_state' is distinct from 'observed'
       or r.result->'action_ids' is distinct from '[]'::jsonb
       or r.result-array['result_id','rule_code','rule_version','agent_id','source_instance_id','collection_scope_id',
           'subject_sid','observed_at','conclusion_state','action_ids','snapshot_ids','details']<>'{}'::jsonb
       or (select count(*) from jsonb_object_keys(r.result))<>12 then
      return jsonb_build_object('status','blocked_result_detail_subset'); end if;
    select count(*),min(q.snapshot_id::text)::uuid into count_links,selected_snapshot
      from (select rs.snapshot_id from sli_plugin_file_audit.rule_snapshots rs
        where rs.result_id=r.result_id order by rs.snapshot_id limit 2) q;
    if count_links<>1 or r.result->'snapshot_ids' is distinct from jsonb_build_array(selected_snapshot::text) then
      return jsonb_build_object('status','snapshot_proof_mismatch'); end if;
    select * into s from sli_plugin_file_audit.access_snapshots q where q.snapshot_id=selected_snapshot
      and q.agent_id=r.agent_id and q.source_instance_id=r.source_instance_id and q.collection_scope_id=r.collection_scope_id;
    if not found then return jsonb_build_object('status','snapshot_proof_mismatch'); end if;
    provenance:=public.file_audit_snapshot_provenance_v264(r.agent_id,s.snapshot_id);
    if provenance is null then
      select p.policy into config from sli_plugin_file_audit.policy_revisions p
        where p.agent_id=r.agent_id and p.source_instance_id=r.source_instance_id
          and p.revision::text=s.snapshot->>'policy_revision';
      if found then
        if public.file_audit_server_domain_709(r.agent_id,config->>'source_name') is null then
          return jsonb_build_object('status','verified_excluded');
        end if;
      end if;
    end if;
    if provenance is null or r.result->>'observed_at' is distinct from s.snapshot->>'observed_at_utc'
       or r.observed_at is distinct from s.observed_at then return jsonb_build_object('status','snapshot_proof_mismatch'); end if;
    select p.policy into strict config from sli_plugin_file_audit.policy_revisions p
      where p.agent_id=r.agent_id and p.source_instance_id=r.source_instance_id
        and p.revision=(provenance->>'policy_revision')::bigint;
    details:=r.result->'details'; subject:=r.result->>'subject_sid';
    if jsonb_typeof(details) is distinct from 'object' or subject is null or subject !~ '^S-1-([0-9]+-)*[0-9]+$'
       or details-array['path','layer','ntfs_mask','share_mask','effective_smb_mask','effective_smb_state',
         'limitations','coverage_state','membership_complete','snapshot_sha256','principal']<>'{}'::jsonb
       or (select count(*) from jsonb_object_keys(details))<>11 then
      return jsonb_build_object('status','blocked_result_detail_subset'); end if;
    if coalesce(config->'service_account_exclusions','[]'::jsonb) ? subject then
      return jsonb_build_object('status','blocked_result_detail_subset'); end if;
    select m->'config' into strict current_config from public.sli_agents a
      cross join lateral jsonb_array_elements(a.assigned_modules) m
      where a.id=r.agent_id and a.status='active' and m->>'module_id'='sli.file-audit' and m->'enabled'='true'::jsonb;
    if coalesce(current_config->'service_account_exclusions','[]'::jsonb) ? subject then
      return jsonb_build_object('status','owner_denied'); end if;
    if details->>'layer'='ntfs' then
      select value into strict object from jsonb_array_elements(s.snapshot->'objects')
        where value->>'path'=details->>'path';
      descriptor:=object->>'dacl';
    elsif details->>'layer'='smb' and coalesce(config->>'source_kind','server')='server'
          and details->>'path'=s.snapshot#>>'{share,path}' then descriptor:=s.snapshot#>>'{share,dacl}';
    else return jsonb_build_object('status','blocked_result_detail_subset'); end if;
    native_mask:=public.file_acl_dacl_mask_v265(descriptor,array[subject],r.rule_code='file-audit.direct-user-rights');
    if native_mask->'supported' is distinct from 'true'::jsonb then return jsonb_build_object('status','unsupported_descriptor'); end if;
    mask:=(native_mask->>'mask')::bigint;
    if r.rule_code='file-audit.direct-user-rights' then
      if octet_length(details::text)>4096 then return jsonb_build_object('status','blocked_result_detail_subset'); end if;
      expected_id:=encode(sha256(convert_to(public.file_audit_snapshot_canonical_v264(jsonb_build_array(
        r.rule_code,1,jsonb_build_array(r.agent_id::text,r.source_instance_id,r.collection_scope_id),subject,
        '[]'::jsonb,jsonb_build_array(s.snapshot_id::text),details)),'UTF8')),'hex');
      if expected_id<>r.result_id then return jsonb_build_object('status','producer_identity_mismatch'); end if;
      return jsonb_build_object('status',case when (mask&852038)=0 then 'verified_excluded' else 'blocked_direct_ad_proof_unsupported' end);
    end if;
    -- A non-Everyone SID is unknown here; do not label it Domain Users from
    -- caller principal fields or a SID suffix.
    if subject<>'S-1-1-0' then return jsonb_build_object('status','blocked_broad_principal_unsupported'); end if;
    native_details:=jsonb_build_object('path',details->>'path','layer',details->>'layer',
      'ntfs_mask',case when details->>'layer'='ntfs' then mask else null end,
      'share_mask',case when details->>'layer'='smb' then mask else null end,
      'effective_smb_mask',null,'effective_smb_state','requires_review',
      'limitations',jsonb_build_array('privileges_and_conditional_aces_not_evaluated'),
      'coverage_state',s.completeness,'membership_complete',false,'snapshot_sha256',s.snapshot_sha256,'principal','{}'::jsonb);
    if details<>native_details or (mask&852038)=0 then return jsonb_build_object('status','blocked_result_detail_subset'); end if;
    expected_id:=encode(sha256(convert_to(public.file_audit_snapshot_canonical_v264(jsonb_build_array(
      r.rule_code,1,jsonb_build_array(r.agent_id::text,r.source_instance_id,r.collection_scope_id),subject,
      '[]'::jsonb,jsonb_build_array(s.snapshot_id::text),native_details)),'UTF8')),'hex');
    if expected_id<>r.result_id then return jsonb_build_object('status','producer_identity_mismatch'); end if;
    return jsonb_build_object('status','verified','severity','medium','resource',resource,'result',r.result,
      'result_sha256',r.result_sha256,'snapshot',s.snapshot,'config',config,'provenance',provenance,
      'grant_mask',mask,'evidence_ref',jsonb_build_object('scope',jsonb_build_object(
        'installation_id',resource->>'installation_id','plugin_id','sli.file-audit','source_instance_id',r.source_instance_id,
        'source_generation','audit-command:'||(provenance->>'command_id'),'collection_scope_id',r.collection_scope_id),
        'storage_kind','file_audit_snapshot','native_id',s.snapshot_id::text,'sha256',s.snapshot_sha256));
exception when no_data_found or too_many_rows or invalid_text_representation or numeric_value_out_of_range then
    return jsonb_build_object('status','blocked_result_detail_subset');
end $function$;
reset role;
insert into public.schema_migrations(version,name) values(709,'file_audit_acl_server_name');
commit;
