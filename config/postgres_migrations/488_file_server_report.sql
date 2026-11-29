begin;
select pg_advisory_xact_lock(hashtext('sli_file_server_report488'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=466 and name='file_action_groups')
       or exists(select 1 from public.schema_migrations where version>=488)
       or not pg_has_role(session_user,'adlog_file_audit_owner','MEMBER') then
        raise exception 'file_server_report488_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Group the selected observations before taking a cursor page.
create function public.file_action_series488(
    p_roots jsonb,p_tab text,p_start timestamptz,p_end timestamptz,p_path text,p_nested boolean,
    p_employee text,p_operation text,p_after jsonb,p_limit integer)
returns jsonb language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
declare result jsonb;
begin
    if jsonb_typeof(p_roots) is distinct from 'array' or jsonb_array_length(p_roots)>1000
       or p_tab not in ('actions','overview')
       or p_start is null or p_end is null or p_end<=p_start or p_end-p_start>interval '31 days'
       or p_limit is null or p_limit not between 1 and 200 or length(p_path)>4096 or length(p_employee)>256 then
        raise exception 'file_audit_report_parameters_invalid' using errcode='22023';
    end if;
    with roots as materialized (
        select distinct agent_id,source_instance_id,collection_scope_id
        from jsonb_to_recordset(p_roots) r(agent_id uuid,source_instance_id text,collection_scope_id text)
    ), observations as materialized (
        select a.*,primary_event.evidence_key,primary_event.event_id,primary_event.generation,old.path as old_path,
            date_bin(interval '1 minute',a.observed_at,timestamptz '2000-01-01 00:00:00+00') as minute,
            lower(replace(a.path,'/',chr(92)) collate pg_catalog.pg_unicode_fast) as object_key,
            lower(a.subject_sid) as account_key,
            regexp_replace(lower(replace(a.path,'/',chr(92)) collate pg_catalog.pg_unicode_fast),'[^\\]+$','') as parent_key
        from sli_plugin_file_audit.actions a join roots using(agent_id,source_instance_id,collection_scope_id)
        left join lateral (
            select edge.evidence_key,o.event_id,o.generation
            from sli_plugin_file_audit.action_evidence edge
            left join sli_plugin_file_audit.observations o using(evidence_key)
            where edge.action_id=a.action_id and edge.role='primary'
            order by edge.evidence_key limit 1
        ) primary_event on true
        left join lateral (
            select o.normalized->>'path' as path
            from sli_plugin_file_audit.action_evidence edge
            join sli_plugin_file_audit.observations o using(evidence_key)
            where a.operation='rename' and edge.action_id=a.action_id and edge.role='handle_context'
              and o.event_id=4663
            order by o.record_id desc limit 1
        ) old on true
        where a.observed_at>=p_start and a.observed_at<p_end
          and (coalesce(p_employee,'')='' or a.subject_sid=p_employee)
          and (coalesce(p_after->'show_service'='true'::jsonb,false)
              or (a.subject_sid='S-1-5-18' and a.operation='access_check') is not true)
    ), child_writes as (
        select distinct agent_id,source_instance_id,collection_scope_id,generation,minute,account_key,
            logon_id,server_process_id,parent_key
        from observations
        where operation='write' and event_id=4663 and outcome='success' and object_type<>'directory'
          and generation is not null and account_key is not null and logon_id is not null
    ), primary_writes as (
        select distinct evidence_key,collection_scope_id
        from observations where operation='write' and evidence_key is not null
    ), filtered as materialized (
        select o.*
        from observations o
        where (coalesce(p_path,'')='' or lower(o.path)=lower(p_path) or lower(o.old_path)=lower(p_path)
            or p_nested and (public.file_audit_path_in_root_v264(o.path,p_path)
                or o.old_path is not null and public.file_audit_path_in_root_v264(o.old_path,p_path)))

          and (nullif(p_after->>'path_search','') is null or exists (
              select 1 from unnest(array[o.path,o.old_path]) paths(path)
              cross join lateral (select replace(p_after->>'path_search','/',chr(92)) as term,
                                         replace(paths.path,'/',chr(92)) as candidate) normalized
              where case when left(term,2)=repeat(chr(92),2) or substring(term,2,2)=':'||chr(92)
                  then lower(rtrim(candidate,chr(92)))=lower(rtrim(term,chr(92)))
                      or p_nested and starts_with(lower(candidate),rtrim(lower(term),chr(92))||chr(92))
                  else strpos(lower(case when p_nested then candidate
                              else regexp_replace(candidate,'^.*\\','') end),lower(term))>0 end))
          and (coalesce(p_operation,'')='' or o.operation=p_operation
               or p_operation='access_denied' and o.outcome='failure')
          and (p_after->>'activity' is distinct from 'changes' or o.operation in ('write','rename'))
          -- One 4663 can project both WriteData and DELETE. The write carries the same saved record.
          and (o.operation<>'delete_right' or p_operation='delete_right' or not exists (
              select 1 from primary_writes w where w.evidence_key=o.evidence_key
                and w.collection_scope_id=o.collection_scope_id))
          and (o.operation<>'delete_right' or not exists (
              select 1 from sli_plugin_file_audit.action_evidence edge
              join sli_plugin_file_audit.actions rename on rename.action_id=edge.action_id
              where edge.evidence_key=o.evidence_key and edge.role='handle_context' and rename.operation='rename'
                and rename.agent_id=o.agent_id and rename.source_instance_id=o.source_instance_id
                and rename.collection_scope_id=o.collection_scope_id
                and rename.observed_at between o.observed_at and o.observed_at+interval '5 minutes'))
          -- Keep a standalone directory write. Fold a parent only when a direct child write
          -- corroborates it in the same collector generation, logon, process and minute.
          and (o.operation<>'write' or o.object_type='file' or o.event_id is distinct from 4663
               or (coalesce(o.access_mask,0)&2)=0
               or o.outcome<>'success' or not exists (
              select 1 from child_writes w where w.agent_id=o.agent_id and w.source_instance_id=o.source_instance_id
                and w.collection_scope_id=o.collection_scope_id and w.generation=o.generation and w.minute=o.minute
                and w.account_key=o.account_key and w.logon_id=o.logon_id
                and w.server_process_id is not distinct from o.server_process_id
                and w.parent_key=rtrim(o.object_key,chr(92))||chr(92)))
    ), series_candidates as (
        select *,
            case when generation is not null and account_key is not null and object_key is not null
                and outcome='success' and operation in ('write','read','delete','delete_right','rename','access_check')
                and parent_key<>'' and object_type is distinct from 'directory'
                then parent_key end as series_parent
        from filtered
    ), with_previous as (
        select *,lag(observed_at) over (
            partition by agent_id,source_instance_id,collection_scope_id,generation,account_key,
                operation,event_id,series_parent order by observed_at,action_id) as previous_at
        from series_candidates
    ), numbered as (
        select *,count(*) filter(where previous_at is null or observed_at-previous_at>interval '5 minutes') over (
            partition by agent_id,source_instance_id,collection_scope_id,generation,account_key,
                operation,event_id,series_parent order by observed_at,action_id rows unbounded preceding) as series_id
        from with_previous
    ), groups as materialized (
        select (array_agg(action_id order by observed_at desc,action_id desc))[1] as id,
            array_agg(action_id) as members,min(observed_at) as first_seen,max(observed_at) as last_seen,
            count(*) as weight,count(distinct object_key) as distinct_paths
        from numbered where p_tab='actions'
        group by agent_id,source_instance_id,collection_scope_id,generation,account_key,
            case when series_parent is null then minute end,
            case when series_parent is null and (generation is null or account_key is null or object_key is null) then action_id end,
            operation,coalesce(series_parent,object_key),case when series_parent is null then lower(old_path) end,
            case when series_parent is not null then series_id end,series_parent,event_id,outcome,denial_layer,
            case when outcome='failure' then client_ip end,case when outcome='failure' then access_mask end
    ), page as materialized (
        select * from groups where p_after->>'at' is null
            or (last_seen,id)<((p_after->>'at')::timestamptz,p_after->>'id')
        order by last_seen desc,id desc limit p_limit+1
    ), selected as (
        select * from page order by last_seen desc,id desc limit p_limit
    )
    select jsonb_build_object('service_filter_version',1,
        'items',coalesce((select jsonb_agg(to_jsonb(a)||jsonb_build_object(
            'id',g.id,'observed_at',g.last_seen,
            'path',case when g.distinct_paths>1 then case when o.parent_key ~ '^[a-z]:.$' then left(a.path,3)
                else regexp_replace(a.path,'[\\/][^\\/]+$','') end
                else a.path end,
            'old_path',case when g.distinct_paths<=1 then o.old_path end,
            'series_paths',case when g.distinct_paths>1 then (
                select jsonb_agg(path order by object_key) from (
                    select distinct on (member.object_key) member.object_key,member.path
                    from filtered member where member.action_id=any(g.members)
                    order by member.object_key,member.observed_at desc,member.action_id desc) paths) end,'event_code',o.event_id,'journal',case when o.event_id is not null then 'Security' end,
            'record_unit','action_group','count',g.weight,'first_seen_utc',g.first_seen,'last_seen_utc',g.last_seen,
            'aggregate',jsonb_build_object('unit','action_group','count',g.weight,
                'first_seen_utc',g.first_seen,'last_seen_utc',g.last_seen,'boundary','inside'),
            'member_actions',to_jsonb(g.members),
            'evidence',(select coalesce(jsonb_agg(jsonb_build_object(
                'reference',e.core_evidence_ref,'event_id',x.event_id,'record_id',x.record_id,'generation',x.generation,
                'role',e.role,'payload_sha256',x.payload_sha256,'path',x.normalized->>'path')
                order by (e.role='primary') desc,e.core_evidence_ref),'[]'::jsonb)
                from sli_plugin_file_audit.action_evidence e
                left join sli_plugin_file_audit.observations x using(evidence_key)
                where e.action_id=g.id)) order by g.last_seen desc,g.id desc)
            from selected g join observations o on o.action_id=g.id
            join sli_plugin_file_audit.actions a on a.action_id=g.id),'[]'::jsonb),
        'action_totals',case when p_tab='overview' then coalesce((
            select jsonb_agg(to_jsonb(t)) from (
                select agent_id,source_instance_id,collection_scope_id,count(*) as count
                from filtered group by agent_id,source_instance_id,collection_scope_id) t),'[]'::jsonb) end,
        'filtered_count',(select count(*) from groups),
        'has_more',(select count(*)>p_limit from page),
        'after',(select jsonb_build_object('at',last_seen,'id',id)
            from selected order by last_seen desc,id desc offset p_limit-1 limit 1))
    into result;
    return result;
end $$;

create function public.read_file_audit_scan_objects488(
    p_roots jsonb,p_snapshot uuid,p_end timestamptz,p_path text,p_nested boolean,
    p_employee text,p_operation text,p_after jsonb,p_limit integer)
returns jsonb language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
declare result jsonb;
begin
    if jsonb_typeof(p_roots) is distinct from 'array' or jsonb_array_length(p_roots)>1000
       or p_end is null or p_limit is null or p_limit<1 or p_limit>200
       or length(p_path)>4096 or length(p_employee)>256 then
        raise exception 'file_audit_report_parameters_invalid' using errcode='22023';
    end if;
    with roots as materialized (
        select distinct r as root from jsonb_array_elements(p_roots) r
    ), selected as materialized (
        select r.root,s.*
        from roots r cross join lateral (
            select s.* from sli_plugin_file_audit.access_snapshots s
            where s.agent_id::text=r.root->>'agent_id'
                and s.source_instance_id=r.root->>'source_instance_id'
                and s.collection_scope_id=r.root->>'collection_scope_id'
                and s.observed_at<p_end and (p_snapshot is null or s.snapshot_id=p_snapshot)
            order by s.observed_at desc,s.snapshot_id desc limit 1
        ) s
        join sli_plugin_file_audit.policy_revisions p on p.agent_id=s.agent_id
            and p.source_instance_id=s.source_instance_id and p.revision::text=s.snapshot->>'policy_revision'
        where exists(select 1 from jsonb_array_elements(p.policy->'roots') saved
            where saved->>'collection_scope_id'=s.collection_scope_id
                and lower(saved->>'path')=lower(r.root->>'path')
                and lower(coalesce(saved->>'share_name',''))=lower(coalesce(r.root->>'share_name','')))
    ), scan_pages as materialized (
        select seed.root,p.*
        from selected seed join sli_plugin_file_audit.access_snapshots p
            using(agent_id,source_instance_id,collection_scope_id)
        where p.observed_at<p_end
            and (p.snapshot_id=seed.snapshot_id or
                p.snapshot->>'scan_id'=seed.snapshot->>'scan_id'
                and p.snapshot->>'policy_revision'=seed.snapshot->>'policy_revision'
                and p.snapshot->>'source_generation' is not distinct from seed.snapshot->>'source_generation')
    ), objects as materialized (
        select distinct on(s.agent_id,s.source_instance_id,s.collection_scope_id,lower(o.value->>'path'))
            encode(sha256(convert_to('file-audit-object:'||s.snapshot_id::text||':'||lower(o.value->>'path'),'UTF8')),'hex') as id,
            s.observed_at,s.root||jsonb_build_object(
                'snapshot_id',s.snapshot_id,'observed_at',s.observed_at,'completeness',s.completeness,
                'unread_objects',s.unread_objects,'scan_id',s.snapshot->'scan_id',
                'page_number',s.snapshot->'page_number','inventory_has_more',s.snapshot->'has_more',
                'path',o.value->'path','object_type',o.value->'object_type',
                'owner_sid',o.value->'owner_sid','file_id',o.value->'object_id',
                'dacl_state',case when jsonb_typeof(o.value->'dacl')='string' then 'observed' else 'missing' end,
                'sacl_state',case when jsonb_typeof(o.value->'sacl')='string' then 'observed' else 'missing' end,
                'sacl_protected',o.value->'sacl_protected','record_unit','observed_object') as row
        from scan_pages s cross join lateral jsonb_array_elements(s.snapshot->'objects') with ordinality o(value,n)
        where public.file_audit_path_in_root_v264(o.value->>'path',s.root->>'path')
            and (coalesce(p_path,'')='' or lower(o.value->>'path')=lower(p_path)
                or p_nested and public.file_audit_path_in_root_v264(o.value->>'path',p_path))
            and (coalesce(p_employee,'')='' or o.value->>'owner_sid'=p_employee
                or position(';'||p_employee||')' in coalesce(o.value->>'dacl',''))>0
                or position(';'||p_employee||')' in coalesce(s.snapshot#>>'{share,dacl}',''))>0)
            and (coalesce(p_operation,'')='' or p_operation='permissions')
        order by s.agent_id,s.source_instance_id,s.collection_scope_id,lower(o.value->>'path'),
            s.observed_at desc,s.snapshot_id desc,o.n
    ), page as materialized (
        select * from objects where p_after->>'at' is null
            or (observed_at,id)<((p_after->>'at')::timestamptz,p_after->>'id')
        order by observed_at desc,id desc limit p_limit+1
    )
    select jsonb_build_object('service_filter_version',1,
        'items',coalesce((select jsonb_agg(row||jsonb_build_object('id',id) order by observed_at desc,id desc)
            from (select * from page order by observed_at desc,id desc limit p_limit) q),'[]'::jsonb),
        'filtered_count',(select count(*) from objects),
        'has_more',(select count(*)>p_limit from page),
        'after',(select jsonb_build_object('at',observed_at,'id',id) from page
            order by observed_at desc,id desc offset p_limit-1 limit 1),
        'snapshot_count',(select count(*) from selected),'record_unit','observed_object',
        'inventory_scope','retained_snapshot_pages') into result;
    return result;
end $$;

-- Look up an object across pages of the selected scan without crossing its source or policy.
create function public.read_file_audit_scan488(
    p_root jsonb,p_snapshot uuid,p_end timestamptz,p_path text)
returns jsonb language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
declare s sli_plugin_file_audit.access_snapshots%rowtype; policy jsonb; objects jsonb; result jsonb; object_page uuid;
begin
    if jsonb_typeof(p_root) is distinct from 'object' or p_snapshot is null or p_end is null
       or p_path is null or length(p_path)>4096
       or not public.file_audit_path_in_root_v264(p_path,p_root->>'path') then
        return null;
    end if;
    select q.* into s from sli_plugin_file_audit.access_snapshots q
        where q.snapshot_id=p_snapshot and q.agent_id::text=p_root->>'agent_id'
            and q.source_instance_id=p_root->>'source_instance_id'
            and q.collection_scope_id=p_root->>'collection_scope_id' and q.observed_at<p_end;
    if not found then return null; end if;
    select p.policy into policy from sli_plugin_file_audit.policy_revisions p
        where p.agent_id=s.agent_id and p.source_instance_id=s.source_instance_id
            and p.revision::text=s.snapshot->>'policy_revision';
    if policy is null or not exists(select 1 from jsonb_array_elements(policy->'roots') saved
        where saved->>'collection_scope_id'=s.collection_scope_id
            and lower(saved->>'path')=lower(p_root->>'path')
            and lower(coalesce(saved->>'share_name',''))=lower(coalesce(p_root->>'share_name',''))) then
        return null;
    end if;
    select coalesce(jsonb_agg(candidate.o),'[]'::jsonb),(array_agg(candidate.snapshot_id))[1]
        into objects,object_page
    from (
        select q.snapshot_id,o
        from sli_plugin_file_audit.access_snapshots q
        cross join lateral jsonb_array_elements(q.snapshot->'objects') o
        where q.agent_id=s.agent_id and q.source_instance_id=s.source_instance_id
            and q.collection_scope_id=s.collection_scope_id and q.observed_at<p_end
            and (q.snapshot_id=s.snapshot_id or
                q.snapshot->>'scan_id'=s.snapshot->>'scan_id'
                and q.snapshot->>'policy_revision'=s.snapshot->>'policy_revision'
                and q.snapshot->>'source_generation' is not distinct from s.snapshot->>'source_generation')
            and lower((o->>'path') collate pg_catalog.pg_unicode_fast)=lower(p_path collate pg_catalog.pg_unicode_fast)
        limit 2
    ) candidate;
    if jsonb_array_length(objects)=1 and object_page<>s.snapshot_id then
        select q.* into s from sli_plugin_file_audit.access_snapshots q where q.snapshot_id=object_page;
    end if;
    result:=jsonb_build_object(
        'root',p_root,'policy',policy,
        'snapshot',jsonb_build_object('id',s.snapshot_id,'observed_at',s.observed_at,
            'policy_revision',s.snapshot->'policy_revision','scan_id',s.snapshot->'scan_id',
            'page_number',s.snapshot->'page_number','has_more',s.snapshot->'has_more',
            'completeness',s.completeness,'unread_objects',s.unread_objects,
            'source_instance_id',s.source_instance_id,'source_generation',s.snapshot->'source_generation',
            'snapshot_sha256',s.snapshot_sha256),
        'share',s.snapshot->'share',
        'broad_write',coalesce((
            select jsonb_agg(jsonb_build_object('result_id',r.result_id,
                'sid',r.result->'subject_sid','layer',r.result#>'{details,layer}'))
            from sli_plugin_file_audit.rule_results r join sli_plugin_file_audit.rule_snapshots e using(result_id)
            where r.agent_id=s.agent_id and r.source_instance_id=s.source_instance_id
                and r.collection_scope_id=s.collection_scope_id and e.snapshot_id=s.snapshot_id
                and r.observed_at=s.observed_at
                and r.rule_code='file-audit.broad-write' and r.conclusion_state='observed'
                and (r.result#>>'{details,layer}'='smb' and lower(r.result#>>'{details,path}')=lower(p_root->>'path')
                    or r.result#>>'{details,layer}'='ntfs' and lower(r.result#>>'{details,path}')=lower(p_path))
        ),'[]'::jsonb),
        'object',case when jsonb_array_length(objects)=1 then objects->0 end,
        'object_state',case when jsonb_array_length(objects)=1 then 'observed'
            when jsonb_array_length(objects)=0 then 'not_observed' else 'ambiguous' end);
    with compatible_pages as (
        select h.snapshot_id,h.observed_at,h.completeness,h.unread_objects,
            h.snapshot->'policy_revision' as revision,h.snapshot->'scan_id' as scan_id,
            h.snapshot->'page_number' as page_number,h.snapshot->'has_more' as has_more,
            h.snapshot->>'source_generation' as generation
        from sli_plugin_file_audit.access_snapshots h
        join sli_plugin_file_audit.policy_revisions p on p.agent_id=h.agent_id
            and p.source_instance_id=h.source_instance_id and p.revision::text=h.snapshot->>'policy_revision'
        where h.agent_id=s.agent_id and h.source_instance_id=s.source_instance_id
            and h.collection_scope_id=s.collection_scope_id and h.observed_at<p_end
            and exists(select 1 from jsonb_array_elements(p.policy->'roots') saved
                where saved->>'collection_scope_id'=h.collection_scope_id
                    and lower(saved->>'path')=lower(p_root->>'path')
                    and lower(coalesce(saved->>'share_name',''))=lower(coalesce(p_root->>'share_name','')))
    ), scans as (
        select distinct on (coalesce(scan_id#>>'{}',snapshot_id::text),revision,generation) *
        from compatible_pages
        order by coalesce(scan_id#>>'{}',snapshot_id::text),revision,generation,
            page_number,observed_at desc,snapshot_id desc
    ), history as materialized (
        select * from scans order by observed_at desc,snapshot_id desc limit 201
    ) select result||jsonb_build_object(
        'snapshots',coalesce((select jsonb_agg(jsonb_build_object('id',snapshot_id,'observed_at',observed_at,
            'policy_revision',revision,'scan_id',scan_id,'page_number',page_number,'has_more',has_more,
            'completeness',completeness,'unread_objects',unread_objects) order by observed_at desc,snapshot_id desc)
            from (select * from history order by observed_at desc,snapshot_id desc limit 200) q),'[]'::jsonb),
        'snapshots_has_more',(select count(*)>200 from history)) into result;
    with known as materialized (
        select distinct on (lower(o->>'path')) q.snapshot_id,o
        from sli_plugin_file_audit.access_snapshots q
        cross join lateral jsonb_array_elements(q.snapshot->'objects') o
        where q.agent_id=s.agent_id and q.source_instance_id=s.source_instance_id
            and q.collection_scope_id=s.collection_scope_id and q.observed_at<p_end
            and (q.snapshot_id=s.snapshot_id or
                q.snapshot->>'scan_id'=s.snapshot->>'scan_id'
                and q.snapshot->>'policy_revision'=s.snapshot->>'policy_revision'
                and q.snapshot->>'source_generation' is not distinct from s.snapshot->>'source_generation')
            and public.file_audit_path_in_root_v264(o->>'path',p_root->>'path')
        order by lower(o->>'path'),q.observed_at desc,q.snapshot_id desc
        limit 201
    )
    select result||jsonb_build_object('objects',coalesce(jsonb_agg(jsonb_build_object(
        'id',encode(sha256(convert_to('file-audit-object:'||q.snapshot_id::text||':'||lower(o->>'path'),'UTF8')),'hex'),
        'path',o->'path','object_type',o->'object_type','owner_sid',o->'owner_sid',
        'file_id',o->'object_id','snapshot_id',q.snapshot_id) order by lower(o->>'path')),'[]'::jsonb),
        'objects_has_more',(select count(*)>200 from known)) into result
    from (select * from known order by lower(o->>'path') limit 200) q;
    return result;
end $$;

-- A large inventory must not suppress independently typed file observations.
-- Keep the continuity and action bounds, and independently bound optional ACL context.
reset role;
set local role adlog_file_audit_owner;

do $patch$
declare
    definition text;
    old_inventory constant text := $sql$          and s.observed_at between p_start-interval '1 day' and p_end$sql$;
    new_inventory constant text := $sql$          and s.observed_at between p_start-interval '1 day' and p_end
          and exists (
              select 1
              from jsonb_array_elements(s.snapshot->'objects') obj
              join jsonb_to_recordset(v_actions) a(collection_scope_id text,object_type text,
                   operation text,path text,old_path text,observed_at timestamptz)
                  on a.collection_scope_id=s.collection_scope_id
                  and lower(replace(coalesce(a.old_path,a.path),'/',chr(92)) collate pg_catalog.pg_unicode_fast)
                      =lower((obj->>'path') collate pg_catalog.pg_unicode_fast)
              where a.object_type='unknown' and a.operation in ('read','write','rename','delete')
                  and s.observed_at between a.observed_at-interval '1 day' and a.observed_at
          )$sql$;
    old_complete constant text := $sql$v_complete := jsonb_array_length(v_actions)<=4096 and jsonb_array_length(v_snapshots)<=100
        and octet_length(v_actions::text)+octet_length(v_snapshots::text)<=16777216$sql$;
    new_complete constant text := $sql$v_complete := jsonb_array_length(v_actions)<=4096
        and octet_length(v_actions::text)<=16777216$sql$;
    old_snapshots constant text := $sql$'snapshots',case when jsonb_array_length(v_snapshots)<=100 and octet_length(v_snapshots::text)<=8388608$sql$;
    new_snapshots constant text := $sql$'snapshots',case when jsonb_array_length(v_snapshots)<=100
                         and octet_length(v_snapshots::text)<=8388608
                         and octet_length(v_actions::text)+octet_length(v_snapshots::text)<=16777216$sql$;
begin
    definition := pg_get_functiondef('sli_plugin_file_audit.rule_context(uuid,uuid,timestamptz,timestamptz)'::regprocedure);
    if strpos(definition,old_inventory)=0
        or strpos(definition,old_complete)=0 or strpos(definition,old_snapshots)=0 then
        raise exception 'file_server_report488_rule_context_shape' using errcode='55000';
    end if;
    execute replace(replace(replace(definition,old_inventory,new_inventory),old_complete,new_complete),old_snapshots,new_snapshots);
end $patch$;

-- Audit uses resource state; permission findings use every page of the selected scan.
do $patch$
declare
    definition text;
    old_activities constant text := $sql$    ), scoped_actions as materialized (
        select a.* from sli_plugin_file_audit.actions a join roots r
          using(agent_id,source_instance_id,collection_scope_id)
        where a.observed_at>=p_start and a.observed_at<p_end$sql$;
    new_activities constant text := $sql$    ), scoped_actions as materialized (
        select a.* from sli_plugin_file_audit.actions a join roots r
          using(agent_id,source_instance_id,collection_scope_id)
        where p_tab<>'audit-state' and a.observed_at>=p_start and a.observed_at<p_end$sql$;
    old_findings constant text := $sql$          join latest_snapshots s using(snapshot_id)
        where p_tab='permissions'$sql$;
    new_findings constant text := $sql$          join sli_plugin_file_audit.access_snapshots s using(snapshot_id)
          join latest_snapshots latest on latest.agent_id=s.agent_id
            and latest.source_instance_id=s.source_instance_id and latest.collection_scope_id=s.collection_scope_id
            and (latest.snapshot_id=s.snapshot_id or latest.snapshot->>'scan_id'=s.snapshot->>'scan_id'
                and latest.snapshot->>'policy_revision'=s.snapshot->>'policy_revision'
                and latest.snapshot->>'source_generation' is not distinct from s.snapshot->>'source_generation'
                and s.observed_at<p_end)
        where p_tab='permissions'$sql$;
begin
    definition := pg_get_functiondef('sli_plugin_file_audit.report_rows(jsonb,text,timestamptz,timestamptz,text,boolean,text,text,jsonb,integer)'::regprocedure);
    if strpos(definition,old_activities)=0 or strpos(definition,old_findings)=0 then
        raise exception 'file_server_report488_report_rows_shape' using errcode='55000';
    end if;
    execute replace(replace(definition,old_activities,new_activities),old_findings,new_findings);
end $patch$;

reset role;
set local role adlog_storage_owner;

revoke all on function public.file_action_series488(jsonb,text,timestamptz,timestamptz,text,boolean,text,text,jsonb,integer),
    public.read_file_audit_scan488(jsonb,uuid,timestamptz,text),
    public.read_file_audit_scan_objects488(jsonb,uuid,timestamptz,text,boolean,text,text,jsonb,integer) from public;
grant execute on function public.file_action_series488(jsonb,text,timestamptz,timestamptz,text,boolean,text,text,jsonb,integer),
    public.read_file_audit_scan488(jsonb,uuid,timestamptz,text),
    public.read_file_audit_scan_objects488(jsonb,uuid,timestamptz,text,boolean,text,text,jsonb,integer) to adlog_user;
insert into public.schema_migrations(version,name) values(488,'file_server_report');
commit;
