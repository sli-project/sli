begin;
select pg_advisory_xact_lock(hashtext('sli_file_outside_hours720'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=719 and name='file_inbox_purge')
       or exists(select 1 from public.schema_migrations where version>=720) then
        raise exception 'file_outside_hours720_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create function public.file_outside_hours720(
    p_roots jsonb,p_start timestamptz,p_end timestamptz,p_path text,p_nested boolean,
    p_employee text,p_operation text,p_after jsonb,p_limit integer)
returns jsonb language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
declare result jsonb;
begin
    if jsonb_typeof(p_roots) is distinct from 'array' or jsonb_array_length(p_roots)>1000
       or p_start is null or p_end is null or p_end<=p_start or p_end-p_start>interval '31 days'
       or p_limit is null or p_limit<1 or p_limit>200 or length(p_path)>4096 or length(p_employee)>256 then
        raise exception 'file_audit_report_parameters_invalid' using errcode='22023';
    end if;
    with roots as materialized (
        select distinct agent_id,source_instance_id,collection_scope_id
        from jsonb_to_recordset(p_roots) r(agent_id uuid,source_instance_id text,collection_scope_id text)
    ), page as materialized (
        -- Bound each ordered index scan before merging the authorized roots.
        select candidate.* from roots r cross join lateral (
            select a.*,old.path as old_path
            from sli_plugin_file_audit.actions a
            left join lateral (
                select o.normalized->>'path' as path
                from sli_plugin_file_audit.action_evidence edge
                join sli_plugin_file_audit.observations o using(evidence_key)
                where a.operation='rename' and edge.action_id=a.action_id and edge.role='handle_context'
                  and o.event_id=4663
                order by o.record_id desc limit 1
            ) old on true
            where (a.agent_id,a.source_instance_id,a.collection_scope_id)=(r.agent_id,r.source_instance_id,r.collection_scope_id)
              and a.object_type='file' and a.outcome='success' and nullif(a.subject_sid,'') is not null
              and a.operation in ('read','write','delete','rename')
              and (a.observed_at,a.action_id)<(coalesce((p_after->>'at')::timestamptz,p_end),coalesce(p_after->>'id',''))
              and a.observed_at>=p_start and a.observed_at<p_end
              and (coalesce(p_path,'')='' or public.file_audit_path_in_root_v264(a.path,p_path) and p_nested
                   or lower(a.path)=lower(p_path) or lower(old.path)=lower(p_path)
                   or old.path is not null and p_nested and public.file_audit_path_in_root_v264(old.path,p_path))
              and (coalesce(p_employee,'')='' or a.subject_sid=p_employee)
              and (coalesce(p_operation,'')='' or a.operation=p_operation)
              and (p_after->>'activity' is distinct from 'changes' or a.operation in ('write','rename'))
            order by a.observed_at desc,a.action_id desc limit p_limit+1
        ) candidate
        order by observed_at desc,action_id desc limit p_limit+1
    ), selected as (
        select * from page order by observed_at desc,action_id desc limit p_limit
    )
    select jsonb_build_object('service_filter_version',1,'items',coalesce((select jsonb_agg(
        to_jsonb(q)||jsonb_build_object('record_unit','normalized_action','id',q.action_id,'evidence',(
            select coalesce(jsonb_agg(jsonb_build_object(
                'reference',e.core_evidence_ref,'event_id',o.event_id,'record_id',o.record_id,
                'generation',o.generation,'role',e.role,'payload_sha256',o.payload_sha256,
                'path',o.normalized->>'path') order by e.core_evidence_ref),'[]'::jsonb)
            from sli_plugin_file_audit.action_evidence e
            left join sli_plugin_file_audit.observations o using(evidence_key)
            where e.action_id=q.action_id)) order by q.observed_at desc,q.action_id desc)
        from selected q),'[]'::jsonb),
        'has_more',(select count(*)>p_limit from page),
        'after',(select jsonb_build_object('at',observed_at,'id',action_id)
            from selected order by observed_at desc,action_id desc offset p_limit-1 limit 1)) into result;
    return result;
end $$;

revoke all on function public.file_outside_hours720(jsonb,timestamptz,timestamptz,text,boolean,text,text,jsonb,integer) from public;
grant execute on function public.file_outside_hours720(jsonb,timestamptz,timestamptz,text,boolean,text,text,jsonb,integer) to adlog_user;
insert into public.schema_migrations(version,name) values(720,'file_outside_hours');
reset role;
commit;
