begin;
select pg_advisory_xact_lock(hashtext('sli_file_server_first_pages508'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=507 and name='file_audit_report_reads')
       or exists(select 1 from public.schema_migrations where version>=508) then
        raise exception 'file_server_first_pages508_preflight' using errcode='55070';
    end if;
end $$;
set local role adlog_storage_owner;

create index file_audit_mutation_window508 on sli_plugin_file_audit.actions
    (source_instance_id,collection_scope_id,observed_at)
    where operation in ('write','rename','delete','delete_right');

-- Resolve evidence through the saved rule's action IDs after taking its cursor page.
-- The general reader materializes the entire action window to supply its overview.
create function public.file_mass_rows508(
    p_roots jsonb,p_tab text,p_start timestamptz,p_end timestamptz,p_path text,p_nested boolean,
    p_employee text,p_operation text,p_after jsonb,p_limit integer)
returns jsonb language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
declare result jsonb;
begin
    if jsonb_typeof(p_roots) is distinct from 'array' or jsonb_array_length(p_roots)>1000
       or p_tab is distinct from 'mass-operations' or p_path is not null or p_operation is not null
       or p_start is null or p_end is null or p_end<=p_start or p_end-p_start>interval '31 days'
       or p_limit is null or p_limit not between 1 and 200 or length(p_employee)>256 then
        raise exception 'file_audit_report_parameters_invalid' using errcode='22023';
    end if;
    with roots as materialized (
        select distinct agent_id,source_instance_id,collection_scope_id
        from jsonb_to_recordset(p_roots) r(agent_id uuid,source_instance_id text,collection_scope_id text)
    ), matches as materialized (
        select f.result_id,f.observed_at
        from roots r join sli_plugin_file_audit.rule_results f using(agent_id,source_instance_id,collection_scope_id)
        where f.observed_at>=p_start and f.observed_at<p_end
          and f.rule_code in ('file-audit.mass-read','file-audit.mass-write','file-audit.mass-delete')
          and (coalesce(p_employee,'')='' or f.result->>'subject_sid'=p_employee)
    ), page as materialized (
        select * from matches where p_after->>'at' is null or
            (observed_at,result_id)<((p_after->>'at')::timestamptz,p_after->>'id')
        order by observed_at desc,result_id desc limit p_limit+1
    ), selected as (
        select * from page order by observed_at desc,result_id desc limit p_limit
    )
    select jsonb_build_object('service_filter_version',1,'items',coalesce((
        select jsonb_agg(f.result||jsonb_build_object('id',f.result_id,'evidence',
            case when p_after->>'omit_evidence'='true' then '[]'::jsonb else (
            select coalesce(jsonb_agg(to_jsonb(a)||jsonb_build_object(
                'reference',ae.core_evidence_ref,'event_id',o.event_id,'record_id',o.record_id,
                'generation',o.generation,'payload_sha256',o.payload_sha256)
                order by a.observed_at,a.action_id,ae.core_evidence_ref),'[]'::jsonb)
            from sli_plugin_file_audit.rule_actions e
            cross join lateral (
                -- Keep the action lookup on the result's primary-key edges.
                select a.* from sli_plugin_file_audit.actions a
                where a.action_id=e.action_id and a.observed_at>=p_start and a.observed_at<p_end
                  and (coalesce(p_after->'show_service'='true'::jsonb,false)
                      or (a.subject_sid='S-1-5-18' and a.operation='access_check') is not true)
                offset 0
            ) a
            join roots r using(agent_id,source_instance_id,collection_scope_id)
            left join sli_plugin_file_audit.action_evidence ae on ae.action_id=a.action_id
            left join sli_plugin_file_audit.observations o on o.evidence_key=ae.evidence_key
            where e.result_id=f.result_id
        ) end) order by f.observed_at desc,f.result_id desc)
        from selected s join sli_plugin_file_audit.rule_results f using(result_id)
    ),'[]'::jsonb),
    'filtered_count',(select count(*) from matches),'has_more',(select count(*)>p_limit from page),
    'after',(select jsonb_build_object('at',observed_at,'id',result_id)
        from selected order by observed_at desc,result_id desc offset p_limit-1 limit 1))
    into result;
    return result;
end $$;
revoke all on function public.file_mass_rows508(jsonb,text,timestamptz,timestamptz,text,boolean,text,text,jsonb,integer) from public;
grant execute on function public.file_mass_rows508(jsonb,text,timestamptz,timestamptz,text,boolean,text,text,jsonb,integer) to adlog_user;

do $$
declare
    grouped regprocedure := 'public.file_action_group_page466(jsonb,text,timestamptz,timestamptz,text,boolean,text,text,jsonb,integer)'::regprocedure;
    series regprocedure := 'public.file_action_series488(jsonb,text,timestamptz,timestamptz,text,boolean,text,text,jsonb,integer)'::regprocedure;
    definition text;
    source constant text := 'from sli_plugin_file_audit.actions a join roots using(agent_id,source_instance_id,collection_scope_id)';
    scoped_source constant text := $sql$from roots r
        cross join lateral (
            select a.* from sli_plugin_file_audit.actions a
            where p_after->>'burst_partition'='candidates'
              and a.operation in ('write','rename','delete','delete_right')
              and a.agent_id=r.agent_id and a.source_instance_id=r.source_instance_id and a.collection_scope_id=r.collection_scope_id
              and a.observed_at>=p_start and a.observed_at<p_end
            union all
            select a.* from sli_plugin_file_audit.actions a
            where p_after->>'burst_partition' is distinct from 'candidates'
              and a.agent_id=r.agent_id and a.source_instance_id=r.source_instance_id and a.collection_scope_id=r.collection_scope_id
              and a.observed_at>=p_start and a.observed_at<p_end
        ) a$sql$;
    primary_lookup constant text := $sql$where edge.action_id=a.action_id and edge.role='primary'$sql$;
    rename_lookup constant text := $sql$where a.operation='rename' and edge.action_id=a.action_id and edge.role='handle_context'$sql$;
    narrow_rename constant text := $sql$where edge.action_id=case when a.operation='rename' then a.action_id end and edge.role='handle_context'$sql$;
    narrow_lookup constant text := $sql$where edge.action_id=case
                when a.operation in ('write','delete_right')
                  or p_tab='actions' and (p_after->>'checks_and_totals' is distinct from 'true'
                      or a.operation='access_check' and a.outcome='success')
                then a.action_id end and edge.role='primary'$sql$;
begin
    definition := pg_get_functiondef(grouped);
    if strpos(definition,source)=0 or strpos(definition,rename_lookup)=0 then
        raise exception 'file_server_first_pages508_group_shape';
    end if;
    execute replace(replace(definition,source,scoped_source),rename_lookup,narrow_rename);
    definition := pg_get_functiondef(series);
    if strpos(definition,primary_lookup)=0 or strpos(definition,rename_lookup)=0 then
        raise exception 'file_server_first_pages508_series_shape';
    end if;
    execute replace(replace(definition,primary_lookup,narrow_lookup),rename_lookup,narrow_rename);
end $$;

insert into public.schema_migrations(version,name) values(508,'file_server_first_pages');
commit;
