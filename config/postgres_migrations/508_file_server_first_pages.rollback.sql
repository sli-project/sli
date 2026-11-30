begin;
select pg_advisory_xact_lock(hashtext('sli_file_server_first_pages508'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=508 and name='file_server_first_pages')
       or exists(select 1 from public.schema_migrations where version>508) then
        raise exception 'file_server_first_pages508_rollback_preflight' using errcode='55070';
    end if;
end $$;
set local role adlog_storage_owner;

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
    if strpos(definition,scoped_source)=0 or strpos(definition,narrow_rename)=0 then
        raise exception 'file_server_first_pages508_group_shape';
    end if;
    execute replace(replace(definition,scoped_source,source),narrow_rename,rename_lookup);
    definition := pg_get_functiondef(series);
    if strpos(definition,narrow_lookup)=0 or strpos(definition,narrow_rename)=0 then
        raise exception 'file_server_first_pages508_series_shape';
    end if;
    execute replace(replace(definition,narrow_lookup,primary_lookup),narrow_rename,rename_lookup);
end $$;

drop function public.file_mass_rows508(jsonb,text,timestamptz,timestamptz,text,boolean,text,text,jsonb,integer);
drop index sli_plugin_file_audit.file_audit_mutation_window508;
delete from public.schema_migrations where version=508 and name='file_server_first_pages';
commit;
