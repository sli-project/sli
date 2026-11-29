begin;
select pg_advisory_xact_lock(hashtext('sli_file_server_report488'));
set local role adlog_storage_owner;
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
    if strpos(definition,new_inventory)=0
        or strpos(definition,new_complete)=0 or strpos(definition,new_snapshots)=0 then
        raise exception 'file_server_report488_rule_context_shape' using errcode='55000';
    end if;
    execute replace(replace(replace(definition,new_inventory,old_inventory),new_snapshots,old_snapshots),new_complete,old_complete);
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
    if strpos(definition,new_activities)=0 or strpos(definition,new_findings)=0 then
        raise exception 'file_server_report488_report_rows_shape' using errcode='55000';
    end if;
    execute replace(replace(definition,new_activities,old_activities),new_findings,old_findings);
end $patch$;

reset role;
set local role adlog_storage_owner;

drop function public.file_action_series488(jsonb,text,timestamptz,timestamptz,text,boolean,text,text,jsonb,integer),
    public.read_file_audit_scan488(jsonb,uuid,timestamptz,text),
    public.read_file_audit_scan_objects488(jsonb,uuid,timestamptz,text,boolean,text,text,jsonb,integer);
delete from public.schema_migrations where version=488 and name='file_server_report';
commit;
