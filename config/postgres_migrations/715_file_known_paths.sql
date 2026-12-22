begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_file_known_paths715'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=714 and name='file_alert_facts')
       or exists(select 1 from public.schema_migrations where version>=715) then
        raise exception 'file_known_paths715_preflight' using errcode='55000';
    end if;
end $$;

set local role adlog_file_audit_owner;
create index file_audit_finished_snapshot715 on sli_plugin_file_audit.access_snapshots
    (agent_id,source_instance_id,collection_scope_id,observed_at desc,snapshot_id desc)
    where snapshot->'has_more'='false'::jsonb;

create function sli_plugin_file_audit.rule_known_paths715(
    p_agent uuid,p_packet uuid,p_scope text,p_before timestamptz,p_end timestamptz,p_paths jsonb)
returns jsonb language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
declare
    v_envelope jsonb;
    v_source text;
    v_last record;
    v_answer jsonb;
begin
    select r.envelope into strict v_envelope
    from public.sli_agent_receipts r join public.sli_agent_packet_inbox i on i.packet_id=r.packet_id
    join public.sli_agents a on a.id=r.agent_id
    where r.agent_id=p_agent and r.packet_id=p_packet and r.module_id='sli.file-audit'
      and a.status='active' and a.host_id::text=r.envelope->>'source_instance_id' and i.imported_at is null;
    v_source := v_envelope->>'source_instance_id';
    if p_before is null or p_end is null or p_end<p_before
       or jsonb_typeof(p_paths) is distinct from 'array' or jsonb_array_length(p_paths)>4096
       or exists(select from jsonb_array_elements(p_paths) p where jsonb_typeof(p)<>'string') then
        raise exception 'file_audit_known_paths_invalid';
    end if;

    select s.observed_at,s.snapshot_id,s.snapshot->>'scan_id' as scan,
           (s.snapshot->>'page_number')::int as last_page into v_last
    from sli_plugin_file_audit.access_snapshots s
    where s.agent_id=p_agent and s.source_instance_id=v_source and s.collection_scope_id=p_scope
      and s.observed_at<=p_before and s.snapshot->'has_more'='false'::jsonb
    order by s.observed_at desc,s.snapshot_id desc limit 1;
    if not found then
        return '{"complete":false,"paths":[]}'::jsonb;
    end if;

    with pages as materialized (
        select s.snapshot_id,s.observed_at,s.snapshot,s.unread_objects,
               (s.snapshot->>'page_number')::int as page,s.snapshot->>'scan_id' as scan
        from sli_plugin_file_audit.access_snapshots s
        where s.agent_id=p_agent and s.source_instance_id=v_source and s.collection_scope_id=p_scope
          and (s.observed_at,s.snapshot_id)<=(v_last.observed_at,v_last.snapshot_id)
        order by s.observed_at desc,s.snapshot_id desc limit coalesce(v_last.last_page,0)+1
    ), inventory as materialized (
        select p.snapshot_id,lower(replace(obj->>'path','/',chr(92)) collate pg_catalog.pg_unicode_fast) as path,
               obj->>'object_type' as kind
        from pages p cross join lateral jsonb_array_elements(p.snapshot->'objects') obj
        where p.scan=v_last.scan and obj->>'object_type' in ('file','directory')
    ), mutations as materialized (
        select a.operation,a.observed_at,a.handle_id,a.server_process_id,
               lower(replace(a.path,'/',chr(92)) collate pg_catalog.pg_unicode_fast) as path
        from sli_plugin_file_audit.actions a
        where a.agent_id=p_agent and a.source_instance_id=v_source and a.collection_scope_id=p_scope
          and a.operation in ('delete_right','delete')
          and a.observed_at>(select min(observed_at) from pages where page=0) and a.observed_at<=p_end
    )
    select jsonb_build_object('finished_at',v_last.observed_at,
        'complete',coalesce((select count(distinct page)=v_last.last_page+1 and min(page)=0
            and max(page)=v_last.last_page and bool_and(coalesce(scan=v_last.scan,false)
                and unread_objects=0) from pages),false)
            and not exists (
                select from mutations m join inventory i on i.kind='directory' and i.path=m.path
                where m.operation='delete_right' and not exists (
                    select from mutations d where d.operation='delete' and d.path=m.path
                      and d.handle_id=m.handle_id and d.server_process_id=m.server_process_id
                      and d.observed_at>=m.observed_at)),
        'paths',coalesce((select jsonb_agg(jsonb_build_object('path',i.path,'object_type',i.kind,'snapshot_id',i.snapshot_id))
            from inventory i where i.path in (select jsonb_array_elements_text(p_paths))),'[]'::jsonb))
    into v_answer;
    return v_answer;
end $$;
revoke all on function sli_plugin_file_audit.rule_known_paths715(uuid,uuid,text,timestamptz,timestamptz,jsonb) from public;
grant execute on function sli_plugin_file_audit.rule_known_paths715(uuid,uuid,text,timestamptz,timestamptz,jsonb) to adlog_user;
reset role;
set local role adlog_storage_owner;
insert into public.schema_migrations(version,name) values(715,'file_known_paths');
reset role;
commit;
