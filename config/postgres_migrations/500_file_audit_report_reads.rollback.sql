begin;
select pg_advisory_xact_lock(hashtext('sli_file_audit_report_reads500'));
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=500 and name='file_audit_report_reads')
       or exists(select 1 from public.schema_migrations where version>500) then
        raise exception 'file_audit_report_reads500_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
do $$
declare signature regprocedure; definition text;
    mutation_inputs constant text := $sql$and (p_after->>'burst_partition' is distinct from 'candidates'
              or a.operation in ('write','rename','delete','delete_right'))$sql$;
    partition_clause constant text := $sql$and (p_after->>'burst_partition' is null
          or (p_after->>'burst_partition'='candidates')=coalesce(o.outcome='success'
              and o.operation in ('write','rename','delete','delete_right') and o.object_type is distinct from 'directory'
              and o.subject_sid is not null and o.logon_id is not null and o.server_process_id is not null,false))$sql$;
begin
    foreach signature in array array[
        'public.file_action_group_page466(jsonb,text,timestamptz,timestamptz,text,boolean,text,text,jsonb,integer)'::regprocedure,
        'public.file_action_series488(jsonb,text,timestamptz,timestamptz,text,boolean,text,text,jsonb,integer)'::regprocedure]
    loop
        definition := pg_get_functiondef(signature);
        definition := replace(definition,
            'p_limit not between 1 and 4096 or (p_limit>200 and p_after->>''internal_batch'' is distinct from ''true'')',
            'p_limit not between 1 and 200');
        definition := replace(definition,chr(10)||'          '||partition_clause,'');
        definition := replace(definition,chr(10)||'          '||mutation_inputs,'');
        definition := replace(definition,$sql$from filtered where p_after->>'checks_and_totals' is distinct from 'true' or (operation='access_check' and outcome='success')$sql$,
            'from filtered');
        definition := replace(definition,$sql$'action_totals',case when p_tab='overview' or p_after->>'checks_and_totals'='true' then$sql$,
            $sql$'action_totals',case when p_tab='overview' then$sql$);
        execute definition;
    end loop;
end $$;
drop index public.file_audit_cold_scope500;
delete from public.schema_migrations where version=500 and name='file_audit_report_reads';
commit;
