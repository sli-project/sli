select pg_advisory_lock(hashtext('sli_file_audit_report_reads500'));
begin;
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=492 and name='workstation_fleet_indexes')
       or exists(select 1 from public.schema_migrations where version>=500) then
        raise exception 'file_audit_report_reads500_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- The shared event store also contains high-volume sources such as process creation.
create index if not exists file_audit_cold_scope500 on only public.event_cold_facts
    ((method#>>'{$origin,agent_id}'),(method#>>'{$origin,source_instance_id}'),
     (method#>>'{$origin,collection_scope_id}'),time_created_utc)
    where method#>>'{$origin,plugin_id}'='sli.file-audit';
commit;
set role adlog_storage_owner;

select format('drop index concurrently %s',leaf.indexrelid::regclass)
from pg_inherits t
join pg_class child on child.oid=t.inhrelid
join pg_class child_idx on child_idx.relnamespace=child.relnamespace
    and child_idx.relname='fa500_'||child.relname
join pg_index leaf on leaf.indexrelid=child_idx.oid and leaf.indrelid=child.oid
where t.inhparent='public.event_cold_facts'::regclass and not (leaf.indisvalid and leaf.indisready)
    and not exists(select 1 from pg_inherits a where a.inhrelid=leaf.indexrelid)
order by child.oid
\gexec

select format('create index concurrently if not exists %I on %s%s',
    'fa500_'||child.relname,child.oid::regclass,
    substring(pg_get_indexdef('public.file_audit_cold_scope500'::regclass) from ' USING .*$'))
from pg_inherits t join pg_class child on child.oid=t.inhrelid
where t.inhparent='public.event_cold_facts'::regclass
    and not exists(select 1 from pg_inherits a join pg_index leaf on leaf.indexrelid=a.inhrelid
        where a.inhparent='public.file_audit_cold_scope500'::regclass and leaf.indrelid=child.oid)
order by child.oid
\gexec
reset role;

begin;
select pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
set local role adlog_storage_owner;
do $$
declare child record; signature regprocedure; definition text;
    mutation_inputs constant text := $sql$and (p_after->>'burst_partition' is distinct from 'candidates'
              or a.operation in ('write','rename','delete','delete_right'))$sql$;
    partition_clause constant text := $sql$and (p_after->>'burst_partition' is null
          or (p_after->>'burst_partition'='candidates')=coalesce(o.outcome='success'
              and o.operation in ('write','rename','delete','delete_right') and o.object_type is distinct from 'directory'
              and o.subject_sid is not null and o.logon_id is not null and o.server_process_id is not null,false))$sql$;
begin
    for child in
        select c.relname,c.relnamespace,c.oid
        from pg_inherits t join pg_class c on c.oid=t.inhrelid
        where t.inhparent='public.event_cold_facts'::regclass
            and not exists(select 1 from pg_inherits a join pg_index leaf on leaf.indexrelid=a.inhrelid
                where a.inhparent='public.file_audit_cold_scope500'::regclass and leaf.indrelid=c.oid)
        order by c.oid
    loop
        -- A partition may have been attached while the concurrent builds ran.
        execute format('create index if not exists %I on %s%s', 'fa500_'||child.relname,child.oid::regclass,
            substring(pg_get_indexdef('public.file_audit_cold_scope500'::regclass) from ' USING .*$'));
        execute format('alter index public.file_audit_cold_scope500 attach partition %I.%I',
            child.relnamespace::regnamespace::text,'fa500_'||child.relname);
    end loop;
    if not exists(select 1 from pg_index where indexrelid='public.file_audit_cold_scope500'::regclass and indisvalid) then
        raise exception 'file_audit_cold_index500_invalid' using errcode='55000';
    end if;

    -- Internal batches amortize the full-window grouping. HTTP page limits remain unchanged.
    foreach signature in array array[
        'public.file_action_group_page466(jsonb,text,timestamptz,timestamptz,text,boolean,text,text,jsonb,integer)'::regprocedure,
        'public.file_action_series488(jsonb,text,timestamptz,timestamptz,text,boolean,text,text,jsonb,integer)'::regprocedure]
    loop
        definition := pg_get_functiondef(signature);
        if strpos(definition,'p_limit not between 1 and 200')=0 then
            raise exception 'file_audit_batch500_preflight' using errcode='55000';
        end if;
        definition := replace(definition,'p_limit not between 1 and 200',
            'p_limit not between 1 and 4096 or (p_limit>200 and p_after->>''internal_batch'' is distinct from ''true'')');
        if signature='public.file_action_group_page466(jsonb,text,timestamptz,timestamptz,text,boolean,text,text,jsonb,integer)'::regprocedure then
            definition := replace(definition,$sql$and (a.operation<>'access_check' or a.outcome='failure')$sql$,
                $sql$and (a.operation<>'access_check' or a.outcome='failure')$sql$||chr(10)||'          '||mutation_inputs);
            definition := replace(definition,$sql$and (p_after->>'activity' is distinct from 'changes' or o.operation in ('write','rename'))$sql$,
                $sql$and (p_after->>'activity' is distinct from 'changes' or o.operation in ('write','rename'))$sql$||chr(10)||'          '||partition_clause);
        else
            definition := replace(definition, 'from filtered' || chr(10) || '    ), with_previous as (',
                $sql$from filtered where p_after->>'checks_and_totals' is distinct from 'true' or (operation='access_check' and outcome='success')
    ), with_previous as ($sql$);
            definition := replace(definition,$sql$'action_totals',case when p_tab='overview' then$sql$,
                $sql$'action_totals',case when p_tab='overview' or p_after->>'checks_and_totals'='true' then$sql$);
        end if;
        if strpos(definition,partition_clause)=0 and strpos(definition,$sql$from filtered where p_after->>'checks_and_totals'$sql$)=0 then
            raise exception 'file_audit_partition500_preflight' using errcode='55000';
        end if;
        execute definition;
    end loop;
end $$;
insert into public.schema_migrations(version,name) values(500,'file_audit_report_reads');
commit;
select pg_advisory_unlock(hashtext('sli_file_audit_report_reads500'));
