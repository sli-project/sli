begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_t109_source_scan700'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=681 and name='notification_rules')
       or exists(select 1 from public.schema_migrations where version>=700) then
        raise exception 't109_source_scan700_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- The partitioned index from 337 already covers every event kind. Match
-- its leading expression in both the pending read and bounded replay.
-- The full scope comparison remains authoritative for generation and tenant.
do $patch$
declare
    reader regprocedure := 'public.short_t109_events337(jsonb,timestamptz,timestamptz)'::regprocedure;
    body text := pg_get_functiondef(reader);
    scope constant text := $sql$(h.method->'$origin')-'agent_id'-'log_source_id'=s$sql$;
    source constant text := $sql$(h.method#>>'{$origin,source_instance_id}')=(s->>'source_instance_id') and $sql$;
begin
    if not exists(select 1 from pg_index where indexrelid='public.event_hot_detection337'::regclass
                  and indrelid='public.event_hot'::regclass and indisvalid and indpred is null)
       or array_length(string_to_array(body,scope),1)<>3 or strpos(body,source)<>0 then
        raise exception 't109_source_scan700_reader_shape';
    end if;
    execute replace(body,scope,source||scope);
end $patch$;
reset role;
insert into public.schema_migrations(version,name) values(700,'t109_source_scan');
commit;
