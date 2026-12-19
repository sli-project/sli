begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_t109_source_scan700'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=700 and name='t109_source_scan')
       or exists(select 1 from public.schema_migrations where version>700) then
        raise exception 't109_source_scan700_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
do $patch$
declare
    reader regprocedure := 'public.short_t109_events337(jsonb,timestamptz,timestamptz)'::regprocedure;
    body text := pg_get_functiondef(reader);
    source constant text := $sql$(h.method#>>'{$origin,source_instance_id}')=(s->>'source_instance_id') and $sql$;
begin
    if array_length(string_to_array(body,source),1)<>3 then
        raise exception 't109_source_scan700_rollback_shape';
    end if;
    execute replace(body,source,'');
end $patch$;
reset role;
delete from public.schema_migrations where version=700 and name='t109_source_scan';
commit;
