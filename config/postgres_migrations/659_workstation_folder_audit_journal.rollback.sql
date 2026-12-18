begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_folder_audit_journal656'));

do $preflight$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not pg_has_role(session_user,'adlog_user','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=659 and name='workstation_folder_audit_journal')
       or exists(select 1 from public.schema_migrations where version>659)
       or to_regprocedure('public.workstation_folder_audit_active656(uuid,text,text)') is null then
        raise exception 'workstation_folder_audit_journal656_rollback_preflight' using errcode='55000';
    end if;
end $preflight$;

set local role adlog_storage_owner;

do $proof$
declare
    f regprocedure := 'public.workstation_journal_proof412(uuid,integer,bigint,timestamptz,integer,bigint,text,jsonb)'::regprocedure;
    definition text := replace(pg_get_functiondef(f),E'\r\n',E'\n');
    source constant text := $before$or i.envelope->>'module_version' in ('1.1.0','1.2.0')
              and p_kind in (4660,4663,4670)
              and not coalesce(p.config->'deny_event_ids' @> jsonb_build_array(p_kind),false)
              and ch.value='Security'
              and native.doc->>'provider_name'='Microsoft-Windows-Security-Auditing'
              and public.workstation_folder_audit_active656(r.agent_id,p.computer,p.alias)
           or p_kind in (4778,4779)$before$;
    target constant text := $after$or p_kind in (4778,4779)$after$;
begin
    if strpos(definition, source) = 0 then
        raise exception 'workstation_folder_audit_journal656_rollback_shape' using errcode='55000';
    end if;
    execute replace(definition, source, target);
    if (select md5(prosrc) from pg_proc where oid=f) <> '1f325d849c53f1e0118979c2d4ca8acb' then
        raise exception 'workstation_folder_audit_journal656_rollback_digest' using errcode='55000';
    end if;
end $proof$;

drop function public.workstation_folder_audit_active656(uuid,text,text);
reset role;
delete from public.schema_migrations where version=659;
commit;
