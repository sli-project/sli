begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_admin_events704'));

do $preflight$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=689 and name='sigma_inbox')
       or exists(select 1 from public.schema_migrations where version>=704)
       or not exists(select 1 from pg_proc p
           where p.oid=to_regprocedure('public.workstation_journal_proof412(uuid,integer,bigint,timestamptz,integer,bigint,text,jsonb)')
             and p.proowner=to_regrole('adlog_storage_owner') and not p.prosecdef
             and strpos(p.prosrc,'workstation_folder_audit_active656')>0) then
        raise exception 'workstation_admin_events704_preflight' using errcode='55000';
    end if;
end $preflight$;

set local role adlog_storage_owner;
-- Preserve the signed packet, source, grant, ordinal and event identity checks.
do $proof$
declare
    f regprocedure := 'public.workstation_journal_proof412(uuid,integer,bigint,timestamptz,integer,bigint,text,jsonb)'::regprocedure;
    definition text := replace(pg_get_functiondef(f),E'\r\n',E'\n');
    source constant text := $before$or p_kind in (4778,4779)$before$;
    target constant text := $after$or i.envelope->>'module_version' in ('1.1.0','1.2.0')
              and p_kind in (4720,4722,4725,4726,4781)
              and ch.value='Security' and native.doc->>'provider_name'='Microsoft-Windows-Security-Auditing'
              and p.config->'allow_event_ids' @> jsonb_build_array(p_kind)
              and coalesce(p.config#>>'{families,local_admins}','true')='true'
              and not coalesce(p.config->'deny_event_ids' @> jsonb_build_array(p_kind),false)
              and not coalesce(p.config#>'{family_filters,local_admins,deny_event_ids}' @> jsonb_build_array(p_kind),false)
              and (jsonb_typeof(p.config#>'{family_filters,local_admins,allow_event_ids}') is distinct from 'array'
                   or p.config#>'{family_filters,local_admins,allow_event_ids}' @> jsonb_build_array(p_kind))
           or i.envelope->>'module_version' in ('1.1.0','1.2.0')
              and ((p_kind in (4697,4699,4700,4701,4702)
                    and ch.value='Security' and native.doc->>'provider_name'='Microsoft-Windows-Security-Auditing')
                or (p_kind=5004 and ch.value='Microsoft-Windows-Windows Defender/Operational'
                    and native.doc->>'provider_name'='Microsoft-Windows-Windows Defender'))
              and p.config->'allow_event_ids' @> jsonb_build_array(p_kind)
              and coalesce(p.config#>>'{families,protection}','true')='true'
              and not coalesce(p.config->'deny_event_ids' @> jsonb_build_array(p_kind),false)
              and not coalesce(p.config#>'{family_filters,protection,deny_event_ids}' @> jsonb_build_array(p_kind),false)
              and (jsonb_typeof(p.config#>'{family_filters,protection,allow_event_ids}') is distinct from 'array'
                   or p.config#>'{family_filters,protection,allow_event_ids}' @> jsonb_build_array(p_kind))
           or p_kind in (4778,4779)$after$;
begin
    if array_length(string_to_array(definition, source),1) <> 2 then
        raise exception 'workstation_admin_events704_shape' using errcode='55000';
    end if;
    execute replace(definition, source, target);
end $proof$;

reset role;
insert into public.schema_migrations(version,name) values(704,'workstation_admin_events');
commit;
