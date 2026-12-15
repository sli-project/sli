begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_protection622'));

do $preflight$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not pg_has_role(session_user,'adlog_user','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=621 and name='adws_connections')
       or exists(select 1 from public.schema_migrations where version>621)
       or to_regprocedure('public.workstation_sessions598()') is null
       or to_regprocedure('public.workstation_protection622()') is not null
       or not exists(select 1 from pg_proc p
           where p.oid=to_regprocedure('public.workstation_journal_proof412(uuid,integer,bigint,timestamptz,integer,bigint,text,jsonb)')
             and p.proowner=to_regrole('adlog_storage_owner') and not p.prosecdef
             and md5(replace(p.prosrc,E'\r\n',E'\n'))='5fe8af5c8727fbf6436ed0aaacdeeed3') then
        raise exception 'workstation_protection622_preflight' using errcode='55000';
    end if;
end $preflight$;
set local role adlog_user;
insert into public.log_sources(name) values
    ('Microsoft-Windows-Windows Defender/Operational'),
    ('Microsoft-Windows-AppLocker/EXE and DLL'),
    ('Microsoft-Windows-AppLocker/MSI and Script'),
    ('Microsoft-Windows-AppLocker/Packaged app-Execution'),
    ('Microsoft-Windows-AppLocker/Packaged app-Deployment'),
    ('Microsoft-Windows-CodeIntegrity/Operational')
    on conflict(name) do nothing;
reset role;
set local role adlog_storage_owner;
-- Keep the existing signed scope, event proof, function owner and grants.
do $proof$
declare
    f regprocedure := 'public.workstation_journal_proof412(uuid,integer,bigint,timestamptz,integer,bigint,text,jsonb)'::regprocedure;
    definition text := replace(pg_get_functiondef(f),E'\r\n',E'\n');
    source constant text := $before$or p_kind in (4778,4779)$before$;
    target constant text := $after$or i.envelope->>'module_version' in ('1.1.0','1.2.0')
              and p.config->'allow_event_ids' @> jsonb_build_array(p_kind)
              and coalesce(p.config#>>'{families,protection}','true')='true'
              and not coalesce(p.config->'deny_event_ids' @> jsonb_build_array(p_kind),false)
              and not coalesce(p.config#>'{family_filters,protection,deny_event_ids}' @> jsonb_build_array(p_kind),false)
              and (jsonb_typeof(p.config#>'{family_filters,protection,allow_event_ids}') is distinct from 'array'
                   or p.config#>'{family_filters,protection,allow_event_ids}' @> jsonb_build_array(p_kind))
              and ((ch.value='Microsoft-Windows-Windows Defender/Operational'
                    and native.doc->>'provider_name'='Microsoft-Windows-Windows Defender'
                    and p_kind in (1116,1117,1118,1119,5007,5013))
                or (native.doc->>'provider_name'='Microsoft-Windows-AppLocker' and (
                    ch.value='Microsoft-Windows-AppLocker/EXE and DLL' and p_kind in (8002,8003,8004)
                    or ch.value='Microsoft-Windows-AppLocker/MSI and Script' and p_kind in (8005,8006,8007,8028,8029)
                    or ch.value='Microsoft-Windows-AppLocker/Packaged app-Execution' and p_kind in (8021,8022)
                    or ch.value='Microsoft-Windows-AppLocker/Packaged app-Deployment' and p_kind in (8023,8024,8025)))
                or (ch.value='Microsoft-Windows-CodeIntegrity/Operational'
                    and native.doc->>'provider_name'='Microsoft-Windows-CodeIntegrity' and p_kind in (3076,3077,3089)))
           or p_kind in (4778,4779)$after$;
begin
    if strpos(definition, source) = 0 then
        raise exception 'workstation_protection622_proof_shape' using errcode='55000';
    end if;
    execute replace(definition, source, target);
    if (select md5(prosrc) from pg_proc where oid=f) <> '1f325d849c53f1e0118979c2d4ca8acb' then
        raise exception 'workstation_protection622_proof_digest' using errcode='55000';
    end if;
end $proof$;
create function public.workstation_protection622() returns boolean language sql immutable
    set search_path=pg_catalog,pg_temp as $$ select true $$;
revoke all on function public.workstation_protection622() from public;
reset role;
insert into public.schema_migrations(version,name) values(622,'workstation_protection');
commit;
