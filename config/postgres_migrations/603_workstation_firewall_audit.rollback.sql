begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_firewall603'));

do $preflight$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=602 and name='password_episode_retention')
       or exists(select 1 from public.schema_migrations where version>603)
       or to_regprocedure('public.workstation_sessions598()') is null
       or not exists(select 1 from public.schema_migrations where version=603 and name='workstation_firewall_audit')
       or to_regprocedure('public.workstation_firewall603()') is null
       or not exists(select 1 from pg_proc p
           where p.oid=to_regprocedure('public.workstation_journal_proof412(uuid,integer,bigint,timestamptz,integer,bigint,text,jsonb)')
             and p.proowner=to_regrole('adlog_storage_owner') and not p.prosecdef
             and md5(replace(p.prosrc,E'\r\n',E'\n'))='5fe8af5c8727fbf6436ed0aaacdeeed3') then
        raise exception 'workstation_firewall603_rollback_preflight' using errcode='55000';
    end if;
end $preflight$;
set local role adlog_storage_owner;
-- Keep the existing signed scope, event proof, function owner and grants.
do $proof$
declare
    f regprocedure := 'public.workstation_journal_proof412(uuid,integer,bigint,timestamptz,integer,bigint,text,jsonb)'::regprocedure;
    definition text := replace(pg_get_functiondef(f),E'\r\n',E'\n');
    source constant text := $before$and lower(native.doc->>'provider_name')='microsoft-windows-security-auditing'
           or i.envelope->>'module_version'='1.2.0'
              and p.config->'allow_event_ids' @> jsonb_build_array(p_kind)
              and coalesce(p.config#>>'{families,protection}','true')='true'
              and not coalesce(p.config->'deny_event_ids' @> jsonb_build_array(p_kind),false)
              and not coalesce(p.config#>'{family_filters,protection,deny_event_ids}' @> jsonb_build_array(p_kind),false)
              and (jsonb_typeof(p.config#>'{family_filters,protection,allow_event_ids}') is distinct from 'array'
                   or p.config#>'{family_filters,protection,allow_event_ids}' @> jsonb_build_array(p_kind))
              and ((ch.value='Security' and p_kind in (4954,4957,4958,5027,5028,5157)
                    and native.doc->>'provider_name'='Microsoft-Windows-Security-Auditing')
                   or (ch.value='Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'
                       and p.config->'firewall_channel_bookmark'='true'::jsonb
                       and p_kind in (2004,2005,2006,2008,2009,2010,2032,2033,2084,2097)
                       and native.doc->>'provider_name'='Microsoft-Windows-Windows Firewall With Advanced Security')))$before$;
    target constant text := $after$and lower(native.doc->>'provider_name')='microsoft-windows-security-auditing')$after$;
begin
    if strpos(definition, source) = 0 then
        raise exception 'workstation_firewall603_proof_shape' using errcode='55000';
    end if;
    execute replace(definition, source, target);
    if (select md5(prosrc) from pg_proc where oid=f) <> '37c327102f1fba647aff0851e01fe15b' then
        raise exception 'workstation_firewall603_proof_digest' using errcode='55000';
    end if;
end $proof$;
drop function public.workstation_firewall603();
reset role;
delete from public.schema_migrations where version=603 and name='workstation_firewall_audit';
commit;
