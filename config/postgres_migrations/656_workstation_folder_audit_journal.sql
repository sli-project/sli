begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_folder_audit_journal656'));

do $preflight$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not pg_has_role(session_user,'adlog_user','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=655 and name='workstations_v2_pattern_aliases')
       or exists(select 1 from public.schema_migrations where version>=656)
       or to_regclass('public.workstation_folder_audit_targets625') is null
       or to_regprocedure('public.workstation_folder_audit_active656(uuid,text,text)') is not null
       or not exists(select 1 from pg_proc p
           where p.oid=to_regprocedure('public.workstation_journal_proof412(uuid,integer,bigint,timestamptz,integer,bigint,text,jsonb)')
             and p.proowner=to_regrole('adlog_storage_owner') and not p.prosecdef
             and md5(replace(p.prosrc,E'\r\n',E'\n'))='1f325d849c53f1e0118979c2d4ca8acb') then
        raise exception 'workstation_folder_audit_journal656_preflight' using errcode='55000';
    end if;
end $preflight$;

set local role adlog_storage_owner;

create function public.workstation_folder_audit_active656(p_agent uuid, p_computer text, p_alias text) returns boolean
language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    select exists(
        select 1
        from public.workstation_folder_audit_targets625 t
        where t.revoked_at is null
          and (
              t.agent_id = p_agent
              or (
                  t.agent_id is null
                  and (
                      t.station_key = p_agent::text
                      or exists(
                          select 1 from public.sli_agents a
                          where a.id = p_agent
                            and (
                                t.station_key = coalesce(a.source_agent_id, a.id)::text
                                or nullif(btrim(a.registration_host_name), '') is not null
                                   and (
                                       lower(btrim(t.station_key) collate pg_catalog.pg_unicode_fast)
                                           = lower(btrim(a.registration_host_name) collate pg_catalog.pg_unicode_fast)
                                       or strpos(btrim(t.station_key), '.') = 0
                                          and lower(btrim(t.station_key) collate pg_catalog.pg_unicode_fast)
                                              = split_part(lower(btrim(a.registration_host_name) collate pg_catalog.pg_unicode_fast), '.', 1)
                                       or strpos(btrim(a.registration_host_name), '.') = 0
                                          and split_part(lower(btrim(t.station_key) collate pg_catalog.pg_unicode_fast), '.', 1)
                                              = lower(btrim(a.registration_host_name) collate pg_catalog.pg_unicode_fast)
                                   )
                            )
                      )
                      or lower(btrim(t.station_key) collate pg_catalog.pg_unicode_fast) in (
                          lower(btrim(p_computer) collate pg_catalog.pg_unicode_fast),
                          lower(btrim(p_alias) collate pg_catalog.pg_unicode_fast)
                      )
                      or strpos(btrim(t.station_key), '.') = 0
                         and lower(btrim(t.station_key) collate pg_catalog.pg_unicode_fast)
                             = split_part(lower(btrim(p_computer) collate pg_catalog.pg_unicode_fast), '.', 1)
                      or exists(
                          select 1 from sli_plugin_workstations.station_inventory si
                          where si.agent_key in (p_agent::text, coalesce((select a.source_agent_id::text from public.sli_agents a where a.id = p_agent), p_agent::text))
                            and (
                                t.station_key = si.station_id
                                or (si.ad_computer_id is not null and t.station_key = 'ws:ad:' || si.ad_computer_id::text)
                                or (si.entity_id is not null and t.station_key = 'ws:ad:' || si.entity_id::text)
                            )
                      )
                      or exists(
                          select 1 from public.sli_agent_audit issued
                          join public.sli_agent_group_approval_links c
                            on issued.actor = 'enrollment:' || c.enrollment_token_id::text
                          join public.sli_agent_group_requests req on req.id = c.request_id
                          where issued.target = p_agent::text and issued.action = 'issue'
                            and t.station_key = 'ws:ad:' || req.computer_entity_id::text
                      )
                      or exists(
                          select 1 from public.core_entity_scope_resources csr
                          join public.core_entity_associations cea on cea.source_entity_id = csr.entity_id
                          where csr.natural_key = 'core:' || encode(sha256(convert_to(
                                '["device","sli.agent.key","agent-registry","' || p_agent::text || '"]', 'UTF8')), 'hex')
                            and csr.plugin_id = 'sli.workstations'
                            and csr.entity_type = 'device' and csr.resolution = 'resolved'
                            and cea.relation = 'directory_computer'
                            and t.station_key = 'ws:ad:' || cea.target_entity_id::text
                      )
                  )
              )
          )
    )
$$;
revoke all on function public.workstation_folder_audit_active656(uuid,text,text) from public;
grant execute on function public.workstation_folder_audit_active656(uuid,text,text) to adlog_user;

do $proof$
declare
    f regprocedure := 'public.workstation_journal_proof412(uuid,integer,bigint,timestamptz,integer,bigint,text,jsonb)'::regprocedure;
    definition text := replace(pg_get_functiondef(f),E'\r\n',E'\n');
    source constant text := $before$or p_kind in (4778,4779)$before$;
    target constant text := $after$or i.envelope->>'module_version' in ('1.1.0','1.2.0')
              and p_kind in (4660,4663,4670)
              and not coalesce(p.config->'deny_event_ids' @> jsonb_build_array(p_kind),false)
              and ch.value='Security'
              and native.doc->>'provider_name'='Microsoft-Windows-Security-Auditing'
              and public.workstation_folder_audit_active656(r.agent_id,p.computer,p.alias)
           or p_kind in (4778,4779)$after$;
begin
    if strpos(definition, source) = 0 then
        raise exception 'workstation_folder_audit_journal656_proof_shape' using errcode='55000';
    end if;
    execute replace(definition, source, target);
end $proof$;

reset role;
insert into public.schema_migrations(version,name) values(656,'workstation_folder_audit_journal');
commit;
