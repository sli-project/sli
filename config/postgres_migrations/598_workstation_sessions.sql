begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_sessions598'));

do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=597 and name='workstation_defender_status')
       or not exists(select 1 from public.schema_migrations where version=596 and name='workstation_host_integrity')
       or to_regprocedure('public.workstation_host_integrity596()') is null
       or exists(select 1 from public.schema_migrations where version>=598)
       or to_regprocedure('public.workstation_sessions598()') is not null
       or not exists(select 1 from pg_proc p
           where p.oid=to_regprocedure('public.workstation_journal_proof412(uuid,integer,bigint,timestamptz,integer,bigint,text,jsonb)')
             and p.proowner=to_regrole('adlog_storage_owner') and not p.prosecdef
             and md5(replace(p.prosrc,E'\r\n',E'\n'))='252ae0178ddd1421476284b6e053e505') then
        raise exception 'workstation_sessions598_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create or replace function public.workstation_journal_proof412(p_packet uuid,p_ordinal integer,p_event bigint,
    p_at timestamptz,p_kind integer,p_domain bigint,p_computer text,p_method jsonb)
returns table(origin jsonb,record_id bigint)
language sql stable set search_path=pg_catalog,pg_temp as $$
    select jsonb_build_object('installation_id',installation.installation_id::text,
        'plugin_id','sli.workstations','agent_id',r.agent_id::text,
        'source_instance_id',i.envelope->>'source_instance_id','source_generation',i.envelope->>'generation',
        'collection_scope_id','','log_source_id',ls.id), a.event_record_id
    from public.sli_agent_packet_inbox i
    join public.sli_agent_receipts r on r.packet_id=i.packet_id and r.envelope=i.envelope
        and r.module_id='sli.workstations' and r.receipt->>'status'='committed'
    cross join lateral public.workstation_journal_scope412(r.agent_id,i.envelope->>'source_instance_id',i.envelope->>'policy_revision') p
    join public.storage_v2_event_identity_allocations a on a.id=p_event and a.server_id=p.server_id and a.time_created_utc=p_at
    join public.storage_v2_channel ch on ch.id=a.channel_id and ch.value=i.collection_channel and ch.value=p_method->>'$channel'
    join public.log_sources ls on ls.name=ch.value
    join public.event_source_representations_v2 rep on rep.event_id=a.id and rep.normalized_hash=a.normalized_hash
    cross join lateral (select i.event_rows->p_ordinal as doc) native
    cross join lateral (select regexp_match(native.doc->>'time_created',
        '^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})\.([0-9]{6})([0-9]+)(Z|[+-][0-9]{2}:[0-9]{2})$') as parts) clock
    cross join public.semantic_default_installation installation
    where i.packet_id=p_packet and p_ordinal>=0 and i.module_disabled_at is null
      and p.domain_id=p_domain and p.computer=p_computer and p.server_id::text=p_method->>'$server_id'
      and (p_kind in (1102,4624,4625,4688,4698,4732,4733,5001,5010,5012,6416,7036,7040,7045)
           or p_kind in (4778,4779)
              and p.config->'allow_event_ids' @> jsonb_build_array(p_kind)
              and coalesce(p.config#>>'{families,logons}','true')='true'
              and not coalesce(p.config->'deny_event_ids' @> jsonb_build_array(p_kind),false)
              and not coalesce(p.config#>'{family_filters,logons,deny_event_ids}' @> jsonb_build_array(p_kind),false)
              and (jsonb_typeof(p.config#>'{family_filters,logons,allow_event_ids}') is distinct from 'array'
                   or p.config#>'{family_filters,logons,allow_event_ids}' @> jsonb_build_array(p_kind))
              and ch.value='Security' and native.doc->>'provider_name'='Microsoft-Windows-Security-Auditing'
           or p_kind in (4826,5038,6423,6424)
              and p.config->'allow_event_ids' @> jsonb_build_array(p_kind)
              and ch.value='Security'
              and lower(native.doc->>'provider_name')='microsoft-windows-security-auditing')
      and i.envelope->>'module_id'=r.module_id and i.envelope->>'agent_id'=r.agent_id::text
      and i.envelope->>'packet_id'=i.packet_id::text and i.envelope->>'payload_contract'='sli.collection-packet.v1'
      and i.envelope->>'channel'='workstations' and i.envelope->>'generation'=i.envelope->>'source_instance_id'
      and nullif(i.envelope->>'source_instance_id','') is not null and nullif(i.envelope->>'policy_revision','') is not null
      and not exists(select 1 from public.sli_agent_packet_quarantine q where q.packet_id=i.packet_id)
      and native.doc=rep.representation and native.doc=i.packet->'records'->p_ordinal->'payload'
      and (lower(native.doc->>'machine_name') in (lower(p.computer),lower(p.alias))
           or (exists(select 1 from public.domains d where d.id=p.domain_id and d.fqdn='workstations.invalid')
               and (lower((native.doc->>'machine_name') collate pg_catalog.pg_unicode_fast)=p.alias
                   or strpos(p.alias,'.')=0 and lower(split_part(native.doc->>'machine_name','.',1)
                       collate pg_catalog.pg_unicode_fast)=p.alias)))
      and native.doc->>'computer_name'=i.envelope->>'source_instance_id'
      and native.doc->>'record_id'=a.event_record_id::text and native.doc->>'event_id'=p_kind::text
      and native.doc->>'channel'=ch.value and native.doc->>'provider_name'=p_method->>'$provider'
      and (case when clock.parts is not null then (clock.parts[1]||clock.parts[4])::timestamptz
            + (clock.parts[2]::integer + case when left(clock.parts[3],1) in ('6','7','8','9')
              or left(clock.parts[3],1)='5' and (substr(clock.parts[3],2) ~ '[1-9]'
                  or clock.parts[2]::integer%2=1) then 1 else 0 end)*interval '1 microsecond'
          when pg_input_is_valid(native.doc->>'time_created','timestamp with time zone')
              then (native.doc->>'time_created')::timestamptz end)=p_at
$$;

create function public.workstation_sessions598() returns boolean language sql immutable
    set search_path=pg_catalog,pg_temp as $$ select true $$;
revoke all on function public.workstation_sessions598() from public;
reset role;
insert into public.schema_migrations(version,name) values(598,'workstation_sessions');
commit;
