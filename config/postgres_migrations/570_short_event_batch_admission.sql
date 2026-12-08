begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_short_event_batch_admission570'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=565 and name='spray_campaign_deltas')
       or not exists(select 1 from public.schema_migrations where version=569 and name='workstation_software_profile_names')
       or exists(select 1 from public.schema_migrations where version>=570) then
        raise exception 'short_event_batch_admission570_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create table public.short_event_batch_restore570(
    signature regprocedure primary key,
    definition text not null
);
-- Per-backend ephemeral MAC key held strictly for the duration of a single
-- write_short_events349 batch DML. Inaccessible to every application/worker
-- role, so direct inserts/updates into event_hot can never bypass attestation.
create table public.short_event_batch_proof570(
    backend_pid integer primary key,
    xid xid8 not null,
    secret bytea not null check(octet_length(secret)=32)
) with (fillfactor=50);
revoke all on public.short_event_batch_restore570,public.short_event_batch_proof570
    from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

insert into public.short_event_batch_restore570(signature,definition)
select oid,pg_get_functiondef(oid) from pg_proc where oid in (
    'public.short_event_entity_keys339(integer,text,text,text,text,jsonb,jsonb)'::regprocedure,
    'public.attest_short_event_input535(public.event_hot,public.event_hot,text)'::regprocedure,
    'public.partition_failed_logons535(jsonb)'::regprocedure,
    'public.write_short_events349(jsonb)'::regprocedure
);

-- Flatten the GIN expression-index key extractor so event_hot and event_cold_daily
-- inserts avoid nested non-inlined SQL function portals (11x per row). Produces
-- the exact same deduplicated, sorted text[] as 339's short_event_entity_links339.
create or replace function public.short_event_entity_keys339(
    kind integer,actor text,target text,source text,computer text,method jsonb,fields jsonb
) returns text[]
language plpgsql immutable parallel safe set search_path=pg_catalog,pg_temp as $$
declare
    principals jsonb:=method->'$principals';
    has_principals boolean:=method is not null and (method ? '$principals');
    comp_prefix text:=split_part(computer,'.',1);
    cand text[11];
    n integer:=0;
    v text;
    sid text;
    acct text;
    dom text;
    ws text;
    res text[]:='{}'::text[];
    res_len integer:=0;
    i integer;
    j integer;
    pos integer;
    dup boolean;
begin
    -- 1. Subject principal
    sid:=principals->>'SubjectUserSid';
    acct:=principals->>'SubjectUserName';
    dom:=principals->>'SubjectDomainName';
    v:=lower(case
        when nullif(btrim(sid),'-') ~ '^S-1-[0-9]+(-[0-9]+)*$' then
            case when sid ~ '^S-1-5-(18|19|20)$|^S-1-5-32-[0-9]+$'
                then 'sid:'||comp_prefix||':'||sid else 'sid:'||sid end
        when nullif(btrim(acct),'-') is null or lower(btrim(acct))='anonymous logon' then null
        when acct like 'S-1-%' then 'sid:'||acct
        when position(E'\\' in acct)>0 then 'sam:'||split_part(split_part(acct,E'\\',1),'.',1)||':'||split_part(acct,E'\\',2)
        when nullif(btrim(dom),'-') is not null then 'sam:'||split_part(dom,'.',1)||':'||
            case when acct like '%=%' and acct like '%,%' then split_part(split_part(acct,',',1),'=',2) else acct end
        else 'name:'||acct end);
    if v is not null then n:=n+1; cand[n]:=v; end if;

    -- 2. Target principal
    sid:=coalesce(principals->>'TargetUserSid',principals->>'TargetSid');
    acct:=principals->>'TargetUserName';
    dom:=principals->>'TargetDomainName';
    v:=lower(case
        when nullif(btrim(sid),'-') ~ '^S-1-[0-9]+(-[0-9]+)*$' then
            case when sid ~ '^S-1-5-(18|19|20)$|^S-1-5-32-[0-9]+$'
                then 'sid:'||comp_prefix||':'||sid else 'sid:'||sid end
        when nullif(btrim(acct),'-') is null or lower(btrim(acct))='anonymous logon' then null
        when acct like 'S-1-%' then 'sid:'||acct
        when position(E'\\' in acct)>0 then 'sam:'||split_part(split_part(acct,E'\\',1),'.',1)||':'||split_part(acct,E'\\',2)
        when nullif(btrim(dom),'-') is not null then 'sam:'||split_part(dom,'.',1)||':'||
            case when acct like '%=%' and acct like '%,%' then split_part(split_part(acct,',',1),'=',2) else acct end
        else 'name:'||acct end);
    if v is not null then n:=n+1; cand[n]:=v; end if;

    -- 3. Member principal (group membership events)
    sid:=fields->>'MemberSid';
    acct:=coalesce(fields->>'MemberName',sid);
    if sid is not null or acct is not null then
        dom:=coalesce(principals->>'TargetDomainName',principals->>'SubjectDomainName');
        v:=lower(case
            when nullif(btrim(sid),'-') ~ '^S-1-[0-9]+(-[0-9]+)*$' then
                case when sid ~ '^S-1-5-(18|19|20)$|^S-1-5-32-[0-9]+$'
                    then 'sid:'||comp_prefix||':'||sid else 'sid:'||sid end
            when nullif(btrim(acct),'-') is null or lower(btrim(acct))='anonymous logon' then null
            when acct like 'S-1-%' then 'sid:'||acct
            when position(E'\\' in acct)>0 then 'sam:'||split_part(split_part(acct,E'\\',1),'.',1)||':'||split_part(acct,E'\\',2)
            when nullif(btrim(dom),'-') is not null then 'sam:'||split_part(dom,'.',1)||':'||
                case when acct like '%=%' and acct like '%,%' then split_part(split_part(acct,',',1),'=',2) else acct end
            else 'name:'||acct end);
        if v is not null then n:=n+1; cand[n]:=v; end if;
    end if;

    -- 4 & 5. Legacy rows without $principals
    if method is not null and not has_principals then
        if actor is not null then
            v:=lower(case
                when nullif(btrim(actor),'-') is null or lower(btrim(actor))='anonymous logon' then null
                when actor like 'S-1-%' then 'sid:'||actor
                when position(E'\\' in actor)>0 then 'sam:'||split_part(split_part(actor,E'\\',1),'.',1)||':'||split_part(actor,E'\\',2)
                else 'name:'||actor end);
            if v is not null then n:=n+1; cand[n]:=v; end if;
        end if;
        if target is not null then
            v:=lower(case
                when nullif(btrim(target),'-') is null or lower(btrim(target))='anonymous logon' then null
                when target like 'S-1-%' then 'sid:'||target
                when position(E'\\' in target)>0 then 'sam:'||split_part(split_part(target,E'\\',1),'.',1)||':'||split_part(target,E'\\',2)
                else 'name:'||target end);
            if v is not null then n:=n+1; cand[n]:=v; end if;
        end if;
    end if;

    -- 6. Recorder server
    if computer is not null then n:=n+1; cand[n]:='server:'||lower(computer); end if;

    -- 7. Target server
    v:=coalesce(method->>'$target_server',
        case when kind in (4648,4769) then
            'server:'||lower(coalesce(fields->>'TargetServerName',fields->>'ServiceName',case when kind=4769 then target end))
        end);
    if v is not null then n:=n+1; cand[n]:=v; end if;

    -- 8. Channel
    v:=method->>'$channel';
    if v is not null then n:=n+1; cand[n]:='log:'||lower(v); end if;

    -- 9. Provider
    v:=method->>'$provider';
    if v is not null then n:=n+1; cand[n]:='provider:'||lower(v); end if;

    -- 10. Workstation
    ws:=coalesce(principals->>'WorkstationName',principals->>'Workstation');
    if ws is not null and ws not in ('','-') then n:=n+1; cand[n]:='workstation:'||lower(ws); end if;

    -- 11. Source IP
    if source is not null and source not in ('','-','::1','127.0.0.1') and source ~ '^[0-9a-fA-F:.]+$' then
        n:=n+1; cand[n]:='ip:'||source;
    end if;

    -- Insertion-sort and deduplicate <= 11 keys in-memory (exact default collation order).
    for i in 1..n loop
        v:=cand[i];
        dup:=false;
        pos:=res_len+1;
        for j in 1..res_len loop
            if res[j]=v then dup:=true; exit; end if;
            if res[j]>v then pos:=j; exit; end if;
        end loop;
        if not dup then
            if pos>res_len then
                res_len:=res_len+1;
                res[res_len]:=v;
            else
                for j in reverse res_len..pos loop
                    res[j+1]:=res[j];
                end loop;
                res[pos]:=v;
                res_len:=res_len+1;
            end if;
        end if;
    end loop;

    return res;
end $$;
revoke all on function public.short_event_entity_keys339(integer,text,text,text,text,jsonb,jsonb) from public;
grant execute on function public.short_event_entity_keys339(integer,text,text,text,text,jsonb,jsonb) to adlog_user,adlog_storage_worker;

-- Validate packet, receipt, stream, agent, binding, server, audit and channel
-- once per distinct packet in the batch, detoasting event_rows once per packet
-- instead of once per row. Enforces every exact predicate from 349/379/381/555.
-- Plan-cached via force_generic_plan so the 12-table join is planned once per connection.
create function public.attest_short_event_batch570(p_rows jsonb)
returns jsonb
language plpgsql stable set search_path=pg_catalog,pg_temp set plan_cache_mode='force_generic_plan' as $$
declare result jsonb;
begin
    with raw_rows as materialized (
        select j.ordinal as row_ordinal,
               (j.value->>'event_id')::bigint as event_id,
               (j.value->>'time_created_utc')::timestamptz as time_created_utc,
               (j.value->>'event_kind')::integer as event_kind,
               (j.value->>'domain_id')::bigint as domain_id,
               j.value->'method' as method
        from jsonb_array_elements(p_rows) with ordinality j(value,ordinal)
        where jsonb_typeof(j.value->'method')='object'
          and not ((j.value->'method') ? '$file_packet')
          and (j.value->'method'->>'$packet_id') is not null
          and pg_input_is_valid(j.value->'method'->>'$packet_id','uuid')
          and (j.value->'method'->>'$packet_ordinal') ~ '^[0-9]{1,9}$'
    ), candidates as materialized (
        select row_ordinal,event_id,time_created_utc,event_kind,domain_id,
               (method->>'$packet_id')::uuid as packet_id,
               (method->>'$packet_ordinal')::integer as packet_ordinal,
               method->>'$server_id' as server_id_text,
               method->>'$channel' as channel_name,
               method->>'$provider' as provider_name
        from raw_rows
    ), distinct_packets as materialized (
        select distinct packet_id,server_id_text,domain_id,channel_name
        from candidates
    ), valid_packets as materialized (
        select dp.packet_id,dp.server_id_text,dp.domain_id,dp.channel_name,
               server.id as server_id,
               ch.id as channel_id,
               ch.value as channel_value,
               i.event_rows,
               r.module_id,
               jsonb_build_object(
                   'installation_id',installation.installation_id::text,
                   'plugin_id','sli.windows.ad-dc',
                   'source_instance_id',i.envelope->>'source_instance_id',
                   'source_generation',i.envelope->>'generation',
                   'collection_scope_id','',
                   'agent_id',r.agent_id::text,
                   'log_source_id',ls.id
               ) as origin
        from distinct_packets dp
        join public.sli_agent_packet_inbox i on i.packet_id=dp.packet_id
        join public.sli_agent_receipts r on r.packet_id=i.packet_id and r.envelope=i.envelope
        join public.sli_agent_stream_receipts stream on stream.packet_id=r.packet_id
            and stream.agent_id=r.agent_id and stream.module_id=r.module_id
            and stream.sequence=r.sequence and stream.collection_channel=i.collection_channel
        join public.sli_agents agent on agent.id=r.agent_id and agent.status='active'
        join public.sli_agent_module_bindings binding on binding.agent_id=r.agent_id
            and binding.module_id='sli.windows.ad-dc'
            and binding.source_instance_id=i.envelope->>'source_instance_id'
        join public.servers server on server.id::text=dp.server_id_text
            and server.domain_id=dp.domain_id
            and server.is_active and server.role='domain_controller'
            and coalesce(
                server.id::text=(
                    select details->>'server_id' from public.sli_agent_audit
                    where target=r.agent_id::text and action='issue'
                    order by id desc limit 1
                ),
                lower(binding.source_name) in (lower(server.hostname),lower(server.fqdn))
                or strpos(binding.source_name,'.')=0
                   and lower(binding.source_name)=split_part(lower(coalesce(nullif(server.fqdn,''),server.hostname)),'.',1)
                or strpos(coalesce(nullif(server.fqdn,''),server.hostname),'.')=0
                   and lower(server.hostname)=split_part(lower(binding.source_name),'.',1)
            )
        join public.storage_v2_channel ch on ch.value=i.collection_channel
        join public.log_sources ls on ls.name=ch.value
        cross join public.semantic_default_installation installation
        where i.imported_at is not null
          and not exists(select 1 from public.sli_agent_packet_quarantine q where q.packet_id=i.packet_id)
          and r.module_id in ('sli.windows.ad-dc','sli.windows.ad-dc-history')
          and r.receipt->>'status'='committed'
          and i.envelope->>'agent_id'=r.agent_id::text
          and exists(
              select 1 from jsonb_array_elements(agent.assigned_modules) m
              where m->>'module_id'=r.module_id and m->'enabled'='true'::jsonb
          )
          and nullif(i.envelope->>'generation','') is not null
          and i.collection_channel=dp.channel_name
    ), packet_docs as materialized (
        select p.packet_id,(elem.ord-1)::integer as packet_ordinal,elem.doc
        from (select distinct on (packet_id) packet_id,event_rows from valid_packets) p
        cross join lateral jsonb_array_elements(p.event_rows) with ordinality elem(doc,ord)
        where jsonb_typeof(p.event_rows)='array'
    ), matched as (
        select distinct on (c.row_ordinal)
               c.row_ordinal,vp.origin,a.normalized_hash as source_sha256,a.event_record_id,vp.module_id
        from candidates c
        join valid_packets vp
          on vp.packet_id=c.packet_id
         and vp.server_id_text=c.server_id_text
         and vp.domain_id=c.domain_id
         and vp.channel_name=c.channel_name
        join packet_docs native
          on native.packet_id=c.packet_id
         and native.packet_ordinal=c.packet_ordinal
        join public.storage_v2_event_identity_allocations a
          on a.id=c.event_id
         and a.server_id=vp.server_id
         and a.time_created_utc=c.time_created_utc
         and a.channel_id=vp.channel_id
        left join public.event_source_representations_v2 rep
          on rep.event_id=a.id
         and rep.normalized_hash=a.normalized_hash
        cross join lateral (
            select regexp_match(native.doc->>'time_created',
                '^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})\.([0-9]{6})([0-9]+)(Z|[+-][0-9]{2}:[0-9]{2})$') as parts
        ) clock
        where (case when a.failed_logon_alias_sha555 is not null then
                 a.failed_logon_alias_sha555=sha256(convert_to((native.doc-'computer_name'-'connect_address')::text,'UTF8'))
               else native.doc->>'xml'=rep.representation->>'xml' end)
          and (native.doc->>'record_id')::bigint=a.event_record_id
          and (native.doc->>'event_id')::integer=c.event_kind
          and (a.failed_logon_alias_sha555 is not null or native.doc->>'time_created'=rep.representation->>'time_created')
          and (case when clock.parts is not null then
                 (clock.parts[1]||clock.parts[4])::timestamptz
                 + (clock.parts[2]::integer + case when left(clock.parts[3],1) in ('6','7','8','9')
                     or left(clock.parts[3],1)='5' and (substr(clock.parts[3],2) ~ '[1-9]'
                         or clock.parts[2]::integer%2=1) then 1 else 0 end)*interval '1 microsecond'
               else (native.doc->>'time_created')::timestamptz end)=c.time_created_utc
          and native.doc->>'channel'=vp.channel_value
          and (case when a.failed_logon_alias_sha555 is not null then native.doc->>'provider_name'
               else rep.representation->>'provider_name' end)=c.provider_name
        order by c.row_ordinal
    )
    select coalesce(jsonb_object_agg(
        m.row_ordinal::text,
        jsonb_build_object(
            'origin',m.origin,
            'source_sha256',encode(m.source_sha256,'hex'),
            'event_record_id',m.event_record_id,
            'module_id',m.module_id
        )
    ),'{}'::jsonb)
    into result
    from matched m;
    return result;
end $$;

-- Partition-pruned existence check for hot rows within explicit timestamp bounds.
-- Queries the single UTC day leaf partition directly when the batch lies in one day.
create function public.existing_hot_events570(p_keys jsonb,p_first timestamptz,p_last timestamptz)
returns table(event_id bigint,time_created_utc timestamptz,attested boolean)
language plpgsql stable set search_path=pg_catalog,pg_temp set plan_cache_mode=force_custom_plan as $$
declare
    first_day date;
    last_day date;
    leaf_name text;
    leaf_oid oid;
begin
    if p_keys is null or p_first is null or p_last is null then return; end if;
    first_day:=(p_first at time zone 'UTC')::date;
    last_day:=(p_last at time zone 'UTC')::date;
    if first_day=last_day then
        leaf_name:='event_hot_d'||to_char(first_day,'YYYYMMDD');
        select i.inhrelid into leaf_oid
        from pg_inherits i
        where i.inhparent='public.event_hot'::regclass
          and i.inhrelid=to_regclass(format('public.%I',leaf_name));
        if leaf_oid is not null then
            return query execute format(
                'select h.event_id,h.time_created_utc,h.source_sha256 is not null
                 from jsonb_to_recordset($1) k(event_id bigint,time_created_utc timestamptz)
                 join only public.%I h on h.time_created_utc=k.time_created_utc and h.event_id=k.event_id',
                leaf_name)
                using p_keys;
            return;
        end if;
    end if;
    return query
    select h.event_id,h.time_created_utc,h.source_sha256 is not null
    from jsonb_to_recordset(p_keys) k(event_id bigint,time_created_utc timestamptz)
    join public.event_hot h on h.time_created_utc=k.time_created_utc and h.event_id=k.event_id
    where h.time_created_utc between p_first and p_last;
end $$;

-- Replay promotion runs only when INSERT INTO event_hot hits an existing row.
-- Explicit [p_first, p_last] bounds + force_custom_plan prune both partitioned
-- tables to only the affected day partition(s).
create function public.replay_short_events570(p_rows jsonb,p_first timestamptz,p_last timestamptz)
returns void language plpgsql set search_path=pg_catalog,pg_temp set plan_cache_mode=force_custom_plan as $$
begin
    if p_rows is null or p_first is null or p_last is null then return; end if;
    with incoming as materialized (
        select r.* from jsonb_array_elements(p_rows) j
        cross join lateral jsonb_populate_record(null::public.event_hot,j.value) r
    )
    update public.event_hot h set method=i.method
    from incoming i
    where h.time_created_utc between p_first and p_last
      and h.time_created_utc=i.time_created_utc and h.event_id=i.event_id
      and h.source_sha256 is null and i.method ? '$packet_id'
      and (h.event_kind,h.domain_id,h.actor,h.target,h.source,h.computer,
           h.method-'$origin'-'$packet_id'-'$packet_ordinal'-'$batch_proof570',h.outcome,h.fields)
          is not distinct from
          (i.event_kind,i.domain_id,i.actor,i.target,i.source,i.computer,
           i.method-'$origin'-'$packet_id'-'$packet_ordinal'-'$batch_proof570',i.outcome,i.fields);

    update public.event_cold_facts f
    set source_sha256=h.source_sha256,event_record_id=h.event_record_id,method=h.method
    from public.event_hot h, jsonb_to_recordset(p_rows) j(event_id bigint,time_created_utc timestamptz)
    where h.time_created_utc between p_first and p_last
      and f.time_created_utc between p_first and p_last
      and h.time_created_utc=j.time_created_utc and h.event_id=j.event_id
      and f.time_created_utc=h.time_created_utc and f.event_id=h.event_id
      and f.source_sha256 is null and h.source_sha256 is not null
      and (f.event_kind,f.domain_id,f.actor,f.target,f.source,f.computer,f.method-'$origin',f.outcome,f.fields)
          is not distinct from
          (h.event_kind,h.domain_id,h.actor,h.target,h.source,h.computer,h.method-'$origin',h.outcome,h.fields);
end $$;

-- Patch attest_short_event_input535 to accept a verified per-call MAC from
-- write_short_events349 without ever trusting caller-supplied fields or GUCs.
do $patch$
declare
    signature constant regprocedure:='public.attest_short_event_input535(public.event_hot,public.event_hot,text)';
    definition text:=pg_get_functiondef(signature);
    anchor constant text:='    if new.method ? ''$file_packet'' then return public.attest_file_action389(new); end if;';
    fast_path constant text:=$fast$    if new.method ? '$batch_proof570' then
        declare
            proof jsonb:=new.method->'$batch_proof570';
            clean_method jsonb:=new.method-'$origin'-'$packet_id'-'$packet_ordinal'-'$batch_proof570';
            secret bytea;
            proof_origin jsonb;
            proof_sha text;
            proof_record bigint;
            proof_mac text;
        begin
            new.method:=new.method-'$batch_proof570';
            if jsonb_typeof(proof)='object' then
                proof_origin:=proof->'origin';
                proof_sha:=proof->>'source_sha256';
                proof_mac:=proof->>'mac';
                if jsonb_typeof(proof_origin)='object'
                   and proof_sha ~ '^[a-f0-9]{64}$'
                   and (proof->>'event_record_id') ~ '^-?[0-9]{1,19}$'
                   and pg_input_is_valid(proof->>'event_record_id','bigint')
                   and proof_mac ~ '^[a-f0-9]{64}$' then
                    proof_record:=(proof->>'event_record_id')::bigint;
                    select g.secret into secret
                    from public.short_event_batch_proof570 g
                    where g.backend_pid=pg_backend_pid()
                      and g.xid=pg_current_xact_id_if_assigned();
                    if secret is not null
                       and encode(sha256(secret||convert_to(
                           jsonb_build_array(
                               new.event_id,new.time_created_utc,new.event_kind,new.domain_id,
                               clean_method,proof_origin,proof_sha,proof_record
                           )::text,'UTF8')),'hex')=proof_mac then
                        new.method:=clean_method||jsonb_build_object('$origin',proof_origin);
                        new.source_sha256:=decode(proof_sha,'hex');
                        new.event_record_id:=proof_record;
                        return new;
                    end if;
                end if;
            end if;
        end;
    end if;
$fast$;
begin
    if length(definition)-length(replace(definition,anchor,''))<>length(anchor) then
        raise exception 'short_event_batch_admission570_attest_shape' using errcode='55000';
    end if;
    execute replace(definition,anchor,fast_path||anchor);
end $patch$;

-- Set-based failed-logon partitioner: eliminates per-row attestation, O(N^2)
-- JSONB concatenation, per-row event_hot EXISTS probes, per-row protection
-- lookups and per-row spray input inserts.
create function public.partition_failed_logons_batch570(p_rows jsonb,p_attested jsonb)
returns table(full_rows jsonb,full_ordinals bigint[],counted bigint)
language plpgsql set search_path=pg_catalog,pg_temp set plan_cache_mode='force_generic_plan' as $$
declare
    attested_map jsonb:=p_attested;
    hint_keys jsonb;
    hint_first timestamptz;
    hint_last timestamptz;
    existing_hot jsonb:='{}'::jsonb;
    stage_rows jsonb;
    newly_counted jsonb;
    admitted jsonb;
    spray_deltas jsonb:='{}'::jsonb;
    already_counted bigint:=0;
    fresh_counted bigint:=0;
    has_active_registry boolean:=false;
    has_spray_finding boolean:=false;
begin
    full_rows:='[]'::jsonb;
    full_ordinals:='{}'::bigint[];
    counted:=0;
    if p_rows is null or jsonb_typeof(p_rows)<>'array' or jsonb_array_length(p_rows)=0 then
        return next;
        return;
    end if;
    if not exists(select 1 from jsonb_array_elements(p_rows) j where j ? '$failed_logon_count') then
        full_rows:=p_rows;
        full_ordinals:=null;
        return next;
        return;
    end if;

    -- When invoked standalone (outside write_short_events349), acquire the
    -- per-server counting locks and batch-attest the input rows here.
    if attested_map is null then
        perform pg_advisory_xact_lock(hashtextextended('failed-logon-counts:'||s.server_id,0))
        from (
            select distinct value->'method'->>'$server_id' as server_id
            from jsonb_array_elements(p_rows)
            where value ? '$failed_logon_count'
            order by 1
        ) s;
        attested_map:=public.attest_short_event_batch570(p_rows);
    end if;

    -- Step 1: Collect syntactically eligible hint candidates and probe event_hot
    -- once with explicit partition bounds.
    select jsonb_agg(jsonb_build_object('event_id',event_id,'time_created_utc',time_created_utc)),
           min(time_created_utc),max(time_created_utc)
    into hint_keys,hint_first,hint_last
    from (
        select (j.value->>'event_id')::bigint as event_id,
               (j.value->>'time_created_utc')::timestamptz as time_created_utc
        from jsonb_array_elements(p_rows) j(value)
        where j.value ? '$failed_logon_count'
    ) h;

    if hint_keys is not null then
        select coalesce(jsonb_object_agg(e.event_id::text||'|'||(to_jsonb(e.time_created_utc)#>>'{}'),true),'{}'::jsonb)
        into existing_hot
        from public.existing_hot_events570(hint_keys,hint_first,hint_last) e;
    end if;

    -- Check once whether any domain in this batch has active decoy/watch entries.
    select exists(
        select 1 from public.decoy_label_versions d
        where d.kind='account' and d.active
          and d.collection_scope_id in (
              select distinct 'ad-domain:'||(j.value->>'domain_id')
              from jsonb_array_elements(p_rows) j(value)
              where j.value ? '$failed_logon_count'
          )
    ) or exists(
        select 1 from public.watch_entry_versions w
        where w.active
          and w.collection_scope_id in (
              select distinct 'ad-domain:'||(j.value->>'domain_id')
              from jsonb_array_elements(p_rows) j(value)
              where j.value ? '$failed_logon_count'
          )
    ) into has_active_registry;

    -- Step 2: Classify every row into full / already_counted / eligible_new in
    -- one set-based query.
    with parsed as materialized (
        select j.ordinal as row_ordinal,
               j.value as raw,
               j.value->'$failed_logon_count' as hint,
               r.event_id,r.time_created_utc,r.event_kind,r.domain_id,r.source,r.computer,
               r.method,r.outcome,r.fields,
               r.method->'$principals' as principal,
               lower(coalesce(r.outcome->>'Status',r.fields->>'Status','')) as status_code,
               lower(coalesce(r.outcome->>'SubStatus',r.fields->>'SubStatus','')) as sub_code,
               attested_map->(j.ordinal::text) as proof
        from jsonb_array_elements(p_rows) with ordinality j(value,ordinal)
        cross join lateral jsonb_populate_record(null::public.event_hot,j.value) r
    ), prefilter as materialized (
        select p.*,
               (p.hint is not null
                and (case p.event_kind
                       when 4625 then p.sub_code in ('0xc0000064','3221225572')
                       when 4776 then p.status_code in ('0xc0000064','3221225572')
                       when 4771 then p.status_code in ('0x6','0x00000006','6')
                     end) is true
                and p.status_code not in ('0xc0000072','3221225586')
                and p.sub_code not in ('0xc0000072','3221225586')
                and coalesce(p.principal->>'SubjectUserSid','') in ('','-','S-1-0-0')
                and coalesce(p.principal->>'SubjectUserName','') in ('','-')
                and coalesce(p.principal->>'TargetUserSid',p.principal->>'TargetSid','') in ('','-','S-1-0-0')
                and coalesce(p.fields->>'SubjectLogonId',p.fields->>'TargetLogonId',p.fields->>'LogonId','')=''
                and not (existing_hot ? (p.event_id::text||'|'||(to_jsonb(p.time_created_utc)#>>'{}')))
               ) as shape_ok,
               (p.time_created_utc at time zone 'UTC')::date as d,
               p.hint->>'name' as display_name,
               p.hint->>'name_key' as folded,
               p.hint->>'client' as client
        from parsed p
    ), attested_rows as materialized (
        select p.*,
               (p.shape_ok and p.proof is not null
                and p.proof->'origin'->>'plugin_id'='sli.windows.ad-dc'
                and (p.proof->>'source_sha256') is not null
                and (p.proof->>'event_record_id') is not null) as is_attested
        from prefilter p
    ), deduped as materialized (
        select a.*,
               (a.is_attested and exists(
                   select 1 from public.failed_logon_publications535 pub
                   join public.short_event_generation524 g using(generation)
                   where g.day=a.d and pub.block=a.event_id>>12 and pub.event_ids @> a.event_id
               )) as was_counted
        from attested_rows a
    ), name_checks as materialized (
        select d.*,
               (d.is_attested and not d.was_counted
                and (d.display_name is null
                     or (d.folded is not null and length(d.display_name)<=256 and length(d.folded)<=768))) as name_ok
        from deduped d
    ), lookup_aliases as materialized (
        select distinct n.domain_id,n.folded,alias_name
        from name_checks n
        cross join lateral (
            select n.folded as alias_name
            union all
            select regexp_replace(split_part(split_part(n.folded,chr(92),-1),'@',1) collate pg_catalog.pg_unicode_fast,
                       '^[[:space:]]+|[[:space:]]+$','','g')
            where strpos(n.folded,'@')>0
            union all
            select regexp_replace(split_part(n.folded,chr(92),-1) collate pg_catalog.pg_unicode_fast,
                       '^[[:space:]]+|[[:space:]]+$','','g')
            where strpos(n.folded,chr(92))>0
        ) a
        where has_active_registry and n.name_ok and n.display_name is not null
    ), protected_map as materialized (
        select la.domain_id,la.folded,
               coalesce(range_agg(tstzrange(v.valid_from_utc,v.valid_to_utc)*registry.active_at),'{}'::tstzmultirange) as intervals
        from lookup_aliases la
        join public.ad_context_entity_versions v
          on v.source_section='directory_accounts'
         and (casefold((v.attributes_json#>>'{attributes,sam_account_name}') collate pg_catalog.pg_unicode_fast)=la.alias_name
           or casefold((v.attributes_json#>>'{attributes,user_principal_name}') collate pg_catalog.pg_unicode_fast)=la.alias_name)
        join public.ad_context_runs r on r.run_id=v.source_run_id
         and r.domain_id=la.domain_id and r.status='completed'
        cross join lateral (
            select tstzrange(d.active_from,d.active_to) as active_at
            from public.decoy_label_versions d
            where d.entity_id=v.entity_id and d.collection_scope_id='ad-domain:'||la.domain_id
              and d.kind='account' and d.active
            union all
            select tstzrange(w.active_from,w.expires_at)*tstzrange(w.valid_from,w.valid_to)
            from public.watch_entry_versions w
            where w.entity_id=v.entity_id and w.collection_scope_id='ad-domain:'||la.domain_id
              and w.active
        ) registry
        group by la.domain_id,la.folded
    ), classified as materialized (
        select n.*,
               case
                   when n.was_counted then 'already_counted'
                   when n.name_ok and (
                       n.display_name is null
                       or not coalesce(pm.intervals @> n.time_created_utc,false)
                   ) then 'countable'
                   else 'full'
               end as disposition
        from name_checks n
        left join protected_map pm on pm.domain_id=n.domain_id and pm.folded=n.folded
    )
    select
        coalesce(jsonb_agg(c.raw order by c.time_created_utc,c.event_id) filter (where c.disposition='full'),'[]'::jsonb),
        coalesce(array_agg(c.row_ordinal order by c.time_created_utc,c.event_id) filter (where c.disposition='full'),'{}'::bigint[]),
        count(*) filter (where c.disposition='already_counted'),
        coalesce(jsonb_agg(jsonb_build_object(
            'row_ordinal',c.row_ordinal,
            'event_id',c.event_id,
            'time_created_utc',c.time_created_utc,
            'day',c.d,
            'event_kind',c.event_kind,
            'domain_id',c.domain_id,
            'server_id',(c.method->>'$server_id')::bigint,
            'computer',c.computer,
            'source',coalesce(c.client,c.source,''),
            'client',c.client,
            'name',c.display_name,
            'name_key',c.folded,
            'target_domain',c.principal->>'TargetDomainName',
            'provider',c.method->>'$provider',
            'status',left(coalesce(c.outcome->>'Status',c.fields->>'Status',c.method->>'Status'),32),
            'origin',c.proof->'origin',
            'source_sha256',c.proof->>'source_sha256',
            'event_record_id',(c.proof->>'event_record_id')::bigint,
            'scope_key',case when c.event_kind=4625 and c.client is not null then
                encode(sha256(convert_to(((c.proof->'origin')-'agent_id'-'log_source_id')::text,'UTF8')),'hex') end,
            'entity_key',case when c.event_kind=4625 and c.client is not null then
                encode(sha256(convert_to(to_jsonb(c.client)::text,'UTF8')),'hex') end
        ) order by c.time_created_utc,c.event_id) filter (where c.disposition='countable'),'[]'::jsonb)
    into full_rows,full_ordinals,already_counted,stage_rows
    from classified c;

    fresh_counted:=jsonb_array_length(stage_rows);
    counted:=already_counted+fresh_counted;
    if fresh_counted=0 then
        return next;
        return;
    end if;

    -- Step 3: Take spray episode & campaign locks once per distinct scope/domain
    -- for 4625 rows with a client address, then resolve episodes set-based with
    -- exact rolling-quiet-window semantics.
    perform pg_advisory_xact_lock(hashtextextended('password-episodes:'||s.scope_key||'qw.password-spray',0)),
            pg_advisory_xact_lock(hashtextextended('problem-campaign:spray:'||s.domain_id,0))
    from (
        select distinct r.scope_key,r.domain_id
        from jsonb_to_recordset(stage_rows) r(scope_key text,domain_id bigint)
        where r.scope_key is not null
        order by 1,2
    ) s;

    with base as materialized (
        select r.*,g.generation as generation_id
        from jsonb_to_recordset(stage_rows) r(
            row_ordinal bigint,event_id bigint,time_created_utc timestamptz,day date,
            event_kind integer,domain_id bigint,server_id bigint,computer text,source text,
            client text,name text,name_key text,target_domain text,provider text,status text,
            origin jsonb,source_sha256 text,event_record_id bigint,scope_key text,entity_key text
        )
        left join public.short_event_generation524 g on g.day=r.day and not g.retired
    ), spray_keys as materialized (
        select distinct scope_key,entity_key,domain_id
        from base where event_kind=4625 and client is not null
    ), episodes as materialized (
        select k.scope_key,k.entity_key,k.domain_id,
               ep.finding_id,ep.episode_key,ep.first_at,ep.last_failure,ep.quiet_seconds
        from spray_keys k
        cross join lateral (
            select c.finding_id,e.episode_key,
                   least((e.password_state418->>'first')::timestamptz,(e.password_live519->>'first')::timestamptz) as first_at,
                   greatest((e.password_state418->>'last_failure')::timestamptz,
                       (e.password_live519->>'last_failure')::timestamptz,counted_names.last_at) as last_failure,
                   c.quiet_seconds
            from public.semantic_identity_attack_episodes_v301 e
            join public.problem_campaigns444 c on c.finding_id=e.password_finding418 and c.group_key='spray:'||k.domain_id
            join public.findings f on f.id=c.finding_id and f.status in ('new','confirmed','repeated','active','review')
            left join lateral (
                select n.last_at from public.spray_finding_names n
                where n.scope_key=e.scope_key and n.entity_key=e.entity_key and n.episode_key=e.episode_key
                order by n.last_at desc limit 1
            ) counted_names on true
            where e.scope_key=k.scope_key and e.entity_key=k.entity_key and e.rule_id='qw.password-spray'
            order by greatest((e.password_state418->>'last_failure')::timestamptz,
                (e.password_live519->>'last_failure')::timestamptz,counted_names.last_at) desc nulls last,e.episode_key
            limit 1
        ) ep
    ), spray_after_first as materialized (
        select b.row_ordinal,
               (b.time_created_utc < greatest(ep.last_failure,
                   lag(b.time_created_utc,1,ep.last_failure) over (
                       partition by b.scope_key,b.entity_key,b.domain_id
                       order by b.time_created_utc,b.event_id
                   )) + make_interval(secs=>ep.quiet_seconds)) as step_in_window,
               b.scope_key,b.entity_key,b.domain_id,b.time_created_utc,b.event_id
        from base b
        join episodes ep on ep.scope_key=b.scope_key and ep.entity_key=b.entity_key and ep.domain_id=b.domain_id
        where b.event_kind=4625 and b.client is not null
          and ep.first_at<=b.time_created_utc
          and ep.last_failure is not null and ep.quiet_seconds is not null
    ), spray_matched as materialized (
        select row_ordinal,
               bool_and(step_in_window) over (
                   partition by scope_key,entity_key,domain_id
                   order by time_created_utc,event_id
                   rows between unbounded preceding and current row
               ) as in_episode
        from spray_after_first
    ), resolved as materialized (
        select b.*,
               case when coalesce(sm.in_episode,false) then ep.finding_id else 0::bigint end as target_finding,
               case when coalesce(sm.in_episode,false) then ep.episode_key else null::text end as target_episode,
               (b.event_kind=4625 and b.client is not null and not coalesce(sm.in_episode,false)) as needs_spray_input
        from base b
        left join episodes ep on ep.scope_key=b.scope_key and ep.entity_key=b.entity_key and ep.domain_id=b.domain_id
        left join spray_matched sm on sm.row_ordinal=b.row_ordinal
    )
    select coalesce(jsonb_agg(jsonb_build_object(
        'generation',r.generation_id,'event_id',r.event_id,'time_created_utc',r.time_created_utc,
        'day',r.day,'event_kind',r.event_kind,'domain_id',r.domain_id,'server_id',r.server_id,
        'computer',r.computer,'source',r.source,'client',r.client,'name',r.name,'name_key',r.name_key,
        'target_domain',r.target_domain,'provider',r.provider,'status',r.status,
        'origin',r.origin,'source_sha256',r.source_sha256,'event_record_id',r.event_record_id,
        'finding_id',r.target_finding,'scope_key',r.scope_key,'entity_key',r.entity_key,
        'episode_key',r.target_episode,'needs_spray_input',r.needs_spray_input
    ) order by r.time_created_utc,r.event_id),'[]'::jsonb),
    coalesce(jsonb_agg(jsonb_build_object('generation',r.generation_id,'event_id',r.event_id)
        order by r.time_created_utc,r.event_id),'[]'::jsonb),
    coalesce(bool_or(r.target_finding>0),false)
    into newly_counted,admitted,has_spray_finding
    from resolved r;

    if exists(select 1 from jsonb_to_recordset(admitted) a(generation bigint) where a.generation is null) then
        raise exception 'short_event_generation_missing' using errcode='P0002';
    end if;

    -- Step 4: Bulk insert spray inputs & catalog entries for non-episode 4625 rows.
    with inserted_spray as (
        insert into public.failed_logon_spray_inputs555(
            time_created_utc,event_id,event_record_id,domain_id,computer,
            origin,source_sha256,source,account,account_domain,provider,status
        )
        select r.time_created_utc,r.event_id,r.event_record_id,r.domain_id,r.computer,
               r.origin,decode(r.source_sha256,'hex'),r.client,r.name,r.target_domain,r.provider,r.status
        from jsonb_to_recordset(newly_counted) r(
            time_created_utc timestamptz,event_id bigint,event_record_id bigint,domain_id bigint,
            computer text,origin jsonb,source_sha256 text,client text,name text,target_domain text,
            provider text,status text,needs_spray_input boolean
        )
        where r.needs_spray_input
        order by r.time_created_utc,r.event_id
        returning tableoid as partition_oid,origin
    )
    insert into public.detection_source_catalog451(partition_oid,origin,channel)
    select distinct s.partition_oid,s.origin,'"Security"'::jsonb
    from inserted_spray s
    where not exists(
        select 1 from public.detection_source_catalog451 c
        where c.partition_oid=s.partition_oid and c.origin=s.origin and c.channel='"Security"'::jsonb
    )
    on conflict do nothing;

    -- Step 5: Record counted publications and compact full representations.
    insert into public.failed_logon_publications535 as p(generation,block,event_ids)
    select a.generation,a.event_id>>12,range_agg(int8range(a.event_id,nullif(a.event_id,9223372036854775807)+1,'[)'))
    from jsonb_to_recordset(admitted) a(generation bigint,event_id bigint) group by 1,2 order by 1,2
    on conflict(generation,block) do update set event_ids=p.event_ids+excluded.event_ids;

    perform public.compact_failed_logon_representations555(admitted);

    -- Step 6: Aggregate hourly failed_logon_counts.
    with rows as (
        select date_bin(interval '1 hour',r.time_created_utc,'2000-01-01 00:00:00+00') as hour,
               r.time_created_utc as at,r.domain_id,r.server_id,r.computer,r.event_kind,r.source,r.finding_id,r.name
        from jsonb_to_recordset(newly_counted) r(
            time_created_utc timestamptz,domain_id bigint,server_id bigint,computer text,
            event_kind integer,source text,finding_id bigint,name text
        )
    ), by_name as (
        select hour,domain_id,computer,event_kind,source,finding_id,name,min(server_id) as server_id,
               count(*) as attempts,min(at) as first_at,max(at) as last_at
        from rows group by hour,domain_id,computer,event_kind,source,finding_id,name
    ), buckets as materialized (
        select hour,domain_id,min(server_id) as server_id,computer,event_kind,source,finding_id,
               sum(attempts) as attempts,min(first_at) as first_at,max(last_at) as last_at,
               jsonb_agg(jsonb_build_object('name',name,'count',attempts)) filter(where name is not null) as samples
        from by_name group by hour,domain_id,computer,event_kind,source,finding_id
    )
    insert into public.failed_logon_counts as c(hour,domain_id,server_id,computer,event_kind,source,finding_id,attempts,first_at,last_at,samples)
    select hour,domain_id,server_id,computer,event_kind,source,finding_id,attempts,first_at,last_at,
           public.failed_logon_samples535('[]',samples)
    from buckets order by hour,domain_id,computer,event_kind,source,finding_id
    on conflict(hour,domain_id,computer,event_kind,source,finding_id) do update set attempts=c.attempts+excluded.attempts,
        first_at=least(c.first_at,excluded.first_at),last_at=greatest(c.last_at,excluded.last_at),
        samples=public.failed_logon_samples535(c.samples,(select b.samples from buckets b
            where (b.hour,b.domain_id,b.computer,b.event_kind,b.source,b.finding_id)
                =(excluded.hour,excluded.domain_id,excluded.computer,excluded.event_kind,excluded.source,excluded.finding_id)));

    -- Step 7: Update spray finding names, campaigns and cached deltas only when
    -- at least one row matched an active spray finding.
    if has_spray_finding then
        with written as (
            insert into public.spray_finding_names as n(day,finding_id,scope_key,entity_key,episode_key,name_key,display_name,attempts,first_at,last_at)
            select r.day,r.finding_id,r.scope_key,r.entity_key,r.episode_key,r.name_key,min(r.name),count(*),min(r.time_created_utc),max(r.time_created_utc)
            from jsonb_to_recordset(newly_counted) r(
                day date,finding_id bigint,scope_key text,entity_key text,episode_key text,
                name_key text,name text,time_created_utc timestamptz
            )
            where r.finding_id>0 group by r.day,r.finding_id,r.scope_key,r.entity_key,r.episode_key,r.name_key order by 1,2,3,4,5,6
            on conflict on constraint spray_finding_names_pkey do update set attempts=n.attempts+excluded.attempts,
                first_at=least(n.first_at,excluded.first_at),last_at=greatest(n.last_at,excluded.last_at)
            returning with (old as previous,new as stored)
                stored.finding_id,stored.name_key,stored.display_name as label,
                stored.attempts-coalesce(previous.attempts,0) as attempts,stored.last_at
        ), by_finding as (
            select finding_id,jsonb_agg(to_jsonb(w)-'finding_id') as names from written w group by finding_id
        )
        select coalesce(jsonb_object_agg(finding_id,names),'{}'::jsonb) into spray_deltas from by_finding;

        with affected as (
            select r.finding_id,max(r.time_created_utc) as last_at
            from jsonb_to_recordset(newly_counted) r(finding_id bigint,time_created_utc timestamptz)
            where r.finding_id>0 group by r.finding_id
        )
        update public.problem_campaigns444 c set last_failure=greatest(c.last_failure,a.last_at)
        from affected a where c.finding_id=a.finding_id;

        update public.findings f set password_threshold_facts418=public.apply_spray_campaign_delta565(f.id,d.value)
        from jsonb_each(spray_deltas) d where f.id=d.key::bigint;
    end if;

    return next;
end $$;

create or replace function public.partition_failed_logons535(p_rows jsonb)
returns table(full_rows jsonb,counted bigint)
language sql set search_path=pg_catalog,pg_temp as $$
    select b.full_rows,b.counted from public.partition_failed_logons_batch570(p_rows,null) b
$$;

create or replace function public.write_short_events349(p_rows jsonb)
returns table(groups bigint,summaries bigint,attested bigint)
language plpgsql security definer set search_path=pg_catalog,pg_temp set lock_timeout='5s' set plan_cache_mode='force_generic_plan' as $$
declare
    has_failed_logons boolean;
    attested_map jsonb:='{}'::jsonb;
    split record;
    full_rows jsonb;
    full_ordinals bigint[];
    counted_rows bigint:=0;
    batch_secret bytea;
    daily_count bigint:=0;
    summary_count bigint:=0;
    inserted_attested bigint:=0;
    replay_attested bigint:=0;
    missing_rows jsonb;
    missing_first timestamptz;
    missing_last timestamptz;
begin
    if p_rows is null or jsonb_typeof(p_rows)<>'array' or jsonb_array_length(p_rows)=0 then
        return query select 0::bigint,0::bigint,0::bigint;
        return;
    end if;

    -- Never allow a caller to inject internal proof markers.
    if exists(select 1 from jsonb_array_elements(p_rows) j where jsonb_typeof(j->'method')='object' and (j->'method') ? '$batch_proof570') then
        select coalesce(jsonb_agg(
            case when jsonb_typeof(j.value->'method')='object' and (j.value->'method') ? '$batch_proof570'
                 then jsonb_set(j.value,'{method}',(j.value->'method')-'$batch_proof570')
                 else j.value end order by j.ordinal),'[]'::jsonb)
        into p_rows
        from jsonb_array_elements(p_rows) with ordinality j(value,ordinal);
    end if;

    perform public.create_event_storage_partitions(d,d) from (
        select distinct ((value->>'time_created_utc')::timestamptz at time zone 'UTC')::date as d
        from jsonb_array_elements(p_rows)
    ) days order by d;

    has_failed_logons:=exists(select 1 from jsonb_array_elements(p_rows) j where j ? '$failed_logon_count');
    if has_failed_logons then
        perform public.create_failed_logon_partitions535(d) from (
            select distinct ((value->>'time_created_utc')::timestamptz at time zone 'UTC')::date as d
            from jsonb_array_elements(p_rows) where value ? '$failed_logon_count'
        ) days order by d;
    end if;

    lock table only public.event_hot in row exclusive mode;

    if has_failed_logons then
        -- Hold per-server counting locks before batch attestation so concurrent
        -- compaction cannot delete representations mid-snapshot.
        perform pg_advisory_xact_lock(hashtextextended('failed-logon-counts:'||s.server_id,0))
        from (
            select distinct value->'method'->>'$server_id' as server_id
            from jsonb_array_elements(p_rows)
            where value ? '$failed_logon_count'
            order by 1
        ) s;
    end if;

    attested_map:=public.attest_short_event_batch570(p_rows);

    if has_failed_logons then
        select * into strict split from public.partition_failed_logons_batch570(p_rows,attested_map);
        full_rows:=split.full_rows;
        full_ordinals:=split.full_ordinals;
        counted_rows:=split.counted;
        if jsonb_array_length(full_rows)=0 then
            return query select 0::bigint,0::bigint,counted_rows;
            return;
        end if;
    else
        full_rows:=p_rows;
        full_ordinals:=null;
        counted_rows:=0;
    end if;

    perform public.verify_short_event_retirement524(full_rows,false);

    if attested_map<>'{}'::jsonb then
        batch_secret:=sha256(convert_to(gen_random_uuid()::text||':'||gen_random_uuid()::text,'UTF8'));
        insert into public.short_event_batch_proof570(backend_pid,xid,secret)
        values(pg_backend_pid(),pg_current_xact_id(),batch_secret)
        on conflict(backend_pid) do update set xid=excluded.xid,secret=excluded.secret;

        if exists(
            select 1 from jsonb_array_elements(full_rows) j
            where (j->>'event_kind')::integer in (4697,4698,7045)
        ) then
            insert into public.dc_catalog_event_origins401(event_id,source_sha256,module_id)
            select distinct on (r.event_id)
                   r.event_id,
                   decode(proof.item->>'source_sha256','hex'),
                   proof.item->>'module_id'
            from jsonb_array_elements(full_rows) with ordinality j(value,pos)
            cross join lateral (
                select (j.value->>'event_id')::bigint as event_id,
                       (j.value->>'time_created_utc')::timestamptz as time_created_utc,
                       (j.value->>'event_kind')::integer as event_kind
            ) r
            cross join lateral (
                select attested_map->((case when full_ordinals is null then j.pos else full_ordinals[j.pos] end)::text) as item
            ) proof
            where r.event_kind in (4697,4698,7045)
              and proof.item is not null
              and not exists(
                  select 1 from public.event_hot prior
                  where prior.event_id=r.event_id and prior.time_created_utc=r.time_created_utc
                    and prior.source_sha256 is not null
              )
              and not exists(
                  select 1 from public.event_cold_facts prior
                  where prior.event_id=r.event_id and prior.time_created_utc=r.time_created_utc
                    and prior.source_sha256 is not null
              )
            order by r.event_id,j.pos
            on conflict(event_id) do nothing;
        end if;
    end if;

    with incoming as materialized (
        select r.*,
               j.value->>'layer' as layer,
               j.value as raw_value,
               case when batch_secret is not null and proof.item is not null then
                   r.method||jsonb_build_object('$batch_proof570',proof.item||jsonb_build_object(
                       'mac',encode(sha256(batch_secret||convert_to(jsonb_build_array(
                           r.event_id,r.time_created_utc,r.event_kind,r.domain_id,
                           r.method-'$origin'-'$packet_id'-'$packet_ordinal'-'$batch_proof570',
                           proof.item->'origin',proof.item->>'source_sha256',(proof.item->>'event_record_id')::bigint
                       )::text,'UTF8')),'hex')
                   ))
               else r.method end as method_with_proof
        from jsonb_array_elements(full_rows) with ordinality j(value,pos)
        cross join lateral jsonb_populate_record(null::public.event_hot,j.value) r
        cross join lateral (
            select attested_map->((case when full_ordinals is null then j.pos else full_ordinals[j.pos] end)::text) as item
        ) proof
    ), inserted as (
        insert into public.event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
        select event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method_with_proof,outcome,fields
        from incoming order by time_created_utc,event_id
        on conflict(time_created_utc,event_id) do nothing returning *
    ), facts as (
        insert into public.event_cold_facts
        select h.* from inserted h join incoming i using(time_created_utc,event_id) where i.layer='fact'
        on conflict(time_created_utc,event_id) do nothing returning event_id
    ), daily as materialized (
        select (h.time_created_utc at time zone 'UTC')::date as day,
               h.event_kind,h.domain_id,h.actor,h.target,h.source,h.computer,h.method,h.outcome,
               count(*) as event_count,min(h.time_created_utc) as first_seen_utc,max(h.time_created_utc) as last_seen_utc
        from inserted h join incoming i using(time_created_utc,event_id) where i.layer='summary'
        group by (h.time_created_utc at time zone 'UTC')::date,
                 h.event_kind,h.domain_id,h.actor,h.target,h.source,h.computer,h.method,h.outcome
    ), summaries as (
        insert into public.event_cold_daily as current(day,grouping_key,event_kind,domain_id,actor,target,source,computer,method,outcome,event_count,first_seen_utc,last_seen_utc)
        select day,sha256(convert_to(jsonb_build_array(event_kind,domain_id,actor,target,source,computer,method,outcome)::text,'UTF8')),
               event_kind,domain_id,actor,target,source,computer,method,outcome,event_count,first_seen_utc,last_seen_utc
        from daily order by 1,2
        on conflict(day,grouping_key) do update set event_count=current.event_count+excluded.event_count,
            first_seen_utc=least(current.first_seen_utc,excluded.first_seen_utc),
            last_seen_utc=greatest(current.last_seen_utc,excluded.last_seen_utc)
        where (current.event_kind,current.domain_id,current.actor,current.target,current.source,current.computer,current.method,current.outcome)
            is not distinct from (excluded.event_kind,excluded.domain_id,excluded.actor,excluded.target,excluded.source,excluded.computer,excluded.method,excluded.outcome)
        returning day
    ), publications as (
        insert into public.short_event_retirement524(generation,event_ids)
        select g.generation,range_agg(int8range(h.event_id,nullif(h.event_id,9223372036854775807)+1,'[)'))
        from inserted h
        left join public.short_event_generation524 g on g.day=(h.time_created_utc at time zone 'UTC')::date and not g.retired
        group by g.generation,h.event_id>>12
    ), missing as materialized (
        select i.time_created_utc,
               case when i.method_with_proof is not null
                    then jsonb_set(i.raw_value,'{method}',i.method_with_proof)
                    else i.raw_value end as row_doc
        from incoming i
        where not exists(select 1 from inserted h where h.time_created_utc=i.time_created_utc and h.event_id=i.event_id)
    )
    select (select count(*) from daily),
           (select count(*) from summaries),
           (select count(*) from incoming i where exists(
               select 1 from inserted h where h.time_created_utc=i.time_created_utc and h.event_id=i.event_id and h.source_sha256 is not null)),
           (select jsonb_agg(m.row_doc) from missing m),
           (select min(m.time_created_utc) from missing m),
           (select max(m.time_created_utc) from missing m)
    into daily_count,summary_count,inserted_attested,missing_rows,missing_first,missing_last;

    if missing_rows is not null then
        perform public.replay_short_events570(missing_rows,missing_first,missing_last);
        select count(*) into replay_attested
        from public.existing_hot_events570(missing_rows,missing_first,missing_last) e
        where e.attested;
    end if;

    if batch_secret is not null then
        delete from public.short_event_batch_proof570 where backend_pid=pg_backend_pid();
    end if;

    return query select daily_count,summary_count,counted_rows+inserted_attested+coalesce(replay_attested,0);
end $$;
revoke all on function public.write_short_events349(jsonb) from public;
grant execute on function public.write_short_events349(jsonb) to adlog_user,adlog_storage_worker;

-- Replace the per-row guard trigger on event_source_representations_v2 with
-- set-based statement triggers enforcing the exact same conflict invariant.
-- Keep guard_failed_logon_representation555() defined for capability checks
-- and clean rollback.
create function public.guard_failed_logon_representation_stmt570()
returns trigger language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    if exists(
        select 1
        from new_rows r
        join public.storage_v2_event_identity_allocations a on a.id=r.event_id
        where a.failed_logon_alias_sha555 is not null
          and (a.normalized_hash is distinct from r.normalized_hash
               or a.failed_logon_alias_sha555 is distinct from
                   sha256(convert_to((r.representation-'computer_name'-'connect_address')::text,'UTF8')))
    ) then
        raise exception 'failed_logon_representation_conflict' using errcode='23514';
    end if;
    return null;
end $$;
drop trigger guard_failed_logon_representation555 on public.event_source_representations_v2;
create trigger guard_failed_logon_representation_ins570
    after insert on public.event_source_representations_v2
    referencing new table as new_rows
    for each statement execute function public.guard_failed_logon_representation_stmt570();
create trigger guard_failed_logon_representation_upd570
    after update on public.event_source_representations_v2
    referencing new table as new_rows
    for each statement execute function public.guard_failed_logon_representation_stmt570();

-- Fast partition OID resolver for event_hot rows: resolves standard daily
-- event_hot_dYYYYMMDD partitions via O(1) regclass lookup, falling back to
-- pg_inherits bound inspection only for non-standard partition names.
create function public.event_hot_partition_oid570(p_time timestamptz)
returns oid language plpgsql stable set search_path=pg_catalog,pg_temp as $$
declare
    direct oid;
    matched oid;
begin
    select i.inhrelid into direct
    from pg_inherits i
    where i.inhparent='public.event_hot'::regclass
      and i.inhrelid=to_regclass('public.event_hot_d'||to_char((p_time at time zone 'UTC')::date,'YYYYMMDD'));
    if direct is not null then return direct; end if;

    select c.oid into matched
    from pg_inherits i
    join pg_class c on c.oid=i.inhrelid
    cross join lateral (
        select regexp_match(pg_get_expr(c.relpartbound,c.oid),
            $bound$^FOR VALUES FROM \((?:'([^']+)'|MINVALUE)\) TO \((?:'([^']+)'|MAXVALUE)\)\Z$bound$) as bounds
    ) b
    where i.inhparent='public.event_hot'::regclass and b.bounds is not null
      and p_time>=coalesce(b.bounds[1]::timestamptz,'-infinity'::timestamptz)
      and p_time<coalesce(b.bounds[2]::timestamptz,'infinity'::timestamptz)
    limit 1;
    return matched;
end $$;

-- Replace per-row catalog_detection_hot451 trigger on event_hot with set-based
-- statement triggers. Resolves leaf partition OIDs once per distinct UTC day
-- (O(1) regclass lookup) and skips pending queue work when no checkpoint exists.
-- Preserves 451/455/460 checkpoint locking and event-kind rules.
create function public.catalog_detection_hot_stmt570()
returns trigger language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare
    scopes jsonb[];
begin
    if tg_op='INSERT' then
        if not exists(
            select 1 from new_rows n
            where n.source_sha256 is not null and n.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
        ) then
            return null;
        end if;
        with days as materialized (
            select distinct (n.time_created_utc at time zone 'UTC')::date as d,
                   min(n.time_created_utc) as sample_time
            from new_rows n
            where n.source_sha256 is not null and n.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
            group by 1
        ), day_parts as materialized (
            select d.d,public.event_hot_partition_oid570(d.sample_time) as partition_oid from days d
        ), distinct_sources as (
            select distinct dp.partition_oid,n.method->'$origin' as origin,
                   coalesce(n.method->'$channel','null'::jsonb) as channel
            from new_rows n
            join day_parts dp on dp.d=(n.time_created_utc at time zone 'UTC')::date
            where n.source_sha256 is not null and n.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
              and dp.partition_oid is not null
        )
        insert into public.detection_source_catalog451(partition_oid,origin,channel)
        select d.partition_oid,d.origin,d.channel from distinct_sources d
        where not exists(
            select 1 from public.detection_source_catalog451 c
            where c.partition_oid=d.partition_oid and c.origin=d.origin and c.channel=d.channel
        )
        on conflict do nothing;

        select array_agg(s.scope order by s.scope) into scopes
        from (
            select distinct (n.method->'$origin')-'agent_id'-'log_source_id' as scope
            from new_rows n
            where n.source_sha256 is not null and n.event_id>0
              and n.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
        ) s;
        if scopes is null then return null; end if;

        perform pg_advisory_xact_lock_shared(hashtextextended('sli.account.checkpoint.451:decoy:'||sc::text,0)),
                pg_advisory_xact_lock_shared(hashtextextended('sli.account.checkpoint.451:watch:'||sc::text,0))
        from unnest(scopes) sc;

        if not exists(select 1 from public.account_detection_checkpoints451 c where c.scope=any(scopes)) then
            return null;
        end if;

        with days as materialized (
            select distinct (n.time_created_utc at time zone 'UTC')::date as d,
                   min(n.time_created_utc) as sample_time
            from new_rows n
            where n.source_sha256 is not null and n.event_id>0
              and n.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
            group by 1
        ), day_parts as materialized (
            select d.d,public.event_hot_partition_oid570(d.sample_time) as partition_oid from days d
        )
        insert into public.account_detection_pending451
        select c.id,u.normalized_id,dp.partition_oid,n.time_created_utc,n.event_id,
               n.method#>>'{$origin,agent_id}',coalesce(n.method->'$channel','null'::jsonb)
        from new_rows n
        join day_parts dp on dp.d=(n.time_created_utc at time zone 'UTC')::date
        join public.account_detection_checkpoints451 c
          on c.scope=(n.method->'$origin')-'agent_id'-'log_source_id'
        cross join lateral (
            select md5('sli.short-event.1:'||n.event_id::text||':'||encode(n.source_sha256,'hex'))::uuid as normalized_id
        ) u
        where n.source_sha256 is not null and n.event_id>0
          and n.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
          and dp.partition_oid is not null
          and (c.all_event_kinds or public.account_detection_event_kind455(c.family,n.event_kind))
          and case c.family
              when 'decoy' then not exists(
                  select 1 from public.semantic_account_decoy_checks x
                  where x.checkpoint_key=c.checkpoint_key and x.normalized_event_id=u.normalized_id)
              else not exists(
                  select 1 from public.semantic_account_watch_checks x
                  where x.checkpoint_key=c.checkpoint_key and x.normalized_event_id=u.normalized_id)
              end
        on conflict do nothing;
        return null;
    end if;

    if tg_op='DELETE' then
        if not exists(
            select 1 from old_rows o
            where o.source_sha256 is not null and o.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
        ) then
            return null;
        end if;
        with days as materialized (
            select distinct (o.time_created_utc at time zone 'UTC')::date as d,
                   min(o.time_created_utc) as sample_time
            from old_rows o
            where o.source_sha256 is not null and o.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
            group by 1
        ), day_parts as materialized (
            select d.d,public.event_hot_partition_oid570(d.sample_time) as partition_oid from days d
        ), removed as (
            select dp.partition_oid,
                   md5('sli.short-event.1:'||o.event_id::text||':'||encode(o.source_sha256,'hex'))::uuid as normalized_id
            from old_rows o
            join day_parts dp on dp.d=(o.time_created_utc at time zone 'UTC')::date
            where o.source_sha256 is not null and o.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
              and dp.partition_oid is not null
        )
        delete from public.account_detection_pending451 q
        using removed r
        where q.partition_oid=r.partition_oid and q.normalized_id=r.normalized_id;
        return null;
    end if;

    -- UPDATE: delete stale pending entries and enqueue newly attested/changed ones.
    if not exists(
        select 1 from old_rows o where o.source_sha256 is not null and o.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
    ) and not exists(
        select 1 from new_rows n where n.source_sha256 is not null and n.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
    ) then
        return null;
    end if;

    with old_days as materialized (
        select distinct (o.time_created_utc at time zone 'UTC')::date as d,
               min(o.time_created_utc) as sample_time
        from old_rows o
        where o.source_sha256 is not null and o.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
        group by 1
    ), old_parts as materialized (
        select d.d,public.event_hot_partition_oid570(d.sample_time) as partition_oid from old_days d
    ), old_ad as materialized (
        select dp.partition_oid,o.time_created_utc,o.event_id,o.source_sha256,
               o.method->'$origin' as origin,coalesce(o.method->'$channel','null'::jsonb) as channel
        from old_rows o
        join old_parts dp on dp.d=(o.time_created_utc at time zone 'UTC')::date
        where o.source_sha256 is not null and o.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
          and dp.partition_oid is not null
    ), removed as (
        select o.partition_oid,
               md5('sli.short-event.1:'||o.event_id::text||':'||encode(o.source_sha256,'hex'))::uuid as normalized_id
        from old_ad o
        where not exists(
            select 1 from new_rows n
            where n.time_created_utc=o.time_created_utc and n.event_id=o.event_id
              and n.source_sha256 is not distinct from o.source_sha256
              and (n.method->'$origin') is not distinct from o.origin
              and coalesce(n.method->'$channel','null'::jsonb)=o.channel
        )
    )
    delete from public.account_detection_pending451 q
    using removed r
    where q.partition_oid=r.partition_oid and q.normalized_id=r.normalized_id;

    select array_agg(s.scope order by s.scope) into scopes
    from (
        select distinct (n.method->'$origin')-'agent_id'-'log_source_id' as scope
        from new_rows n
        where n.source_sha256 is not null and n.event_id>0
          and n.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
          and not exists(
              select 1 from old_rows o
              where o.time_created_utc=n.time_created_utc and o.event_id=n.event_id
                and o.source_sha256 is not distinct from n.source_sha256
                and (o.method->'$origin') is not distinct from (n.method->'$origin')
                and coalesce(o.method->'$channel','null'::jsonb)=coalesce(n.method->'$channel','null'::jsonb)
          )
    ) s;

    if scopes is not null then
        perform pg_advisory_xact_lock_shared(hashtextextended('sli.account.checkpoint.451:decoy:'||sc::text,0)),
                pg_advisory_xact_lock_shared(hashtextextended('sli.account.checkpoint.451:watch:'||sc::text,0))
        from unnest(scopes) sc;
    end if;

    with new_days as materialized (
        select distinct (n.time_created_utc at time zone 'UTC')::date as d,
               min(n.time_created_utc) as sample_time
        from new_rows n
        where n.source_sha256 is not null and n.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
        group by 1
    ), new_parts as materialized (
        select d.d,public.event_hot_partition_oid570(d.sample_time) as partition_oid from new_days d
    ), changed_new as materialized (
        select dp.partition_oid,n.time_created_utc,n.event_id,n.event_kind,n.source_sha256,
               n.method->'$origin' as origin,coalesce(n.method->'$channel','null'::jsonb) as channel
        from new_rows n
        join new_parts dp on dp.d=(n.time_created_utc at time zone 'UTC')::date
        where n.source_sha256 is not null and n.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
          and dp.partition_oid is not null
          and not exists(
              select 1 from old_rows o
              where o.time_created_utc=n.time_created_utc and o.event_id=n.event_id
                and o.source_sha256 is not distinct from n.source_sha256
                and (o.method->'$origin') is not distinct from (n.method->'$origin')
                and coalesce(o.method->'$channel','null'::jsonb)=coalesce(n.method->'$channel','null'::jsonb)
          )
    ), cataloged as (
        insert into public.detection_source_catalog451(partition_oid,origin,channel)
        select distinct d.partition_oid,d.origin,d.channel from changed_new d
        where not exists(
            select 1 from public.detection_source_catalog451 c
            where c.partition_oid=d.partition_oid and c.origin=d.origin and c.channel=d.channel
        )
        on conflict do nothing
    )
    insert into public.account_detection_pending451
    select c.id,u.normalized_id,n.partition_oid,n.time_created_utc,n.event_id,
           n.origin->>'agent_id',n.channel
    from changed_new n
    join public.account_detection_checkpoints451 c
      on c.scope=n.origin-'agent_id'-'log_source_id'
    cross join lateral (
        select md5('sli.short-event.1:'||n.event_id::text||':'||encode(n.source_sha256,'hex'))::uuid as normalized_id
    ) u
    where n.event_id>0
      and (c.all_event_kinds or public.account_detection_event_kind455(c.family,n.event_kind))
      and case c.family
          when 'decoy' then not exists(
              select 1 from public.semantic_account_decoy_checks x
              where x.checkpoint_key=c.checkpoint_key and x.normalized_event_id=u.normalized_id)
          else not exists(
              select 1 from public.semantic_account_watch_checks x
              where x.checkpoint_key=c.checkpoint_key and x.normalized_event_id=u.normalized_id)
          end
    on conflict do nothing;
    return null;
end $$;

drop trigger catalog_detection_hot451 on public.event_hot;
create trigger catalog_detection_hot_ins570
    after insert on public.event_hot
    referencing new table as new_rows
    for each statement execute function public.catalog_detection_hot_stmt570();
create trigger catalog_detection_hot_upd570
    after update on public.event_hot
    referencing old table as old_rows new table as new_rows
    for each statement execute function public.catalog_detection_hot_stmt570();
create trigger catalog_detection_hot_del570
    after delete on public.event_hot
    referencing old table as old_rows
    for each statement execute function public.catalog_detection_hot_stmt570();

-- Replace per-row sigma_enqueue433 trigger with set-based statement triggers.
-- Checks plugin activation once per statement instead of once per row.
create function public.sigma_enqueue_stmt570()
returns trigger language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare process_enabled boolean;
begin
    if not exists(
        select 1 from public.plugin_installations_v1
        where plugin_id='sli.sigma' and package_lifecycle='registered'
          and desired_activation='enabled_manual' and component_runtime='running'
    ) then
        return null;
    end if;
    process_enabled:=exists(
        select 1 from public.sigma_live_rules433
        where enabled and rule_id in (
            'ffa6861c-4461-4f59-8a41-578c39f3f23e',
            '89ca78fd-b37c-4310-b3d3-81a023f83936'
        )
    );
    if tg_op='INSERT' then
        insert into public.sigma_live_inbox433(event_id,occurred_at)
        select n.event_id,n.time_created_utc
        from new_rows n
        where n.source_sha256 is not null
          and n.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
          and ((n.event_kind in (1102,4624,4698,4720,4732,4781) and n.method->>'$channel'='Security')
            or (n.event_kind=7045 and n.method->>'$channel'='System')
            or (n.event_kind=4104 and n.method->>'$channel'='Microsoft-Windows-PowerShell/Operational')
            or (process_enabled and n.event_kind=4688 and n.method->>'$channel'='Security'))
        on conflict do nothing;
    else
        insert into public.sigma_live_inbox433(event_id,occurred_at)
        select n.event_id,n.time_created_utc
        from new_rows n
        where n.source_sha256 is not null
          and n.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
          and not exists(
              select 1 from old_rows o
              where o.time_created_utc=n.time_created_utc and o.event_id=n.event_id
                and o.source_sha256 is not distinct from n.source_sha256
          )
          and ((n.event_kind in (1102,4624,4698,4720,4732,4781) and n.method->>'$channel'='Security')
            or (n.event_kind=7045 and n.method->>'$channel'='System')
            or (n.event_kind=4104 and n.method->>'$channel'='Microsoft-Windows-PowerShell/Operational')
            or (process_enabled and n.event_kind=4688 and n.method->>'$channel'='Security'))
        on conflict do nothing;
    end if;
    return null;
end $$;

drop trigger sigma_enqueue433 on public.event_hot;
create trigger sigma_enqueue_ins570
    after insert on public.event_hot
    referencing new table as new_rows
    for each statement execute function public.sigma_enqueue_stmt570();
create trigger sigma_enqueue_upd570
    after update on public.event_hot
    referencing old table as old_rows new table as new_rows
    for each statement execute function public.sigma_enqueue_stmt570();

revoke all on function
    public.attest_short_event_batch570(jsonb),
    public.existing_hot_events570(jsonb,timestamptz,timestamptz),
    public.replay_short_events570(jsonb,timestamptz,timestamptz),
    public.partition_failed_logons_batch570(jsonb,jsonb),
    public.guard_failed_logon_representation_stmt570(),
    public.event_hot_partition_oid570(timestamptz),
    public.catalog_detection_hot_stmt570(),
    public.sigma_enqueue_stmt570()
    from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

insert into public.schema_migrations(version,name) values(570,'short_event_batch_admission');
reset role;
commit;
