begin;
-- Native upgrades enter as storage owner. The immutable triggers belong to the installer.
reset role;
select pg_advisory_xact_lock(hashtext('sli_ad_snapshot_expiry729'));
select pg_advisory_xact_lock(hashtext('sli_ad_snapshot_change_history_v1'));
do $$
declare f record; r record;
begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=720 and name='file_outside_hours')
       or exists(select 1 from public.schema_migrations where version>=729)
       or not exists(select 1 from pg_roles where rolname='adlog_storage_lifecycle_guard' and not rolcanlogin and not rolsuper)
       or has_schema_privilege('adlog_storage_lifecycle_guard','public','CREATE') then
        raise exception 'ad_snapshot_expiry729_preflight';
    end if;
    for f in select p.*, v.expected from (values
        ('public.ad_snapshot_manifest_reject_mutation()','postgres'),
        ('public.ad_snapshot_projection_output_reject_mutation()','postgres'),
        ('public.expire_ad_snapshot_change_partitions(timestamptz)','adlog_storage_owner'),
        ('public.expire_short_storage_partitions342(timestamptz,timestamptz,timestamptz)','adlog_storage_owner'),
        ('public.expire_storage_lifecycle_confirmations_v319(timestamptz)','adlog_storage_lifecycle_guard')
    ) v(signature,expected) join pg_proc p on p.oid=v.signature::regprocedure loop
        if pg_get_userbyid(f.proowner)<>f.expected or not pg_has_role(current_user,f.proowner,'USAGE')
           or (f.expected='postgres' and (f.prosecdef or f.proconfig is distinct from array['search_path=pg_catalog']))
           or (f.expected<>'postgres' and (not f.prosecdef or not has_function_privilege('adlog_storage_lifecycle_delete',f.oid,'EXECUTE'))) then
            raise exception 'ad_snapshot_expiry729_function_rights %',f.proname;
        end if;
    end loop;
    for r in select c.oid,c.relowner,c.relname from pg_class c where c.oid in (
        'public.ad_snapshot_manifests'::regclass,'public.ad_snapshot_manifest_sources'::regclass,
        'public.ad_snapshot_projection_outputs'::regclass,'public.ad_snapshot_projection_receipts'::regclass,
        'public.sli_agent_snapshot_cycles'::regclass,'public.sli_agent_snapshot_chunks'::regclass,
        'public.users_report_v2_snapshots'::regclass,'public.computers_v6_source_snapshots'::regclass,
        'public.ad_snapshot_history_confirmations'::regclass,'public.ad_snapshot_change_history'::regclass,
        'public.domains'::regclass,'public.ad_context_runs'::regclass,'public.what_where_when_observations'::regclass,
        'public.what_where_when_projection_state'::regclass,'public.storage_lifecycle_setting_v319'::regclass)
    loop
        if not pg_has_role(current_user,r.relowner,'USAGE') then raise exception 'ad_snapshot_expiry729_grant_rights %',r.relname; end if;
        if r.relname in ('ad_snapshot_manifests','ad_snapshot_manifest_sources','ad_snapshot_projection_outputs')
           and not exists(select from pg_trigger where tgrelid=r.oid and tgenabled='O' and tgtype=58 and tgfoid=
            case when r.relname='ad_snapshot_projection_outputs' then 'public.ad_snapshot_projection_output_reject_mutation()'::regprocedure
            else 'public.ad_snapshot_manifest_reject_mutation()'::regprocedure end) then
            raise exception 'ad_snapshot_expiry729_binding %',r.relname;
        end if;
    end loop;
end $$;

-- Indexes inherit the owners of the existing publication tables.
create index ad_snapshot_expiry_slot729 on public.ad_snapshot_manifests(slot_start_utc,manifest_id);
create index ad_snapshot_expiry_source729 on public.ad_snapshot_manifest_sources(family,source_id);
create index ad_snapshot_expiry_cycle729 on public.sli_agent_snapshot_cycles(manifest_id) where manifest_id is not null;

set local role adlog_storage_owner;
create table public.ad_snapshot_cursor729(
    singleton boolean primary key default true check(singleton),
    slot timestamptz not null default '-infinity',
    id uuid not null default '00000000-0000-0000-0000-000000000000'
);
insert into public.ad_snapshot_cursor729 default values;
revoke all on public.ad_snapshot_cursor729 from public,adlog_user,adlog_context_worker,adlog_storage_lifecycle_worker;
grant select,update(slot,id) on public.ad_snapshot_cursor729 to adlog_storage_lifecycle_delete;

-- Record only privileges introduced here, so rollback preserves local grants.
create table public.ad_snapshot_grants729(rel regclass, privilege text, col name);
revoke all on public.ad_snapshot_grants729 from public,adlog_user,adlog_context_worker,adlog_storage_lifecycle_worker,adlog_storage_lifecycle_delete;
reset role;
do $$
declare r record; guard constant name:='adlog_storage_lifecycle_guard';
begin
    for r in select ('public.'||n)::regclass as rel,k,d from (values
        ('ad_snapshot_manifests','manifest_id',true),('ad_snapshot_manifest_sources','manifest_id',true),
        ('ad_snapshot_projection_receipts','manifest_id',true),('ad_snapshot_projection_outputs','manifest_id',true),
        ('sli_agent_snapshot_chunks','packet_id',true),('sli_agent_snapshot_cycles','cycle_id',true),
        ('users_report_v2_snapshots','snapshot_id',true),('computers_v6_source_snapshots','source_snapshot_id',true),
        ('ad_snapshot_history_confirmations','manifest_id',false),('ad_snapshot_change_history','manifest_id',false),
        ('ad_context_runs','run_id',false),('domains','id',false),
        ('what_where_when_observations',null,false),('what_where_when_projection_state',null,false),
        ('storage_lifecycle_setting_v319',null,false)
    ) v(n,k,d) loop
        if not has_table_privilege(guard,r.rel,'SELECT') then
            execute format('grant select on %s to %I',r.rel,guard);
            insert into public.ad_snapshot_grants729 values(r.rel,'SELECT',null);
        end if;
        if r.k is not null and not has_column_privilege(guard,r.rel,r.k,'UPDATE') then
            execute format('grant update(%I) on %s to %I',r.k,r.rel,guard);
            insert into public.ad_snapshot_grants729 values(r.rel,'UPDATE',r.k);
        end if;
        if r.d then
            if has_table_privilege('adlog_storage_lifecycle_delete',r.rel,'DELETE') then raise exception 'unexpected direct delete'; end if;
            if not has_table_privilege(guard,r.rel,'DELETE') then
                execute format('grant delete on %s to %I',r.rel,guard);
                insert into public.ad_snapshot_grants729 values(r.rel,'DELETE',null);
            end if;
        end if;
    end loop;
end $$;

set local role adlog_storage_owner;
-- Keep the direct predecessor of a surviving confirmation, even after its source
-- has gone. Do not recursively pin the entire chain.
create function public.ad_snapshot_needed729(p_id uuid,p_at timestamptz)
returns boolean language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    select p_at >= current_timestamp - interval '8760 hours'
        or exists(select from public.ad_snapshot_manifests m where m.manifest_id=p_id)
        or exists(select from public.sli_agent_snapshot_cycles c where c.cycle_id=p_id)
        or exists(select from public.ad_snapshot_history_confirmations h
            where h.previous_manifest_id=p_id and (
                exists(select from public.ad_snapshot_manifests m where m.manifest_id=h.manifest_id)
                or exists(select from public.sli_agent_snapshot_cycles c where c.cycle_id=h.manifest_id)))
$$;

create function public.ad_snapshot_month729(p_name text)
returns boolean language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    with bounds as (select to_date(right(p_name,6),'YYYYMM')::timestamp as lo)
    select exists(select from bounds b join public.ad_snapshot_history_confirmations h
        on h.observed_at>=b.lo at time zone 'UTC' and h.observed_at<(b.lo+interval '1 month') at time zone 'UTC'
        where public.ad_snapshot_needed729(h.manifest_id,h.observed_at)
           or exists(select from public.ad_snapshot_manifests m where m.manifest_id=h.previous_manifest_id)
           or exists(select from public.sli_agent_snapshot_cycles c where c.cycle_id=h.previous_manifest_id))
    or exists(select from bounds b join public.ad_snapshot_manifests m
        on m.slot_start_utc>=b.lo at time zone 'UTC' and m.slot_start_utc<(b.lo+interval '1 month') at time zone 'UTC')
    or exists(select from bounds b join public.ad_snapshot_change_history a
        on a.observed_at>=b.lo at time zone 'UTC' and a.observed_at<(b.lo+interval '1 month') at time zone 'UTC'
        where public.ad_snapshot_needed729(a.manifest_id,a.observed_at))
$$;

-- Compact, code-point sorted UTF-8 for the writer's JSON objects. If a JSON
-- number has lost its original representation the digest must fail closed.
create function public.ad_snapshot_json729(v jsonb) returns text
language plpgsql immutable strict set search_path=pg_catalog,pg_temp as $$
begin
    case jsonb_typeof(v)
    when 'object' then return (select '{'||coalesce(string_agg(to_json(k)::text||':'||public.ad_snapshot_json729(x),',' order by k collate "C"),'')||'}'
        from jsonb_each(v) a(k,x));
    when 'array' then return (select '['||coalesce(string_agg(public.ad_snapshot_json729(x),',' order by i),'')||']'
        from jsonb_array_elements(v) with ordinality a(x,i));
    else return v::text;
    end case;
end $$;
create function public.ad_snapshot_digest729(v text) returns text
language sql immutable strict set search_path=pg_catalog,pg_temp as $$
    select encode(sha256(convert_to(v,'UTF8')),'hex')
$$;
revoke all on function public.ad_snapshot_json729(jsonb), public.ad_snapshot_digest729(text) from public;
grant execute on function public.ad_snapshot_json729(jsonb), public.ad_snapshot_digest729(text) to adlog_storage_lifecycle_guard;

create function public.expire_ad_snapshot729(p_manifest uuid,p_cutoff timestamptz)
returns jsonb language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare
    sid text; configured text; m record; successor uuid; published_next uuid; unit record; src record; h record;
    cycle uuid; unit_cycle uuid; output_payload jsonb; source_key bigint; uid bigint; cid bigint; member_count int; receipt_count int; chunks int; affected int;
    bytes bigint:=0; proof_rows bigint:=0; n bigint; size_bytes bigint; header jsonb; prior_at timestamptz;
    failed boolean; history_count bigint; display_count bigint; rec record;
    empty_result constant jsonb:='{"deleted":{}}';
begin
    if not pg_has_role(session_user,'adlog_storage_lifecycle_delete','MEMBER') then
        raise exception 'ad_snapshot_expiry729_unauthorized' using errcode='42501';
    end if;
    select value into configured from public.storage_lifecycle_setting_v319;
    if found and configured is null then raise exception 'ad_snapshot_expiry729_policy' using errcode='22023'; end if;
    if p_manifest is null or p_cutoff is null or not isfinite(p_cutoff)
       or (configured is not null and (configured !~ '^[0-9]+$' or configured::integer not between 7 and 3650))
       or p_cutoff>current_timestamp-make_interval(hours=>24*greatest(365,coalesce(configured::integer,365))) then
        raise exception 'ad_snapshot_expiry729_cutoff' using errcode='22023';
    end if;
    select domain_sid into sid from public.ad_snapshot_manifests where manifest_id=p_manifest;
    if sid is null then return empty_result||jsonb_build_object('reason','missing'); end if;
    if not pg_try_advisory_xact_lock(hashtext('sli_agent_ad_snapshot'),hashtext(sid))
       or not pg_try_advisory_xact_lock(hashtext('sli_ad_snapshot_change_history_v1')) then
        return empty_result||jsonb_build_object('reason','busy');
    end if;
    select * into m from public.ad_snapshot_manifests
        where manifest_id=p_manifest and domain_sid=sid and slot_start_utc<p_cutoff for update nowait;
    if not found or m.assembled_at_utc>=p_cutoff then return empty_result||jsonb_build_object('reason','cutoff'); end if;
    perform 1 from public.domains d where d.id=m.domain_id and d.domain_sid=sid and lower(d.fqdn)=m.domain_dns for share nowait;
    if not found then return empty_result||jsonb_build_object('reason','domain'); end if;

    -- Published history anchors each pair even across gaps in live inventory.
    if exists(select from public.ad_snapshot_manifests x where x.domain_id=m.domain_id
              and x.slot_start_utc=m.slot_start_utc and x.manifest_id<>p_manifest) then
        return empty_result||jsonb_build_object('reason','ambiguous_slot');
    end if;
    select x.manifest_id into successor from public.ad_snapshot_manifests x
        where x.domain_id=m.domain_id and x.slot_start_utc>m.slot_start_utc
        order by x.slot_start_utc,x.manifest_id limit 1 for update nowait;
    if successor is null or not exists(select from public.ad_snapshot_manifests x
        join public.ad_snapshot_manifests y on y.manifest_id=successor
        where x.domain_id=m.domain_id and x.slot_start_utc>y.slot_start_utc
          and exists(select from public.sli_agent_snapshot_cycles c where c.manifest_id=x.manifest_id and c.publication_state='published')
          and exists(select from public.ad_snapshot_manifest_sources s where s.manifest_id=x.manifest_id and family='users_v2')
          and exists(select from public.ad_snapshot_manifest_sources s where s.manifest_id=x.manifest_id and family='computers_v6')) then
        return empty_result||jsonb_build_object('reason','newest_pair');
    end if;
    if exists(select from public.ad_snapshot_manifests x where x.manifest_id=successor
        and (x.slot_start_utc>=p_cutoff or x.assembled_at_utc>=p_cutoff)) then
        return empty_result||jsonb_build_object('reason','boundary');
    end if;
    if exists(select from public.sli_agent_snapshot_cycles c where c.domain_sid=sid
        and c.module_id='sli.ad-snapshot' and c.publication_state='pending' and c.slot_start_utc::timestamptz<=
            (select x.slot_start_utc from public.ad_snapshot_manifests x where x.manifest_id=successor)) then
        return empty_result||jsonb_build_object('reason','pending_publication');
    end if;
    -- A previous attempt can fail while later slots commit. In that case
    -- verify the archived neighbour too, never bridge the gap with a new pair.
    select a.manifest_id into published_next from public.ad_snapshot_history_confirmations a
        where a.previous_manifest_id=p_manifest limit 1;
    if exists(select from public.ad_snapshot_history_confirmations a where a.previous_manifest_id=p_manifest
        and (a.manifest_id<>published_next or a.domain_id<>m.domain_id or a.family not in ('users_v2','computers_v6'))) then
        return empty_result||jsonb_build_object('reason','ambiguous_history');
    end if;
    if published_next<>successor then
        if exists(select from public.ad_snapshot_manifests where manifest_id=published_next)
            or (select count(*) from public.ad_snapshot_history_confirmations a
                join public.ad_snapshot_history_confirmations prev on prev.manifest_id=p_manifest
                    and prev.family=a.family and prev.source_sha256=a.previous_sha256
                where a.manifest_id=published_next and a.previous_manifest_id=p_manifest
                  and a.observed_at>m.slot_start_utc and a.observed_at<
                    (select slot_start_utc from public.ad_snapshot_manifests where manifest_id=successor))<>2 then
            return empty_result||jsonb_build_object('reason','ambiguous_history');
        end if;
        perform 1 from public.ad_snapshot_history_confirmations where manifest_id=published_next for share nowait;
        perform 1 from public.ad_snapshot_change_history where manifest_id=published_next for share nowait;
    end if;

    -- AdPublicationPreparation accepts policy skips and partial data. SnapshotHistory.PublishManifest
    -- still writes both inventory batches for every adjacent pair, even with no display changes.
    for unit in select * from public.ad_snapshot_manifests x where x.manifest_id in (p_manifest,successor)
                order by x.slot_start_utc loop
        if unit.manifest_id=p_manifest and (exists(select from public.ad_snapshot_manifest_sources
            where manifest_id=p_manifest and family='gpo_v2') or exists(select from public.ad_snapshot_history_confirmations
            where manifest_id=p_manifest and family='gpo_v2')) then
            return empty_result||jsonb_build_object('reason','gpo');
        end if;
        if unit.domain_sid<>sid or unit.domain_dns<>m.domain_dns
           or unit.contract_version not in ('sli.ad-snapshot-manifest/2.0','sli.ad-snapshot-manifest/3.0')
           or exists(select from public.ad_snapshot_manifests x where x.domain_id=m.domain_id
               and x.slot_start_utc=unit.slot_start_utc and x.manifest_id<>unit.manifest_id) then
            return empty_result||jsonb_build_object('reason','manifest');
        end if;
        perform 1 from public.sli_agent_snapshot_cycles c where c.manifest_id=unit.manifest_id order by cycle_id limit 2 for update nowait;
        get diagnostics affected=row_count;
        if affected<>1 then return empty_result||jsonb_build_object('reason','cycle_binding'); end if;
        select c.cycle_id into strict unit_cycle from public.sli_agent_snapshot_cycles c
          where c.manifest_id=unit.manifest_id and c.module_id='sli.ad-snapshot' and c.transport_state='complete'
            and c.publication_state='published' and c.published_at is not null and (unit.manifest_id=successor or c.gpo_source_run_id is null)
            and c.domain_sid=sid and c.policy->>'domain_sid'=sid and c.policy->>'domain_dns'=m.domain_dns
            and c.slot_start_utc::timestamptz=unit.slot_start_utc;
        if unit.manifest_id=p_manifest then
            cycle:=unit_cycle;
            -- SnapshotChunkValidator limits decoded bytes per family. Neither base64 chunks,
            -- generated projections nor history rows have the same size as the input.
            select count(*),coalesce(sum(pg_column_size(q.payload)),0),bool_or(q.family='gpo_v2'
                or q.payload->>'contract' is distinct from 'sli.ad-snapshot.chunk.v1')
              into chunks,size_bytes,failed from (select family,payload from public.sli_agent_snapshot_chunks
                where cycle_id=cycle order by family,chunk_index for update nowait) q;
            if chunks=0 or failed or exists(select from public.sli_agent_snapshot_chunks k
                where k.cycle_id=cycle and not exists(select from public.ad_snapshot_manifest_sources s
                  where s.manifest_id=p_manifest and s.family=k.family)) then
                return empty_result||jsonb_build_object('reason','chunk_binding');
            end if;
            bytes:=bytes+size_bytes;
        end if;

        perform 1 from public.ad_snapshot_manifest_sources s where s.manifest_id=unit.manifest_id order by family for update nowait;
        get diagnostics affected=row_count;
        if unit.manifest_id=p_manifest then member_count:=affected; end if;
        if (select count(*) from public.ad_snapshot_manifest_sources s where s.manifest_id=unit.manifest_id
            and s.family in ('users_v2','computers_v6','ad_context_base'))<>3
           or exists(select from public.ad_snapshot_manifest_sources s where s.manifest_id=unit.manifest_id
              and (unit.manifest_id=p_manifest or s.family<>'gpo_v2') and (s.family not in ('users_v2','computers_v6','ad_context_base','ad_privileged_membership','ad_vpn_membership',
                  'ad_domain_posture','ad_domain_health','ad_gpo_governance')
                or s.observed_at_utc<>unit.assembled_at_utc
                or case when s.family='users_v2' then s.source_id::bigint::text<>s.source_id or s.source_id::bigint<0
                        else s.source_id::uuid::text<>s.source_id end
                or exists(select from public.ad_snapshot_manifest_sources other where other.family=s.family
                    and other.manifest_id<>unit.manifest_id and case when other.family='users_v2'
                        then case when pg_input_is_valid(other.source_id,'bigint')
                            then other.source_id::bigint=s.source_id::bigint else false end
                        else case when pg_input_is_valid(other.source_id,'uuid')
                            then other.source_id::uuid=s.source_id::uuid else false end end))) then
            return empty_result||jsonb_build_object('reason','source_binding');
        end if;
        perform 1 from public.ad_snapshot_projection_receipts where manifest_id=unit.manifest_id order by projection_key for update nowait;
        get diagnostics affected=row_count;
        if unit.manifest_id=p_manifest then receipt_count:=affected; end if;
        perform 1 from public.ad_snapshot_projection_outputs where manifest_id=unit.manifest_id order by projection_key for update nowait;
        get diagnostics affected=row_count;
        if unit.manifest_id=p_manifest and (affected<>3 or exists(select from public.ad_snapshot_projection_receipts r where r.manifest_id=unit.manifest_id
              and r.projection_key='ad.gpo.v2' and (r.status<>'pending' or r.attempt_count<>0 or r.lease_owner is not null
                  or r.lease_expires_at is not null or r.input_sha256 is not null or r.output_sha256 is not null
                  or r.output_identity is not null or r.last_error is not null))) then
            return empty_result||jsonb_build_object('reason','projection');
        end if;

        for src in select s.*,case s.family when 'users_v2' then 'ad.users.v2' when 'computers_v6' then 'ad.computers.v6'
                    when 'ad_context_base' then 'ad.state' end as projection
                   from public.ad_snapshot_manifest_sources s where s.manifest_id=unit.manifest_id and s.family<>'gpo_v2' order by s.family loop
            if src.projection is not null then
                select pg_column_size(o.payload_json),o.payload_json into size_bytes,output_payload from public.ad_snapshot_projection_receipts r
                    join public.ad_snapshot_projection_outputs o using(manifest_id,projection_key,projection_version)
                    where r.manifest_id=unit.manifest_id and r.projection_key=src.projection and r.projection_version=1
                    and r.status='completed' and r.lease_owner is null and r.lease_expires_at is null
                    and r.input_sha256=o.input_sha256 and r.output_sha256=o.output_sha256 and r.output_identity=o.output_identity
                    and encode(o.input_sha256,'hex')=public.ad_snapshot_digest729(public.ad_snapshot_json729(jsonb_build_object(
                        'manifest_id',unit.manifest_id,'manifest_sha256',encode(unit.manifest_sha256,'hex'),
                        'projection_key',src.projection,'projection_version',1,'family',src.family,'source_id',src.source_id,
                        'payload_sha256',encode(src.payload_sha256,'hex'))))
                    and (case when src.family='ad_context_base' then
                        encode(o.output_sha256,'hex')=public.ad_snapshot_digest729(public.ad_snapshot_json729(o.payload_json))
                        else o.output_sha256=src.payload_sha256 end);
                if not found then return empty_result||jsonb_build_object('reason','projection'); end if;
                if unit.manifest_id=p_manifest then bytes:=bytes+size_bytes; end if;
            end if;
            if src.family not in ('users_v2','computers_v6') then
                perform 1 from public.ad_context_runs a where a.run_id::text=src.source_id and a.domain_id=m.domain_id
                  and a.source_pack_id=src.contract_id and a.status='completed' and a.observed_at_utc=src.observed_at_utc
                  and a.bundle_sha256=src.payload_sha256 for share nowait;
                if not found or (src.family='ad_context_base' and (output_payload->>'run_id' is distinct from src.source_id
                    or output_payload->>'domain_id' is distinct from m.domain_id::text or output_payload->>'status' is distinct from 'completed'
                    or (output_payload->>'observed_at_utc')::timestamptz is distinct from src.observed_at_utc)) then
                    return empty_result||jsonb_build_object('reason','context');
                end if;
                continue;
            end if;
            if src.family='users_v2' then
                select u.snapshot_id into source_key from public.users_report_v2_snapshots u
                  where u.snapshot_id=src.source_id::bigint and u.snapshot_id::text=src.source_id and u.domain_id=m.domain_id
                    and src.contract_id='sli.users-report.v2' and u.contract_id=src.contract_id and u.source_state=src.source_state
                    and u.source_observed_at_utc=src.observed_at_utc and u.payload_sha256=src.payload_sha256
                    and u.payload_json=output_payload and (unit.manifest_id<>p_manifest or u.captured_at_utc<p_cutoff) for update nowait;
                if unit.manifest_id=p_manifest then uid:=source_key; end if;
            else
                select c.source_snapshot_id into source_key from public.computers_v6_source_snapshots c
                  where c.snapshot_uuid=src.source_id::uuid and c.snapshot_uuid::text=src.source_id and c.domain_id=m.domain_id
                    and src.contract_id='sli.ad-computers.snapshot/2.0' and c.collection_status=src.source_state
                    and c.source_completed_at_utc=src.observed_at_utc and c.payload_sha256=src.payload_sha256
                    and c.payload_json=output_payload and (unit.manifest_id<>p_manifest or c.captured_at_utc<p_cutoff) for update nowait;
                if unit.manifest_id=p_manifest then cid:=source_key; end if;
            end if;
            if source_key is null or public.ad_snapshot_digest729(public.ad_snapshot_json729(output_payload))<>encode(src.payload_sha256,'hex') then
                return empty_result||jsonb_build_object('reason','source_hash');
            end if;
            if unit.manifest_id=p_manifest then bytes:=bytes+size_bytes; end if;

            select * into h from public.ad_snapshot_history_confirmations a
                where a.manifest_id=unit.manifest_id and a.family=src.family and a.domain_id=m.domain_id
                  and a.source_sha256=encode(src.payload_sha256,'hex') and a.observed_at=unit.slot_start_utc for share nowait;
            if not found or (unit.manifest_id=successor and h.previous_manifest_id is distinct from p_manifest
                    and (published_next is null or published_next=successor or h.previous_manifest_id is null
                        or exists(select from public.ad_snapshot_manifests where manifest_id=h.previous_manifest_id)))
                or h.batch_id<>public.ad_snapshot_digest729(public.ad_snapshot_json729(jsonb_build_object(
                    'manifest_id',unit.manifest_id,'previous_manifest_id',h.previous_manifest_id,'domain_id',m.domain_id,
                    'family',src.family,'source_sha256',h.source_sha256,'previous_sha256',h.previous_sha256,'version',1))) then
                return empty_result||jsonb_build_object('reason','confirmation');
            end if;
            prior_at:=null;
            if h.previous_manifest_id is not null then
                perform 1 from public.ad_snapshot_history_confirmations prev
                  where prev.manifest_id=h.previous_manifest_id and prev.family=h.family and prev.domain_id=m.domain_id
                    and prev.source_sha256=h.previous_sha256 and prev.observed_at<h.observed_at for share nowait;
                if not found then return empty_result||jsonb_build_object('reason','predecessor'); end if;
                select (a.payload_json::jsonb->>'to_utc')::timestamptz into strict prior_at
                  from public.ad_snapshot_change_history a join public.ad_snapshot_history_confirmations prev
                    on prev.batch_id=a.batch_id and prev.observed_at=a.observed_at and prev.manifest_id=a.manifest_id
                  where a.manifest_id=h.previous_manifest_id and a.family=h.family and a.domain_id=m.domain_id
                    and a.record_kind='changes_header' and a.record_id=public.ad_snapshot_digest729(
                        '["'||a.batch_id||'","changes_header",'||a.payload_json||']') for share of a nowait;
                if prior_at is null then
                    return empty_result||jsonb_build_object('reason','observation_order');
                end if;
            elsif h.previous_sha256 is not null or h.record_count<>0 then
                return empty_result||jsonb_build_object('reason','baseline');
            end if;
            -- Lock and authenticate each row. The worker streams both ordered
            -- sequence digests against the writer's hashes before committing.
            history_count:=0; display_count:=0; n:=0;
            for rec in select a.* from public.ad_snapshot_change_history a
                where a.manifest_id=h.manifest_id and a.family=h.family
                order by a.record_kind,a.record_id collate "C" for share nowait loop
                if rec.batch_id<>h.batch_id or rec.domain_id<>h.domain_id or rec.observed_at<>h.observed_at
                    or rec.record_id<>public.ad_snapshot_digest729('["'||h.batch_id||'",'||
                        case when rec.record_kind='history' then '' else '"'||rec.record_kind||'",' end||rec.payload_json||']') then
                    return empty_result||jsonb_build_object('reason','records');
                end if;
                if rec.record_kind='history' then history_count:=history_count+1;
                elsif rec.record_kind='changes' then display_count:=display_count+1;
                end if;
                n:=n+1;
            end loop;
            proof_rows:=proof_rows+n;
            if n<>history_count+display_count+1 or history_count<>h.record_count then
                return empty_result||jsonb_build_object('reason','records');
            end if;
            select a.payload_json::jsonb into header from public.ad_snapshot_change_history a
                where a.manifest_id=h.manifest_id and a.family=h.family and record_kind='changes_header' and ordinal=0;
            if not found or header->>'count' is distinct from display_count::text
                or coalesce(header->>'records_sha256','') !~ '^[0-9a-f]{64}$'
                or jsonb_typeof(header->'comparable') is distinct from 'boolean'
                or (prior_at>=src.observed_at_utc and header->>'comparable'='true')
                or (header->>'to_utc')::timestamptz is distinct from src.observed_at_utc
                or (header->>'from_utc')::timestamptz is distinct from prior_at then
                return empty_result||jsonb_build_object('reason','header');
            end if;
        end loop;
    end loop;
    if uid=(select snapshot_id from public.users_report_v2_snapshots where domain_id=m.domain_id
              and source_state in ('complete','partial') order by captured_at_utc desc,snapshot_id desc limit 1)
       or cid=(select source_snapshot_id from public.computers_v6_source_snapshots where domain_id=m.domain_id
              order by source_completed_at_utc desc,source_snapshot_id desc limit 1)
       or cid=(select source_snapshot_id from public.computers_v6_source_snapshots where domain_id=m.domain_id
              and collection_status in ('complete','partial') order by source_completed_at_utc desc,source_snapshot_id desc limit 1)
       or exists(select from public.what_where_when_observations where user_snapshot_id=uid or computer_source_snapshot_id=cid)
       or exists(select from public.what_where_when_projection_state where user_snapshot_id=uid or computer_source_snapshot_id=cid) then
        return empty_result||jsonb_build_object('reason','reader');
    end if;
    delete from public.sli_agent_snapshot_chunks where cycle_id=cycle;
    get diagnostics affected=row_count;
    if affected<>chunks then raise exception 'ad_snapshot_expiry729_count_sli_agent_snapshot_chunks'; end if;
    delete from public.sli_agent_snapshot_cycles where cycle_id=cycle and manifest_id=p_manifest;
    get diagnostics affected=row_count;
    if affected<>1 then raise exception 'ad_snapshot_expiry729_count_sli_agent_snapshot_cycles'; end if;
    delete from public.ad_snapshot_projection_outputs where manifest_id=p_manifest;
    get diagnostics affected=row_count;
    if affected<>3 then raise exception 'ad_snapshot_expiry729_count_ad_snapshot_projection_outputs'; end if;
    delete from public.ad_snapshot_projection_receipts where manifest_id=p_manifest;
    get diagnostics affected=row_count;
    if affected<>receipt_count then raise exception 'ad_snapshot_expiry729_count_ad_snapshot_projection_receipts'; end if;
    delete from public.ad_snapshot_manifest_sources where manifest_id=p_manifest;
    get diagnostics affected=row_count;
    if affected<>member_count then raise exception 'ad_snapshot_expiry729_count_ad_snapshot_manifest_sources'; end if;
    delete from public.ad_snapshot_manifests where manifest_id=p_manifest;
    get diagnostics affected=row_count;
    if affected<>1 then raise exception 'ad_snapshot_expiry729_count_ad_snapshot_manifests'; end if;
    delete from public.users_report_v2_snapshots where snapshot_id=uid and domain_id=m.domain_id;
    get diagnostics affected=row_count;
    if affected<>1 then raise exception 'ad_snapshot_expiry729_count_users_report_v2_snapshots'; end if;
    delete from public.computers_v6_source_snapshots where source_snapshot_id=cid and domain_id=m.domain_id;
    get diagnostics affected=row_count;
    if affected<>1 then raise exception 'ad_snapshot_expiry729_count_computers_v6_source_snapshots'; end if;
    return jsonb_build_object('reason','deleted','successor',successor,'bytes',bytes,'proof_rows',proof_rows,'deleted',jsonb_build_object(
        'sli_agent_snapshot_chunks',chunks,
        'sli_agent_snapshot_cycles',1,
        'ad_snapshot_projection_outputs',3,
        'ad_snapshot_projection_receipts',receipt_count,
        'ad_snapshot_manifest_sources',member_count,
        'ad_snapshot_manifests',1,
        'users_report_v2_snapshots',1,
        'computers_v6_source_snapshots',1));
exception
    when invalid_parameter_value then raise;
    when lock_not_available then return empty_result||jsonb_build_object('reason','busy');
    when no_data_found or too_many_rows or data_exception then return empty_result||jsonb_build_object('reason','invalid_binding');
end $$;
-- Compile a read-only, installer-only preview from the exact same predicates.
-- STABLE prevents writes and row locks even if the guard changes later.
do $preview$
declare body text;
begin
    select prosrc into strict body from pg_proc where oid='public.expire_ad_snapshot729(uuid,timestamptz)'::regprocedure;
    body:=split_part(body,'    delete from public.sli_agent_snapshot_chunks',1);
    body:=split_part(body,'    if not pg_try_advisory_xact_lock',1)
        ||'    select * into m from public.ad_snapshot_manifests'
        ||split_part(body,'    select * into m from public.ad_snapshot_manifests',2);
    body:=regexp_replace(body,' for (update|share( of a)?) nowait','','g');
    body:=body||$end$
    return jsonb_build_object('reason','eligible');
exception when no_data_found or too_many_rows or data_exception then
    return jsonb_build_object('reason','invalid_binding');
end $end$;
    execute format('create function public.ad_snapshot_plan729(p_manifest uuid,p_cutoff timestamptz)
        returns jsonb language plpgsql stable security invoker set search_path=pg_catalog,pg_temp as %L',body);
end $preview$;
revoke all on function public.ad_snapshot_plan729(uuid,timestamptz) from public,adlog_user,adlog_context_worker,adlog_storage_lifecycle_worker,adlog_storage_lifecycle_delete;
reset role;
grant create on schema public to adlog_storage_lifecycle_guard;
alter function public.expire_ad_snapshot729(uuid,timestamptz) owner to adlog_storage_lifecycle_guard;
alter function public.ad_snapshot_month729(text) owner to adlog_storage_lifecycle_guard;
alter function public.ad_snapshot_needed729(uuid,timestamptz) owner to adlog_storage_lifecycle_guard;
revoke create on schema public from adlog_storage_lifecycle_guard;
revoke all on function public.expire_ad_snapshot729(uuid,timestamptz) from public,adlog_user,adlog_context_worker,adlog_storage_lifecycle_worker;
grant execute on function public.expire_ad_snapshot729(uuid,timestamptz) to adlog_storage_lifecycle_delete;
revoke all on function public.ad_snapshot_month729(text),public.ad_snapshot_needed729(uuid,timestamptz) from public;
grant execute on function public.ad_snapshot_month729(text) to adlog_storage_owner;

-- Replace only verified fragments. Preserve all other retention lanes, ACLs and owners.
do $patch$
declare r record; original text;
begin
    for r in select * from (values
        ('public.ad_snapshot_manifest_reject_mutation()',$src$and session_user = 'adlog_user' then$src$,$dst$and session_user = 'adlog_user' then
    return null;
  end if;
  if tg_op = 'DELETE' and current_user='adlog_storage_lifecycle_guard'
     and pg_has_role(session_user,'adlog_storage_lifecycle_delete','MEMBER') then$dst$),
        ('public.ad_snapshot_projection_output_reject_mutation()',$src$and session_user = 'adlog_user' then$src$,$dst$and session_user = 'adlog_user' then
    return null;
  end if;
  if tg_op = 'DELETE' and current_user='adlog_storage_lifecycle_guard'
     and pg_has_role(session_user,'adlog_storage_lifecycle_delete','MEMBER') then$dst$),
        ('public.expire_ad_snapshot_change_partitions(timestamptz)',$src$perform pg_advisory_xact_lock(hashtext('sli_ad_snapshot_change_partitions_v338'));$src$,$dst$perform pg_advisory_xact_lock(hashtext('sli_ad_snapshot_change_history_v1'));
    perform pg_advisory_xact_lock(hashtext('sli_ad_snapshot_change_partitions_v338'));$dst$),
        ('public.expire_short_storage_partitions342(timestamptz,timestamptz,timestamptz)',$src$perform pg_advisory_xact_lock(hashtext('sli_ad_snapshot_change_partitions_v338'));$src$,$dst$perform pg_advisory_xact_lock(hashtext('sli_ad_snapshot_change_history_v1'));
    perform pg_advisory_xact_lock(hashtext('sli_ad_snapshot_change_partitions_v338'));$dst$),
        ('public.expire_ad_snapshot_change_partitions(timestamptz)',$src$<= p_cutoff then$src$,$dst$<= p_cutoff and not public.ad_snapshot_month729(child.relname) then$dst$),
        ('public.expire_short_storage_partitions342(timestamptz,timestamptz,timestamptz)',$src$if actual_upper<=cutoff then$src$,$dst$if actual_upper<=cutoff and (child.parent<>'ad_snapshot_change_history' or not public.ad_snapshot_month729(child.relname)) then$dst$),
        ('public.expire_storage_lifecycle_confirmations_v319(timestamptz)',$src$h.observed_at<p_cutoff$src$,$dst$h.observed_at<p_cutoff and not public.ad_snapshot_needed729(h.manifest_id,h.observed_at)$dst$)
    ) changes(signature,needle,replacement) loop
        original:=pg_get_functiondef(r.signature::regprocedure);
        if array_length(string_to_array(original,r.needle),1) is distinct from 2 then
            raise exception 'ad_snapshot_expiry729_shape %',r.signature;
        end if;
        execute replace(original,r.needle,r.replacement);
    end loop;
end $patch$;
set local role adlog_storage_owner;
insert into public.schema_migrations(version,name) values(729,'ad_snapshot_expiry');
reset role;
commit;
