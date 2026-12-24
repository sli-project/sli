select pg_advisory_lock(hashtext('file_actions_fast_page750'));
begin;
set local lock_timeout='5s';
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not pg_has_role(session_user,'adlog_file_audit_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=508 and name='file_server_first_pages')
       or exists(select 1 from public.schema_migrations where version>=750) then
        raise exception 'file_actions_fast_page750_preflight' using errcode='55000';
    end if;
end $$;
commit;

-- Online index builds run outside a transaction block with CONCURRENTLY (following 357_short_event_id_indexes.sql).
-- Package upgrades running inside native_pg_migrate.transactional_sql strip CONCURRENTLY automatically under writer fence.
set role adlog_file_audit_owner;
create index concurrently if not exists file_audit_action_root_window750 on sli_plugin_file_audit.actions
    (agent_id, source_instance_id, collection_scope_id, observed_at desc, action_id desc);
create index concurrently if not exists file_audit_action_mut_root750 on sli_plugin_file_audit.actions
    (agent_id, source_instance_id, collection_scope_id, observed_at desc, action_id desc)
    include (subject_sid, logon_id, server_process_id)
    where outcome = 'success'
      and operation in ('write', 'rename', 'delete', 'delete_right')
      and object_type is distinct from 'directory'
      and subject_sid is not null
      and logon_id is not null
      and server_process_id is not null;
create index concurrently if not exists file_audit_action_check_root750 on sli_plugin_file_audit.actions
    (agent_id, source_instance_id, collection_scope_id, observed_at desc, action_id desc)
    where operation = 'access_check' and outcome = 'success';
create index concurrently if not exists file_audit_evidence_primary750 on sli_plugin_file_audit.action_evidence
    (action_id, evidence_key) where role = 'primary';
create index concurrently if not exists file_audit_evidence_handle750 on sli_plugin_file_audit.action_evidence
    (action_id, evidence_key) where role = 'handle_context';
reset role;

begin;
set local lock_timeout='5s';
set local role adlog_storage_owner;

-- Bounded backward chunked paging for file-audit actions and successful access checks.
-- Walks backward in adaptive minute-aligned slices so the first page reads only enough
-- rows to satisfy p_limit+1 groups instead of materializing the full 30-day window.
create function public.file_action_fast_page750(
    p_roots jsonb, p_tab text, p_start timestamptz, p_end timestamptz, p_path text, p_nested boolean,
    p_employee text, p_operation text, p_after jsonb, p_limit integer)
returns jsonb language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
declare
    v_cursor_at timestamptz := (p_after->>'at')::timestamptz;
    v_cursor_id text := p_after->>'id';
    v_mode text := coalesce(p_after->>'mode', 'regular');
    v_include_mutations boolean := coalesce(p_after->'include_mutations' = 'true'::jsonb, false);
    v_activity text := p_after->>'activity';
    v_show_service boolean := coalesce(p_after->'show_service' = 'true'::jsonb, false);
    v_path_search text := nullif(p_after->>'path_search', '');
    v_hi timestamptz;
    v_lo timestamptz;
    v_latest timestamptz;
    v_read_hi timestamptz;
    v_read_lo timestamptz;
    v_step interval := interval '15 minutes';
    v_found jsonb := '[]'::jsonb;
    v_chunk jsonb;
    v_scanned_full boolean := false;
    v_total integer := 0;
    v_min_time timestamptz := null;
    v_max_time timestamptz := null;
    v_items jsonb;
    v_has_more boolean;
    v_after jsonb;
begin
    if jsonb_typeof(p_roots) is distinct from 'array' or jsonb_array_length(p_roots) > 1000
       or p_tab not in ('actions', 'access-denials')
       or p_start is null or p_end is null or p_end <= p_start or p_end - p_start > interval '31 days'
       or p_limit is null or p_limit not between 1 and 200
       or length(p_path) > 4096 or length(p_employee) > 256
       or v_mode not in ('regular', 'checks') then
        raise exception 'file_audit_report_parameters_invalid' using errcode='22023';
    end if;

    v_hi := least(p_end, coalesce(date_bin(interval '1 minute', v_cursor_at, timestamptz '2000-01-01 00:00:00+00') + interval '1 minute', p_end));

    while v_total < p_limit + 1 and v_hi > p_start loop
        with roots as materialized (
            select distinct agent_id, source_instance_id, collection_scope_id
            from jsonb_to_recordset(p_roots) r(agent_id uuid, source_instance_id text, collection_scope_id text)
        )
        select max(m.observed_at) into v_latest
        from roots r
        cross join lateral (
            select a.observed_at
            from sli_plugin_file_audit.actions a
            where a.agent_id = r.agent_id
              and a.source_instance_id = r.source_instance_id
              and a.collection_scope_id = r.collection_scope_id
              and a.observed_at >= p_start
              and a.observed_at < v_hi
              and (p_tab = 'actions' or a.outcome = 'failure')
              and (coalesce(p_employee, '') = '' or a.subject_sid = p_employee)
              and (
                  (v_mode = 'checks' and a.operation = 'access_check' and a.outcome = 'success'
                      and (v_show_service or a.subject_sid is distinct from 'S-1-5-18'))
                  or (v_mode = 'regular' and (a.operation <> 'access_check' or a.outcome = 'failure'))
              )
              and (coalesce(p_operation, '') = '' or a.operation = p_operation
                   or (p_operation = 'access_denied' and a.outcome = 'failure'))
              and (v_activity is distinct from 'changes' or a.operation in ('write', 'rename'))
            order by a.observed_at desc, a.action_id desc
            limit 1
        ) m;

        if v_latest is null then
            v_scanned_full := true;
            exit;
        end if;

        v_hi := least(v_hi, date_bin(interval '1 minute', v_latest, timestamptz '2000-01-01 00:00:00+00') + interval '1 minute');
        v_lo := greatest(p_start, date_bin(interval '1 minute', v_latest, timestamptz '2000-01-01 00:00:00+00') - v_step);
        v_read_hi := least(p_end, v_hi + interval '5 minutes');
        v_read_lo := case when v_mode = 'checks' then greatest(p_start, v_lo - interval '5 minutes') else v_lo end;

        if v_mode = 'checks' then
            -- Extend continuous access_check chains (gap <= 5 min) only for (generation, subject_sid, parent_key)
            -- series candidates that actually touch the slice boundary.
            declare
                v_edge timestamptz;
                v_lo_keys jsonb;
                v_hi_keys jsonb;
            begin
                with roots as materialized (
                    select distinct agent_id, source_instance_id, collection_scope_id
                    from jsonb_to_recordset(p_roots) r(agent_id uuid, source_instance_id text, collection_scope_id text)
                )
                select jsonb_agg(distinct jsonb_build_object(
                    'agent_id', a.agent_id, 'source_instance_id', a.source_instance_id,
                    'collection_scope_id', a.collection_scope_id, 'generation', o.generation,
                    'subject_sid', a.subject_sid,
                    'parent_key', regexp_replace(lower(replace(a.path, '/', chr(92)) collate pg_catalog.pg_unicode_fast), '[^\\]+$', '')))
                into v_lo_keys
                from roots r
                join sli_plugin_file_audit.actions a
                  on a.agent_id = r.agent_id and a.source_instance_id = r.source_instance_id
                 and a.collection_scope_id = r.collection_scope_id
                 and a.operation = 'access_check' and a.outcome = 'success'
                 and a.object_type is distinct from 'directory' and a.subject_sid is not null
                 and (coalesce(p_employee, '') = '' or a.subject_sid = p_employee)
                 and (v_show_service or a.subject_sid is distinct from 'S-1-5-18')
                 and a.observed_at >= v_read_lo and a.observed_at < least(p_end, v_read_lo + interval '5 minutes')
                join sli_plugin_file_audit.action_evidence e on e.action_id = a.action_id and e.role = 'primary'
                join sli_plugin_file_audit.observations o on o.evidence_key = e.evidence_key and o.generation is not null
                where regexp_replace(lower(replace(a.path, '/', chr(92)) collate pg_catalog.pg_unicode_fast), '[^\\]+$', '') <> '';

                while v_lo_keys is not null and v_read_lo > p_start loop
                    select min(a.observed_at) into v_edge
                    from jsonb_to_recordset(v_lo_keys) k(agent_id uuid, source_instance_id text, collection_scope_id text,
                        generation text, subject_sid text, parent_key text)
                    join sli_plugin_file_audit.actions a
                      on a.agent_id = k.agent_id and a.source_instance_id = k.source_instance_id
                     and a.collection_scope_id = k.collection_scope_id
                     and a.operation = 'access_check' and a.outcome = 'success'
                     and a.object_type is distinct from 'directory' and a.subject_sid = k.subject_sid
                     and a.observed_at >= greatest(p_start, v_read_lo - interval '5 minutes')
                     and a.observed_at < v_read_lo
                     and regexp_replace(lower(replace(a.path, '/', chr(92)) collate pg_catalog.pg_unicode_fast), '[^\\]+$', '') = k.parent_key
                    join sli_plugin_file_audit.action_evidence e on e.action_id = a.action_id and e.role = 'primary'
                    join sli_plugin_file_audit.observations o on o.evidence_key = e.evidence_key and o.generation = k.generation;
                    exit when v_edge is null;
                    v_read_lo := greatest(p_start, least(v_edge, v_read_lo - interval '5 minutes'));
                end loop;

                with roots as materialized (
                    select distinct agent_id, source_instance_id, collection_scope_id
                    from jsonb_to_recordset(p_roots) r(agent_id uuid, source_instance_id text, collection_scope_id text)
                )
                select jsonb_agg(distinct jsonb_build_object(
                    'agent_id', a.agent_id, 'source_instance_id', a.source_instance_id,
                    'collection_scope_id', a.collection_scope_id, 'generation', o.generation,
                    'subject_sid', a.subject_sid,
                    'parent_key', regexp_replace(lower(replace(a.path, '/', chr(92)) collate pg_catalog.pg_unicode_fast), '[^\\]+$', '')))
                into v_hi_keys
                from roots r
                join sli_plugin_file_audit.actions a
                  on a.agent_id = r.agent_id and a.source_instance_id = r.source_instance_id
                 and a.collection_scope_id = r.collection_scope_id
                 and a.operation = 'access_check' and a.outcome = 'success'
                 and a.object_type is distinct from 'directory' and a.subject_sid is not null
                 and (coalesce(p_employee, '') = '' or a.subject_sid = p_employee)
                 and (v_show_service or a.subject_sid is distinct from 'S-1-5-18')
                 and a.observed_at >= greatest(p_start, v_read_hi - interval '5 minutes') and a.observed_at < v_read_hi
                join sli_plugin_file_audit.action_evidence e on e.action_id = a.action_id and e.role = 'primary'
                join sli_plugin_file_audit.observations o on o.evidence_key = e.evidence_key and o.generation is not null
                where regexp_replace(lower(replace(a.path, '/', chr(92)) collate pg_catalog.pg_unicode_fast), '[^\\]+$', '') <> '';

                while v_hi_keys is not null and v_read_hi < p_end loop
                    select max(a.observed_at) into v_edge
                    from jsonb_to_recordset(v_hi_keys) k(agent_id uuid, source_instance_id text, collection_scope_id text,
                        generation text, subject_sid text, parent_key text)
                    join sli_plugin_file_audit.actions a
                      on a.agent_id = k.agent_id and a.source_instance_id = k.source_instance_id
                     and a.collection_scope_id = k.collection_scope_id
                     and a.operation = 'access_check' and a.outcome = 'success'
                     and a.object_type is distinct from 'directory' and a.subject_sid = k.subject_sid
                     and a.observed_at >= v_read_hi
                     and a.observed_at < least(p_end, v_read_hi + interval '5 minutes')
                     and regexp_replace(lower(replace(a.path, '/', chr(92)) collate pg_catalog.pg_unicode_fast), '[^\\]+$', '') = k.parent_key
                    join sli_plugin_file_audit.action_evidence e on e.action_id = a.action_id and e.role = 'primary'
                    join sli_plugin_file_audit.observations o on o.evidence_key = e.evidence_key and o.generation = k.generation;
                    exit when v_edge is null;
                    v_read_hi := least(p_end, greatest(v_edge + interval '1 microsecond', v_read_hi + interval '5 minutes'));
                end loop;
            end;
        end if;

        if v_max_time is null then
            v_max_time := v_hi;
        end if;
        v_min_time := v_lo;

        with roots as materialized (
            select distinct agent_id, source_instance_id, collection_scope_id
            from jsonb_to_recordset(p_roots) r(agent_id uuid, source_instance_id text, collection_scope_id text)
        ), observations as materialized (
            select a.*, primary_event.evidence_key, primary_event.event_id, primary_event.generation, old.path as old_path,
                date_bin(interval '1 minute', a.observed_at, timestamptz '2000-01-01 00:00:00+00') as minute,
                lower(replace(a.path, '/', chr(92)) collate pg_catalog.pg_unicode_fast) as object_key,
                lower(a.subject_sid) as account_key,
                regexp_replace(lower(replace(a.path, '/', chr(92)) collate pg_catalog.pg_unicode_fast), '[^\\]+$', '') as parent_key
            from roots r
            cross join lateral (
                select a.*
                from sli_plugin_file_audit.actions a
                where a.agent_id = r.agent_id
                  and a.source_instance_id = r.source_instance_id
                  and a.collection_scope_id = r.collection_scope_id
                  and a.observed_at >= v_read_lo
                  and a.observed_at < v_read_hi
                  and (p_tab = 'actions' or a.outcome = 'failure')
                  and (coalesce(p_employee, '') = '' or a.subject_sid = p_employee)
                  and (
                      (v_mode = 'checks' and a.operation = 'access_check' and a.outcome = 'success'
                          and (v_show_service or a.subject_sid is distinct from 'S-1-5-18'))
                      or (v_mode = 'regular' and (a.operation <> 'access_check' or a.outcome = 'failure'))
                  )
            ) a
            left join lateral (
                select edge.evidence_key, o.event_id, o.generation
                from sli_plugin_file_audit.action_evidence edge
                left join sli_plugin_file_audit.observations o using(evidence_key)
                where edge.action_id = case
                    when v_mode = 'checks' or a.operation in ('write', 'delete_right') then a.action_id
                    else a.action_id end
                  and edge.role = 'primary'
                order by edge.evidence_key limit 1
            ) primary_event on true
            left join lateral (
                select o.normalized->>'path' as path
                from sli_plugin_file_audit.action_evidence edge
                join sli_plugin_file_audit.observations o using(evidence_key)
                where edge.action_id = case when a.operation = 'rename' then a.action_id end
                  and edge.role = 'handle_context'
                  and o.event_id = 4663
                order by o.record_id desc limit 1
            ) old on true
        ), child_writes as (
            select distinct agent_id, source_instance_id, collection_scope_id, generation, minute, account_key,
                logon_id, server_process_id, parent_key
            from observations
            where v_mode = 'regular'
              and operation = 'write' and event_id = 4663 and outcome = 'success' and object_type <> 'directory'
              and generation is not null and account_key is not null and logon_id is not null
        ), primary_writes as (
            select distinct evidence_key, collection_scope_id
            from observations
            where v_mode = 'regular' and operation = 'write' and evidence_key is not null
        ), filtered as materialized (
            select o.*
            from observations o
            where (coalesce(p_path, '') = '' or lower(o.path) = lower(p_path) or lower(o.old_path) = lower(p_path)
                or p_nested and (public.file_audit_path_in_root_v264(o.path, p_path)
                    or o.old_path is not null and public.file_audit_path_in_root_v264(o.old_path, p_path)))
              and (v_path_search is null or exists (
                  select 1 from unnest(array[o.path, o.old_path]) paths(path)
                  cross join lateral (select replace(v_path_search, '/', chr(92)) as term,
                                             replace(paths.path, '/', chr(92)) as candidate) normalized
                  where case when left(term, 2) = repeat(chr(92), 2) or substring(term, 2, 2) = ':' || chr(92)
                      then lower(rtrim(candidate, chr(92))) = lower(rtrim(term, chr(92)))
                          or p_nested and starts_with(lower(candidate), rtrim(lower(term), chr(92)) || chr(92))
                      else strpos(lower(case when p_nested then candidate
                                  else regexp_replace(candidate, '^.*\\', '') end), lower(term)) > 0 end))
              and (coalesce(p_operation, '') = '' or o.operation = p_operation
                   or p_operation = 'access_denied' and o.outcome = 'failure')
              and (v_activity is distinct from 'changes' or o.operation in ('write', 'rename'))
              and (v_mode <> 'regular' or v_include_mutations or not coalesce(
                  o.outcome = 'success'
                  and o.operation in ('write', 'rename', 'delete', 'delete_right')
                  and o.object_type is distinct from 'directory'
                  and o.subject_sid is not null
                  and o.logon_id is not null
                  and o.server_process_id is not null, false))
              and (v_mode <> 'regular' or o.operation <> 'delete_right' or p_operation = 'delete_right' or not exists (
                  select 1 from primary_writes w where w.evidence_key = o.evidence_key
                    and w.collection_scope_id = o.collection_scope_id))
              and (v_mode <> 'regular' or o.operation <> 'delete_right' or not exists (
                  select 1 from sli_plugin_file_audit.action_evidence edge
                  join sli_plugin_file_audit.actions rename on rename.action_id = edge.action_id
                  where edge.evidence_key = o.evidence_key and edge.role = 'handle_context' and rename.operation = 'rename'
                    and rename.agent_id = o.agent_id and rename.source_instance_id = o.source_instance_id
                    and rename.collection_scope_id = o.collection_scope_id
                    and rename.observed_at between o.observed_at and o.observed_at + interval '5 minutes'))
              and (v_mode <> 'regular' or o.operation <> 'write' or o.object_type = 'file' or o.event_id is distinct from 4663
                   or (coalesce(o.access_mask, 0) & 2) = 0 or o.outcome <> 'success' or not exists (
                  select 1 from child_writes w where w.agent_id = o.agent_id and w.source_instance_id = o.source_instance_id
                    and w.collection_scope_id = o.collection_scope_id and w.generation = o.generation and w.minute = o.minute
                    and w.account_key = o.account_key and w.logon_id = o.logon_id
                    and w.server_process_id is not distinct from o.server_process_id
                    and w.parent_key = rtrim(o.object_key, chr(92)) || chr(92)))
        ), series_candidates as (
            select *,
                case when v_mode = 'checks' and generation is not null and account_key is not null and object_key is not null
                    and outcome = 'success' and parent_key <> '' and object_type is distinct from 'directory'
                    then parent_key end as series_parent
            from filtered
        ), with_previous as (
            select *, lag(observed_at) over (
                partition by agent_id, source_instance_id, collection_scope_id, generation, account_key,
                    operation, event_id, series_parent order by observed_at, action_id) as previous_at
            from series_candidates
        ), numbered as (
            select *, count(*) filter(where previous_at is null or observed_at - previous_at > interval '5 minutes') over (
                partition by agent_id, source_instance_id, collection_scope_id, generation, account_key,
                    operation, event_id, series_parent order by observed_at, action_id rows unbounded preceding) as series_id
            from with_previous
        ), groups as materialized (
            select (array_agg(action_id order by observed_at desc, action_id desc))[1] as id,
                array_agg(action_id) as members, min(observed_at) as first_seen, max(observed_at) as last_seen,
                count(*) as weight, count(distinct object_key) as distinct_paths
            from numbered
            group by agent_id, source_instance_id, collection_scope_id, generation, account_key,
                case when series_parent is null then minute end,
                case when series_parent is null and (generation is null or account_key is null or object_key is null) then action_id end,
                operation, coalesce(series_parent, object_key), case when series_parent is null then lower(old_path) end,
                case when series_parent is not null then series_id end, series_parent, event_id, outcome, denial_layer,
                case when outcome = 'failure' then client_ip end, case when outcome = 'failure' then access_mask end
        ), bounded as materialized (
            select * from groups
            where last_seen >= v_lo and last_seen < v_hi
              and (v_cursor_at is null or (last_seen, id) < (v_cursor_at, v_cursor_id))
            order by last_seen desc, id desc
            limit (p_limit + 1 - v_total)
        )
        select coalesce(jsonb_agg(to_jsonb(a) || jsonb_build_object(
            'id', g.id,
            'observed_at', case when v_mode = 'checks' then g.last_seen else a.observed_at end,
            'path', case when v_mode = 'checks' and g.distinct_paths > 1 then
                case when o.parent_key ~ '^[a-z]:.$' then left(a.path, 3)
                     else regexp_replace(a.path, '[\\/][^\\/]+$', '') end
                else a.path end,
            'old_path', case when v_mode = 'checks' and g.distinct_paths > 1 then null else o.old_path end,
            'series_paths', case when v_mode = 'checks' and g.distinct_paths > 1 then (
                select jsonb_agg(path order by object_key) from (
                    select distinct on (member.object_key) member.object_key, member.path
                    from filtered member where member.action_id = any(g.members)
                    order by member.object_key, member.observed_at desc, member.action_id desc) paths) end,
            'event_code', o.event_id,
            'journal', case when o.event_id is not null then 'Security' end,
            'record_unit', 'action_group',
            'count', g.weight,
            'first_seen_utc', g.first_seen,
            'last_seen_utc', g.last_seen,
            'aggregate', jsonb_build_object('unit', 'action_group', 'count', g.weight,
                'first_seen_utc', g.first_seen, 'last_seen_utc', g.last_seen, 'boundary', 'inside'),
            'member_actions', to_jsonb(g.members),
            'evidence', (select coalesce(jsonb_agg(jsonb_build_object(
                'reference', e.core_evidence_ref, 'event_id', x.event_id, 'record_id', x.record_id, 'generation', x.generation,
                'role', e.role, 'payload_sha256', x.payload_sha256, 'path', x.normalized->>'path')
                order by (e.role = 'primary') desc, e.core_evidence_ref), '[]'::jsonb)
                from sli_plugin_file_audit.action_evidence e
                left join sli_plugin_file_audit.observations x using(evidence_key)
                where e.action_id = g.id)
        ) order by g.last_seen desc, g.id desc), '[]'::jsonb)
        into v_chunk
        from bounded g
        join observations o on o.action_id = g.id
        join sli_plugin_file_audit.actions a on a.action_id = g.id;

        if jsonb_array_length(v_chunk) > 0 then
            v_found := v_found || v_chunk;
            v_total := jsonb_array_length(v_found);
        end if;

        v_hi := v_lo;
        if v_hi <= p_start then
            v_scanned_full := true;
            exit;
        end if;
        v_step := least(interval '1 day', v_step * 2);
    end loop;

    v_has_more := v_total > p_limit;
    if not v_has_more and not v_scanned_full then
        v_has_more := v_hi > p_start;
    end if;

    select coalesce(jsonb_agg(elem order by (elem->>'last_seen_utc')::timestamptz desc, elem->>'id' desc), '[]'::jsonb)
    into v_items
    from (
        select elem
        from jsonb_array_elements(v_found) elem
        order by (elem->>'last_seen_utc')::timestamptz desc, elem->>'id' desc
        limit p_limit
    ) s;

    select case when jsonb_array_length(v_items) > 0 then
        jsonb_build_object(
            'at', (v_items->(jsonb_array_length(v_items)-1))->>'last_seen_utc',
            'id', (v_items->(jsonb_array_length(v_items)-1))->>'id'
        ) end
    into v_after;

    return jsonb_build_object(
        'service_filter_version', 1,
        'items', v_items,
        'filtered_count', case when v_scanned_full and v_cursor_at is null then v_total else null end,
        'has_more', v_has_more,
        'after', v_after,
        'scanned_full_window', v_scanned_full,
        'min_time_utc', v_min_time,
        'max_time_utc', v_max_time
    );
end $$;

-- Fast burst-candidate finder using the partial covering index on mutation actions.
-- Finds 10-minute overlapping buckets (shifted by 5 minutes) with >= 100 actions for the same
-- (root, subject_sid, logon_id, server_process_id), guaranteeing every 300s burst of >= 100 files
-- is included while skipping scattered single-file writes.
create function public.file_mass_candidates750(
    p_roots jsonb, p_start timestamptz, p_end timestamptz, p_employee text, p_after jsonb, p_limit integer)
returns jsonb language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
declare
    v_only_dense boolean := coalesce(p_after->'only_dense' = 'true'::jsonb, true);
    v_cursor_at timestamptz := (p_after->>'at')::timestamptz;
    v_cursor_id text := p_after->>'id';
    v_hi timestamptz;
    v_hi_inclusive boolean := (v_cursor_at is not null);
    v_lo timestamptz;
    v_read_hi timestamptz;
    v_step interval := interval '1 day';
    v_found jsonb := '[]'::jsonb;
    v_chunk jsonb;
    v_total integer := 0;
    v_scanned_full boolean := false;
    v_items jsonb;
    v_has_more boolean;
    v_after jsonb;
begin
    if jsonb_typeof(p_roots) is distinct from 'array' or jsonb_array_length(p_roots) > 1000
       or p_start is null or p_end is null or p_end <= p_start or p_end - p_start > interval '31 days'
       or p_limit is null or p_limit not between 1 and 4096
       or length(p_employee) > 256 then
        raise exception 'file_audit_report_parameters_invalid' using errcode='22023';
    end if;

    v_hi := least(p_end, coalesce(v_cursor_at, p_end));

    while v_total < p_limit + 1 and (v_hi > p_start or v_hi_inclusive) loop
        v_lo := greatest(p_start, v_hi - v_step);
        v_read_hi := least(p_end, v_hi + interval '10 minutes');

        with roots as materialized (
            select distinct agent_id, source_instance_id, collection_scope_id
            from jsonb_to_recordset(p_roots) r(agent_id uuid, source_instance_id text, collection_scope_id text)
        ), mut_keys as materialized (
            select a.agent_id, a.source_instance_id, a.collection_scope_id,
                a.subject_sid, a.logon_id, a.server_process_id, a.observed_at, a.action_id
            from roots r
            cross join lateral (
                select a.agent_id, a.source_instance_id, a.collection_scope_id,
                    a.subject_sid, a.logon_id, a.server_process_id, a.observed_at, a.action_id
                from sli_plugin_file_audit.actions a
                where a.agent_id = r.agent_id
                  and a.source_instance_id = r.source_instance_id
                  and a.collection_scope_id = r.collection_scope_id
                  and a.observed_at >= greatest(p_start, v_lo - interval '10 minutes')
                  and a.observed_at < v_read_hi
                  and a.outcome = 'success'
                  and a.operation in ('write', 'rename', 'delete', 'delete_right')
                  and a.object_type is distinct from 'directory'
                  and a.subject_sid is not null
                  and a.logon_id is not null
                  and a.server_process_id is not null
                  and (coalesce(p_employee, '') = '' or a.subject_sid = p_employee)
            ) a
        ), buckets as materialized (
            select agent_id, source_instance_id, collection_scope_id, subject_sid, logon_id, server_process_id,
                min(observed_at) - interval '1 minute' as w_start,
                max(observed_at) + interval '1 minute' as w_end
            from mut_keys
            where v_only_dense
            group by agent_id, source_instance_id, collection_scope_id, subject_sid, logon_id, server_process_id,
                (floor(extract(epoch from observed_at))::bigint / 600)
            having count(*) >= 100
            union
            select agent_id, source_instance_id, collection_scope_id, subject_sid, logon_id, server_process_id,
                min(observed_at) - interval '1 minute' as w_start,
                max(observed_at) + interval '1 minute' as w_end
            from mut_keys
            where v_only_dense
            group by agent_id, source_instance_id, collection_scope_id, subject_sid, logon_id, server_process_id,
                ((floor(extract(epoch from observed_at))::bigint + 300) / 600)
            having count(*) >= 100
        ), selected_actions as materialized (
            select distinct a.action_id
            from mut_keys k
            join buckets b on b.agent_id = k.agent_id
                and b.source_instance_id = k.source_instance_id
                and b.collection_scope_id = k.collection_scope_id
                and b.subject_sid = k.subject_sid
                and b.logon_id = k.logon_id
                and b.server_process_id = k.server_process_id
                and k.observed_at >= b.w_start and k.observed_at <= b.w_end
            join sli_plugin_file_audit.actions a on a.action_id = k.action_id
            where v_only_dense
            union all
            select k.action_id from mut_keys k where not v_only_dense
        ), observations as materialized (
            select a.*, primary_event.evidence_key, primary_event.event_id, primary_event.generation, old.path as old_path,
                date_bin(interval '1 minute', a.observed_at, timestamptz '2000-01-01 00:00:00+00') as minute,
                lower(replace(a.path, '/', chr(92)) collate pg_catalog.pg_unicode_fast) as object_key,
                lower(a.subject_sid) as account_key
            from selected_actions sa
            join sli_plugin_file_audit.actions a on a.action_id = sa.action_id
            left join lateral (
                select edge.evidence_key, o.event_id, o.generation
                from sli_plugin_file_audit.action_evidence edge
                left join sli_plugin_file_audit.observations o using(evidence_key)
                where edge.action_id = a.action_id and edge.role = 'primary'
                order by edge.evidence_key limit 1
            ) primary_event on true
            left join lateral (
                select o.normalized->>'path' as path
                from sli_plugin_file_audit.action_evidence edge
                join sli_plugin_file_audit.observations o using(evidence_key)
                where edge.action_id = case when a.operation = 'rename' then a.action_id end
                  and edge.role = 'handle_context' and o.event_id = 4663
                order by o.record_id desc limit 1
            ) old on true
        ), groups as materialized (
            select (array_agg(action_id order by observed_at desc, action_id desc))[1] as id,
                array_agg(action_id) as members, min(observed_at) as first_seen, max(observed_at) as last_seen,
                count(*) as weight
            from observations
            group by agent_id, source_instance_id, collection_scope_id, generation, minute, account_key,
                case when generation is null or account_key is null or object_key is null then action_id end,
                operation, object_key, lower(old_path), event_id, outcome, denial_layer
        ), bounded as materialized (
            select * from groups
            where last_seen >= v_lo
              and (last_seen < v_hi or (v_hi_inclusive and last_seen = v_hi))
              and (v_cursor_at is null or (last_seen, id) < (v_cursor_at, v_cursor_id))
            order by last_seen desc, id desc
            limit (p_limit + 1 - v_total)
        )
        select coalesce(jsonb_agg(to_jsonb(a) || jsonb_build_object(
            'id', g.id, 'old_path', o.old_path, 'event_code', o.event_id,
            'journal', case when o.event_id is not null then 'Security' end,
            'record_unit', 'action_group', 'count', g.weight,
            'first_seen_utc', g.first_seen, 'last_seen_utc', g.last_seen,
            'aggregate', jsonb_build_object('unit', 'action_group', 'count', g.weight,
                'first_seen_utc', g.first_seen, 'last_seen_utc', g.last_seen, 'boundary', 'inside'),
            'member_actions', to_jsonb(g.members),
            'evidence', (select coalesce(jsonb_agg(jsonb_build_object(
                'reference', e.core_evidence_ref, 'event_id', x.event_id, 'record_id', x.record_id, 'generation', x.generation,
                'role', e.role, 'payload_sha256', x.payload_sha256, 'path', x.normalized->>'path')
                order by (e.role = 'primary') desc, e.core_evidence_ref), '[]'::jsonb)
                from sli_plugin_file_audit.action_evidence e
                left join sli_plugin_file_audit.observations x using(evidence_key)
                where e.action_id = g.id)
        ) order by g.last_seen desc, g.id desc), '[]'::jsonb)
        into v_chunk
        from bounded g
        join observations o on o.action_id = g.id
        join sli_plugin_file_audit.actions a on a.action_id = g.id;

        if jsonb_array_length(v_chunk) > 0 then
            v_found := v_found || v_chunk;
            v_total := jsonb_array_length(v_found);
        end if;

        v_hi := v_lo;
        v_hi_inclusive := false;
        if v_hi <= p_start then
            v_scanned_full := true;
            exit;
        end if;
        v_step := least(interval '31 days', v_step * 2);
    end loop;

    v_has_more := v_total > p_limit or (not v_scanned_full and v_hi > p_start);

    select coalesce(jsonb_agg(elem order by (elem->>'last_seen_utc')::timestamptz desc, elem->>'id' desc), '[]'::jsonb)
    into v_items
    from (
        select elem
        from jsonb_array_elements(v_found) elem
        order by (elem->>'last_seen_utc')::timestamptz desc, elem->>'id' desc
        limit p_limit
    ) s;

    select case when jsonb_array_length(v_items) > 0 then
        jsonb_build_object(
            'at', (v_items->(jsonb_array_length(v_items)-1))->>'last_seen_utc',
            'id', (v_items->(jsonb_array_length(v_items)-1))->>'id'
        ) end
    into v_after;

    return jsonb_build_object(
        'service_filter_version', 1,
        'items', v_items,
        'filtered_count', case when v_scanned_full and v_cursor_at is null then v_total else null end,
        'has_more', v_has_more,
        'after', v_after
    );
end $$;

revoke all on function public.file_action_fast_page750(jsonb,text,timestamptz,timestamptz,text,boolean,text,text,jsonb,integer),
    public.file_mass_candidates750(jsonb,timestamptz,timestamptz,text,jsonb,integer) from public;
grant execute on function public.file_action_fast_page750(jsonb,text,timestamptz,timestamptz,text,boolean,text,text,jsonb,integer),
    public.file_mass_candidates750(jsonb,timestamptz,timestamptz,text,jsonb,integer) to adlog_user;

insert into public.schema_migrations(version,name) values(750,'file_actions_fast_page');
reset role;
commit;
select pg_advisory_unlock(hashtext('file_actions_fast_page750'));
