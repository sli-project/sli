begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_sigma_cidr_history599'));

do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=598 and name='workstation_sessions')
       or exists(select 1 from public.schema_migrations where version>=599)
       or not exists(select 1 from pg_proc
           where oid='public.sigma_test_scope_allowed411(jsonb,integer[])'::regprocedure
             and proowner='adlog_storage_owner'::regrole)
       or not exists(select 1 from pg_class
           where oid='public.event_hot'::regclass and relowner='adlog_storage_owner'::regrole) then
        raise exception 'sigma_cidr_history599_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create function public.sigma_test_cidr_scope599(s jsonb,p_kinds integer[]) returns boolean
language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    -- 4698 checks the existing binding to the DC Security channel. Keep that
    -- decision in the same gate as the original Security history pilot.
    select coalesce(cardinality(p_kinds) between 1 and 3
        and p_kinds <@ array[4624,4625,4768,4769] and array_position(p_kinds,null) is null
        and public.sigma_test_scope_allowed411(s,array[4698]),false)
$$;
revoke all on function public.sigma_test_cidr_scope599(jsonb,integer[]) from public,adlog_user,adlog_storage_worker;
grant execute on function public.sigma_test_cidr_scope599(jsonb,integer[]) to adlog_semantic_worker;

create function public.sigma_test_cidr_candidates599(s jsonb,p_start timestamptz,p_end timestamptz,p_kinds integer[])
returns setof public.event_hot language sql stable set search_path=pg_catalog,pg_temp as $$
    select h.* from public.sigma_test_candidates411(s,p_start,p_end,p_kinds) h
    where h.method->>'$channel'='Security'
      and h.method->>'$provider'='Microsoft-Windows-Security-Auditing'
      and public.short_ref_allowed337(s,h.event_id::text,encode(h.source_sha256,'hex'))
$$;
revoke all on function public.sigma_test_cidr_candidates599(jsonb,timestamptz,timestamptz,integer[])
    from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

create function public.sigma_test_cidr_ceiling599(s jsonb,p_start timestamptz,p_end timestamptz,p_kinds integer[])
returns bigint language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
begin
    if not public.sigma_test_cidr_scope599(s,p_kinds) then
        raise exception 'sigma_test_source_denied' using errcode='42501';
    end if;
    if p_start is null or p_end is null or not isfinite(p_start) or not isfinite(p_end) or p_start>=p_end
       or p_end>date_trunc('day',p_start,'UTC')+interval '24 hours' then
        raise exception 'sigma_test_snapshot_bounds' using errcode='22023';
    end if;
    return coalesce((select max(h.event_id) from public.sigma_test_cidr_candidates599(s,p_start,p_end,p_kinds) h),0);
end $$;
revoke all on function public.sigma_test_cidr_ceiling599(jsonb,timestamptz,timestamptz,integer[])
    from public,adlog_user,adlog_storage_worker;
grant execute on function public.sigma_test_cidr_ceiling599(jsonb,timestamptz,timestamptz,integer[])
    to adlog_semantic_worker;

create function public.sigma_test_cidr_next599(s jsonb,p_start timestamptz,p_end timestamptz,p_kinds integer[],
    p_after bigint,p_high bigint)
returns table(native_id bigint,occurred_at timestamptz,kind integer,event_sha text,ip_address text)
language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
begin
    if not public.sigma_test_cidr_scope599(s,p_kinds) then
        raise exception 'sigma_test_source_denied' using errcode='42501';
    end if;
    if p_start is null or p_end is null or not isfinite(p_start) or not isfinite(p_end) or p_start>=p_end
       or p_end>date_trunc('day',p_start,'UTC')+interval '24 hours'
       or p_after is null or p_high is null or p_after<0 or p_after>p_high then
        raise exception 'sigma_test_snapshot_bounds' using errcode='22023';
    end if;
    return query
    select h.event_id,h.time_created_utc,h.event_kind,encode(h.source_sha256,'hex'),
        case
            when address.value is null then null
            when address.value ~ '^[0-9A-Fa-f.:]{2,45}$' and pg_input_is_valid(address.value,'inet') then address.value
            else '-'
        end
    from public.sigma_test_cidr_candidates599(s,p_start,p_end,p_kinds) h
    cross join lateral (select h.method#>>'{$principals,IpAddress}' as value) address
    where h.event_id>p_after and h.event_id<=p_high
    order by h.event_id
    limit 1;
end $$;
revoke all on function public.sigma_test_cidr_next599(jsonb,timestamptz,timestamptz,integer[],bigint,bigint)
    from public,adlog_user,adlog_storage_worker;
grant execute on function public.sigma_test_cidr_next599(jsonb,timestamptz,timestamptz,integer[],bigint,bigint)
    to adlog_semantic_worker;

reset role;
insert into public.schema_migrations(version,name) values(599,'sigma_cidr_history');
commit;
