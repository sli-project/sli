begin;
select pg_advisory_xact_lock(hashtext('sli_storage_v2_admission_renewal580'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=579 and name='agent_update_not_tamper')
       or exists(select 1 from public.schema_migrations where version>=580) then
        raise exception 'storage_v2_admission_renewal580_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create function public.storage_v2_admission_timestamp580(value timestamptz) returns text
language sql stable strict set search_path=pg_catalog,pg_temp as $$
    select to_char(value at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS')
        || case when micros='000000' then '' else '.'||micros end || '+00:00'
    from to_char(value at time zone 'UTC', 'US') as micros
$$;

-- The installer and DirectRuntimeAuthorization hash compact, sorted UTF-8 JSON.
-- File-audit canonicalization escapes non-ASCII characters and changes those bytes.
create function public.storage_v2_admission_canonical580(p jsonb, depth integer default 0) returns text
language plpgsql immutable strict set search_path=pg_catalog,pg_temp as $$
declare result text;
begin
    if depth>16 or octet_length(p::text)>98304 then
        raise exception 'storage_v2_admission_content_invalid';
    end if;
    case jsonb_typeof(p)
    when 'object' then
        select '{'||coalesce(string_agg(to_jsonb(key)::text||':'||
            public.storage_v2_admission_canonical580(value,depth+1),',' order by key collate "C"),'')||'}'
        into result from jsonb_each(p);
    when 'array' then
        select '['||coalesce(string_agg(public.storage_v2_admission_canonical580(value,depth+1),
            ',' order by ordinal),'')||']' into result from jsonb_array_elements(p) with ordinality a(value,ordinal);
    when 'number' then
        if p::text !~ '^-?(0|[1-9][0-9]*)$' or abs((p::text)::numeric)>9007199254740991 then
            raise exception 'storage_v2_admission_content_invalid';
        end if;
        result:=p::text;
    else
        result:=p::text;
    end case;
    if octet_length(result)>49152 then raise exception 'storage_v2_admission_content_invalid'; end if;
    return result;
end $$;

create function public.renew_storage_v2_admission580() returns boolean
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare
    admission public.storage_v2_runtime_authorizations%rowtype;
    payload jsonb;
    checked_at timestamptz := clock_timestamp();
    lifetime interval;
    renewed_expiry timestamptz;
begin
    select * into admission from public.storage_v2_runtime_authorizations
    where singleton and route='v2' and authority='storage-v2-fresh-bootstrap/v1'
      and authorized_by='sli-native-installer' and revoked_at is null
      and evidence->>'kind'='fresh-event-store' and evidence->>'version'='1'
      and isfinite(authorized_at) and isfinite(expires_at)
      and expires_at>checked_at and checked_at-authorized_at >= expires_at-checked_at
    for update skip locked;
    if not found then return false; end if;

    payload := jsonb_build_object('route',admission.route,'authority',admission.authority,
        'preflight_digest',admission.preflight_digest,'archive_root',admission.archive_root,
        'evidence',admission.evidence,'authorized_by',admission.authorized_by,
        'authorized_at',public.storage_v2_admission_timestamp580(admission.authorized_at),
        'expires_at',public.storage_v2_admission_timestamp580(admission.expires_at));
    begin
        if admission.authorization_digest <> encode(sha256(convert_to(
                public.storage_v2_admission_canonical580(payload),'UTF8')),'hex') then
            return false;
        end if;
    exception when raise_exception then
        if sqlerrm = 'storage_v2_admission_content_invalid' then return false; end if;
        raise;
    end;

    checked_at := clock_timestamp();
    if checked_at >= admission.expires_at then return false; end if;
    lifetime := admission.expires_at-admission.authorized_at;
    renewed_expiry := ((checked_at at time zone 'UTC')+lifetime) at time zone 'UTC';
    payload := payload || jsonb_build_object('authorized_at',public.storage_v2_admission_timestamp580(checked_at),
                                              'expires_at',public.storage_v2_admission_timestamp580(renewed_expiry));
    update public.storage_v2_runtime_authorizations
    set authorized_at=checked_at, expires_at=renewed_expiry,
        authorization_digest=encode(sha256(convert_to(public.storage_v2_admission_canonical580(payload),'UTF8')),'hex')
    where singleton;
    return true;
end $$;

revoke all on function public.storage_v2_admission_timestamp580(timestamptz) from public;
revoke all on function public.storage_v2_admission_canonical580(jsonb,integer) from public;
revoke all on function public.renew_storage_v2_admission580() from public;
grant execute on function public.renew_storage_v2_admission580() to adlog_user;

insert into public.schema_migrations(version,name) values(580,'storage_v2_admission_renewal');
commit;
