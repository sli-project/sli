begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_t109_unseen_before_proof678'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=665 and name='dc_print_driver')
       or exists(select 1 from public.schema_migrations where version>=678) then
        raise exception 't109_unseen_before_proof678_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Reuse the installed DC predicates, including extensions to the event list.
-- Keep the original query intact for replay with a lower time bound.
do $patch$
declare
    reader regprocedure := 'public.short_t109_events337(jsonb,timestamptz,timestamptz)'::regprocedure;
    body text := pg_get_functiondef(reader);
    binding constant text := 'perform public.password_v2_source_binding(s);';
    start_at integer := strpos(body,'from public.event_hot h');
    proof_at integer := strpos(body,'and public.short_ref_allowed337(s,h.event_id::text,encode(h.source_sha256,''hex''))');
    filters text;
begin
    if strpos(body,binding)=0 or start_at=0 or proof_at<=start_at
       or strpos(body,'pending678')<>0 then
        raise exception 't109_unseen_before_proof678_reader_shape';
    end if;
    filters := rtrim(substr(body,start_at,proof_at-start_at), E' \n\r\t');
    if strpos(filters,'seen.scope_json=s and seen.native_id=h.event_id::text')=0 then
        raise exception 't109_unseen_before_proof678_seen_shape';
    end if;
    -- Only the narrow pending keys cross the materialization boundary. Check
    -- their hashes before limiting, then fetch documents by the full hot PK.
    execute replace(body,binding,binding||$fast$
    if p_start is null then
        return query
        with pending678 as materialized (
            select h.time_created_utc,h.event_id,h.source_sha256
            $fast$||filters||$fast$
        ), allowed as (
            select p.time_created_utc,p.event_id
            from pending678 p
            where public.short_ref_allowed337(s,p.event_id::text,encode(p.source_sha256,'hex'))
            order by p.time_created_utc,p.event_id limit 10001
        )
        select h.event_id::text,h.event_kind,h.time_created_utc,encode(h.source_sha256,'hex'),
            public.short_event_document337(h)::text,''::text,null::jsonb
        from allowed a join public.event_hot h
          on h.time_created_utc=a.time_created_utc and h.event_id=a.event_id
        order by h.time_created_utc,h.event_id;
        return;
    end if; -- pending678
$fast$);
end $patch$;
reset role;
insert into public.schema_migrations(version,name) values(678,'t109_unseen_before_proof');
commit;
