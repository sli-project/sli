begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_detection_backlog_pages754'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=754 and name='detection_backlog_pages')
       or exists(select 1 from public.schema_migrations where version>754) then
        raise exception 'detection_backlog_pages754_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
do $patch$
declare
    reader regprocedure := 'public.short_t109_events337(jsonb,timestamptz,timestamptz)'::regprocedure;
    body text := pg_get_functiondef(reader);
    start_at integer := strpos(body,'    if p_start is null then');
    end_at integer := strpos(body,'    end if; -- pending678');
    from_at integer;
    order_at integer := strpos(body,E'\n                order by h.time_created_utc,h.event_id\n            loop');
    filters text;
begin
    if start_at=0 or order_at<=start_at or end_at<=order_at then
        raise exception 'detection_backlog_pages754_rollback_reader_shape';
    end if;
    from_at := start_at+strpos(substr(body,start_at),'from public.event_hot h')-1;
    filters := substr(body,from_at,order_at-from_at);
    execute overlay(body placing $head$    if p_start is null then
        return query
        with pending678 as materialized (
            select h.time_created_utc,h.event_id,h.source_sha256
            $head$||filters||$tail$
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
$tail$ from start_at for end_at-start_at);
end $patch$;
alter function public.short_ref_allowed337(jsonb,text,text) reset plan_cache_mode;
alter function public.qw_signal_evidence_allowed_v228(jsonb,boolean) set plan_cache_mode='force_custom_plan';
create or replace function public.read_t109_native(s jsonb,p_start timestamptz default null,p_end timestamptz default null)
returns table(native_id text,event_id integer,occurred_at_utc timestamptz,sha256 text,source_xml text,collection_scope_id text,document jsonb)
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare
    head bigint;
begin
    if p_start is null then
        select max(h.event_id) into head from public.event_hot h;
    end if;
    return query select * from public.short_t109_events337(s,p_start,p_end);
    if p_start is null then
        insert into public.t109_read_position707 as p(scope_json,after_event_id,full_read_at)
        values(s,greatest(coalesce(head,0)-200000,0),statement_timestamp())
        on conflict(scope_json) do update set after_event_id=excluded.after_event_id,
            full_read_at=case when p.full_read_at>statement_timestamp()-interval '1 hour'
                then p.full_read_at else excluded.full_read_at end;
    end if;
end $$;
reset role;
delete from public.schema_migrations where version=754 and name='detection_backlog_pages';
commit;
