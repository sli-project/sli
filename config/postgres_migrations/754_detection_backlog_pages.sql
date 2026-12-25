begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_detection_backlog_pages754'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=753 and name='folder_audit_agent_server')
       or exists(select 1 from public.schema_migrations where version>=754) then
        raise exception 'detection_backlog_pages754_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- A backlog is read oldest first in pages the producer accepts. The page is cut while
-- the reader still holds only keys: proof and document are paid for the taken rows only.
do $patch$
declare
    reader regprocedure := 'public.short_t109_events337(jsonb,timestamptz,timestamptz)'::regprocedure;
    body text := pg_get_functiondef(reader);
    start_at integer := strpos(body,'    if p_start is null then');
    end_at integer := strpos(body,'    end if; -- pending678');
    from_at integer;
    allowed_at integer := strpos(body,E'\n        ), allowed as (');
    filters text;
begin
    if start_at=0 or end_at<=start_at or allowed_at<=start_at or allowed_at>=end_at then
        raise exception 'detection_backlog_pages754_reader_shape';
    end if;
    from_at := start_at+strpos(substr(body,start_at),'from public.event_hot h')-1;
    filters := rtrim(substr(body,from_at,allowed_at-from_at), E' \n\r\t');
    if from_at<=start_at or from_at>=allowed_at
       or strpos(filters,'seen.scope_json=s and seen.native_id=h.event_id::text')=0 then
        raise exception 'detection_backlog_pages754_filter_shape';
    end if;
    -- A row without proof is passed over and does not count, so it never fills a page.
    -- 4 MiB: canonical JSON writes 2 bytes of Cyrillic as 6 characters, so at most 3x = 12 MiB, plus 10000 row envelopes, under 16 MiB.
    execute overlay(body placing $head$    if p_start is null then
        declare
            item record;
            taken integer := 0;
            size bigint := 0;
            cut boolean := false;
        begin
            for item in
                select h as hot
                $head$||filters||$tail$
                order by h.time_created_utc,h.event_id
            loop
                continue when not public.short_ref_allowed337(s,(item.hot).event_id::text,encode((item.hot).source_sha256,'hex'));
                source_xml := public.short_event_document337(item.hot)::text;
                size := size+octet_length(source_xml);
                if taken>0 and (taken>=10000 or size>4194304) then
                    cut := true;
                    exit;
                end if;
                taken := taken+1;
                native_id := (item.hot).event_id::text;
                event_id := (item.hot).event_kind;
                occurred_at_utc := (item.hot).time_created_utc;
                sha256 := encode((item.hot).source_sha256,'hex');
                collection_scope_id := '';
                document := null;
                return next;
            end loop;
            -- Tells the reader in this transaction that more is waiting.
            perform set_config('sli.t109_page_cut',case when cut then '1' else '' end,true);
        end;
        return;
$tail$ from start_at for end_at-start_at);
end $patch$;
-- The reader asks for custom plans and nested functions inherit that: the proof was
-- planned again for every row, over every partition.
alter function public.short_ref_allowed337(jsonb,text,text) set plan_cache_mode='force_generic_plan';
-- 568 planned the signal's evidence check anew for every signal, most of a second each.
-- A generic plan still prunes partitions by the evidence time bounds when it runs.
alter function public.qw_signal_evidence_allowed_v228(jsonb,boolean) set plan_cache_mode='force_generic_plan';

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
    if p_start is null and coalesce(current_setting('sli.t109_page_cut',true),'')<>'1' then
        insert into public.t109_read_position707 as p(scope_json,after_event_id,full_read_at)
        values(s,greatest(coalesce(head,0)-200000,0),statement_timestamp())
        on conflict(scope_json) do update set after_event_id=excluded.after_event_id,
            full_read_at=case when p.full_read_at>statement_timestamp()-interval '1 hour'
                then p.full_read_at else excluded.full_read_at end;
    end if;
end $$;

reset role;
insert into public.schema_migrations(version,name) values(754,'detection_backlog_pages');
commit;
