-- Build the replacement partitioned index before switching the reader.
begin;
select pg_advisory_xact_lock(hashtext('sli_compact_detection_witness468'));
set local lock_timeout='3s';
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=466 and name='file_action_groups')
       or exists(select 1 from public.schema_migrations where version>=468)
       or to_regclass('public.event_hot_detection_witness451') is null then
        raise exception 'compact_detection_witness468_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
create index event_hot_detection_witness468 on public.event_hot
    ((pg_catalog.jsonb_hash_extended(method->'$origin',0)),(pg_catalog.jsonb_hash_extended(coalesce(method->'$channel','null'::jsonb),0)))
    where source_sha256 is not null and method#>>'{$origin,plugin_id}'='sli.windows.ad-dc';
do $$ begin
    if not exists(select 1 from pg_index where indexrelid='public.event_hot_detection_witness468'::regclass
        and indrelid='public.event_hot'::regclass and indisvalid and indisready) then
        raise exception 'compact_detection_witness468_invalid_index' using errcode='55000';
    end if;
end $$;

-- The hashed keys narrow the index probe. The exact origin and channel still authorize the witness.
create or replace function public.detection_catalog_witness451(p_partition regclass,p_origin jsonb,p_channel jsonb,p_hot boolean)
returns boolean language plpgsql stable set search_path=pg_catalog,pg_temp as $$
declare partition_name text; present boolean;
begin
    select format('%I.%I',n.nspname,c.relname) into partition_name
    from pg_class c join pg_namespace n on n.oid=c.relnamespace where c.oid=p_partition;
    if not found then return false; end if;
    execute format($query$select exists(select 1 from only %s h
        where h.method->'$origin'=$1 and coalesce(h.method->'$channel','null'::jsonb)=$2
          and h.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc' %s)$query$,
        partition_name,case when p_hot then $hot$and h.source_sha256 is not null
          and pg_catalog.jsonb_hash_extended(h.method->'$origin',0)=pg_catalog.jsonb_hash_extended($1,0)
          and pg_catalog.jsonb_hash_extended(coalesce(h.method->'$channel','null'::jsonb),0)=pg_catalog.jsonb_hash_extended($2,0)$hot$ else '' end)
        into present using p_origin,p_channel;
    return present;
exception when undefined_table then return false;
end $$;
drop index public.event_hot_detection_witness451;
insert into public.schema_migrations(version,name) values(468,'compact_detection_witness');
commit;
