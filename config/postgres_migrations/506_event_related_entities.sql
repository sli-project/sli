begin;
select pg_advisory_xact_lock(hashtext('sli_event_related_entities506'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=502 and name='password_success_evidence')
       or exists(select 1 from public.schema_migrations where version>=506) then
        raise exception 'event_related_entities506_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Use the same case folding and JSON array handling as entity_event_keys339.
create function public.event_entity_alias_keys506(attributes jsonb)
returns text[] language sql immutable strict set search_path=pg_catalog,pg_temp as $$
    select array(
        select lower(a.value)
        from jsonb_array_elements_text(case when jsonb_typeof(attributes->'identity_aliases')='array'
            then attributes->'identity_aliases' else '[]'::jsonb end) a(value)
        where a.value is not null and a.value<>''
    )
$$;
revoke all on function public.event_entity_alias_keys506(jsonb) from public;
-- Entity writers maintain the expression index when updating alias metadata.
grant execute on function public.event_entity_alias_keys506(jsonb) to adlog_storage_worker,adlog_context_worker;

create index event_entity_detail_alias506 on public.entity_details_v2
    using gin (public.event_entity_alias_keys506(attributes_json));
create index event_entity_merge_key506 on public.entity_identity_merges_v2 (lower(source_natural_key));

-- Reverse the short-event key lookup while keeping private alias and merge
-- metadata behind a read-only definer, as in entity_event_keys339.
create function public.event_entities_by_key506(p_domain bigint,p_key text)
returns table(id integer,entity_type_id integer,natural_key text,display_name text)
language sql stable strict security definer rows 4 set search_path=pg_catalog,pg_temp as $$
    with matches as materialized (
        select e.id from public.entities_v2 e where lower(e.natural_key)=p_key
        union select m.target_entity_id from public.entity_identity_merges_v2 m where lower(m.source_natural_key)=p_key
        union select public.resolve_entity_identity_v2(d.entity_id) from public.entity_details_v2 d
            where public.event_entity_alias_keys506(d.attributes_json) @> array[p_key]
        union select a.entity_id::integer from public.ad_context_entity_aliases a
            where a.domain_id=p_domain and a.alias_type='object_sid'
              and p_key like 'sid:s-1-%' and a.normalized_value=substr(p_key,5)
    )
    select e.id,e.entity_type_id,e.natural_key,e.display_name
    from matches m join public.entities_v2 e on e.id=m.id
    where (e.domain_id is null or e.domain_id=p_domain) and public.entity_v2_is_active(e.id)
$$;
revoke all on function public.event_entities_by_key506(bigint,text) from public;
grant execute on function public.event_entities_by_key506(bigint,text) to adlog_user;

insert into public.schema_migrations(version,name) values(506,'event_related_entities');
commit;
