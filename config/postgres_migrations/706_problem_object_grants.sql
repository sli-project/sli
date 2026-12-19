begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_problem_object_grants706'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=688 and name='problem_object_links')
       or exists(select 1 from public.schema_migrations where version>=706) then
        raise exception 'problem_object_grants706_preflight' using errcode='55000';
    end if;
end $$;

-- 688 granted these rights as adlog_user. Where another role owns the tables PostgreSQL
-- only warned, so every link failed with 42501. Grant as the actual owner and verify.
do $$
declare
    owner_name name;
    starting_role text := current_setting('role');
begin
    select pg_get_userbyid(relowner) into owner_name from pg_class where oid='public.finding_entities'::regclass;
    perform set_config('role',owner_name,true);
    grant select(id),update(entity_id),insert(finding_id,entity_id,entity_type,entity_role,display_name)
        on public.finding_entities to adlog_storage_owner;
    grant usage on sequence public.finding_entities_id_seq to adlog_storage_owner;
    perform set_config('role',starting_role,true);
    select pg_get_userbyid(relowner) into owner_name from pg_class where oid='public.domains'::regclass;
    perform set_config('role',owner_name,true);
    grant select(domain_sid) on public.domains to adlog_storage_owner;
    perform set_config('role',starting_role,true);
    if not has_column_privilege('adlog_storage_owner','public.finding_entities','id','SELECT')
       or not has_column_privilege('adlog_storage_owner','public.finding_entities','entity_id','UPDATE')
       or not has_column_privilege('adlog_storage_owner','public.finding_entities','finding_id','INSERT')
       or not has_column_privilege('adlog_storage_owner','public.domains','domain_sid','SELECT')
       or not has_sequence_privilege('adlog_storage_owner','public.finding_entities_id_seq','USAGE') then
        raise exception 'problem_object_grants706_rights' using errcode='42501';
    end if;
end $$;

set local role adlog_storage_owner;
do $patch$
declare
    resolver regprocedure := 'public.problem_object688(bigint,text,text,text,text)'::regprocedure;
    linker regprocedure := 'public.link_problem_objects688()'::regprocedure;
    body text := pg_get_functiondef(resolver);
    old_part text;
begin
    -- The view aggregates every merged entity and cannot be probed by key.
    old_part := 'join public.entities_v2_active e on e.id=c.entity_id and e.domain_id=p_domain';
    if array_length(string_to_array(body,old_part),1)<>2 then
        raise exception 'problem_object_grants706_resolver_shape';
    end if;
    execute replace(body,old_part,$sql$join public.entities_v2 e on e.id=c.entity_id and e.domain_id=p_domain
        and not exists(select 1 from public.entity_identity_merges_v2 merged where merged.source_entity_id=e.id)$sql$);

    -- The NetBIOS name of a domain can be unknown. A SID issued by the domain
    -- identifies its principal without that name.
    body := pg_get_functiondef(linker);
    old_part := $sql$bool_or(coalesce(lower(proof.realm),'') not in ('','-','n/a',coalesce(lower(d.netbios_name),''),lower(d.fqdn)))$sql$;
    if array_length(string_to_array(body,old_part),1)<>2 then
        raise exception 'problem_object_grants706_realm_shape';
    end if;
    body := replace(body,old_part,$sql$bool_or(coalesce(lower(proof.realm),'') not in ('','-','n/a',coalesce(lower(d.netbios_name),''),lower(d.fqdn))
                    and not coalesce(starts_with(lower(proof.sid),lower(d.domain_sid)||'-'),false))$sql$);
    old_part := $sql$coalesce(lower(e.target_domain_name),'') in ('','-','n/a',lower(d.netbios_name),lower(d.fqdn)) as local_account$sql$;
    if array_length(string_to_array(body,old_part),1)<>2 then
        raise exception 'problem_object_grants706_account_shape';
    end if;
    execute replace(body,old_part,$sql$(coalesce(lower(e.target_domain_name),'') in ('','-','n/a',lower(d.netbios_name),lower(d.fqdn))
                    or coalesce(starts_with(lower(e.target_user_sid),lower(d.domain_sid)||'-'),false)) as local_account$sql$);
end $patch$;

insert into public.problem_queue_pending543(finding_id)
select w.finding_id from public.problem_queue_evidence443 w join public.findings f on f.id=w.finding_id
where cardinality(w.domain_ids)=1 and f.status not in ('closed','false_positive')
    and (f.rule_code in ('semantic.qw.password-brute-force','semantic.qw.password-success','semantic.qw.password-spray')
        or exists(select 1 from public.finding_entities l where l.finding_id=f.id and l.entity_id is null))
order by w.finding_id on conflict do nothing;

reset role;
insert into public.schema_migrations(version,name) values(706,'problem_object_grants');
commit;
