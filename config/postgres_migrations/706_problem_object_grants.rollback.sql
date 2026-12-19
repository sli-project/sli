begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_problem_object_grants706'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=706 and name='problem_object_grants')
       or exists(select 1 from public.schema_migrations where version>706) then
        raise exception 'problem_object_grants706_rollback_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
do $patch$
declare
    resolver text := pg_get_functiondef('public.problem_object688(bigint,text,text,text,text)'::regprocedure);
    linker text := pg_get_functiondef('public.link_problem_objects688()'::regprocedure);
    new_resolver constant text := $sql$join public.entities_v2 e on e.id=c.entity_id and e.domain_id=p_domain
        and not exists(select 1 from public.entity_identity_merges_v2 merged where merged.source_entity_id=e.id)$sql$;
    new_realm constant text := $sql$bool_or(coalesce(lower(proof.realm),'') not in ('','-','n/a',coalesce(lower(d.netbios_name),''),lower(d.fqdn))
                    and not coalesce(starts_with(lower(proof.sid),lower(d.domain_sid)||'-'),false))$sql$;
    new_local constant text := $sql$(coalesce(lower(e.target_domain_name),'') in ('','-','n/a',lower(d.netbios_name),lower(d.fqdn))
                    or coalesce(starts_with(lower(e.target_user_sid),lower(d.domain_sid)||'-'),false)) as local_account$sql$;
begin
    if array_length(string_to_array(resolver,new_resolver),1)<>2
       or array_length(string_to_array(linker,new_realm),1)<>2
       or array_length(string_to_array(linker,new_local),1)<>2 then
        raise exception 'problem_object_grants706_rollback_shape';
    end if;
    execute replace(resolver,new_resolver,'join public.entities_v2_active e on e.id=c.entity_id and e.domain_id=p_domain');
    execute replace(replace(linker,new_realm,$sql$bool_or(coalesce(lower(proof.realm),'') not in ('','-','n/a',coalesce(lower(d.netbios_name),''),lower(d.fqdn)))$sql$),new_local,$sql$coalesce(lower(e.target_domain_name),'') in ('','-','n/a',lower(d.netbios_name),lower(d.fqdn)) as local_account$sql$);
end $patch$;
reset role;
-- The finding_entities rights belong to 688 and its rollback. Keep them and the links.
do $$
declare
    owner_name name;
    starting_role text := current_setting('role');
begin
    select pg_get_userbyid(relowner) into owner_name from pg_class where oid='public.domains'::regclass;
    perform set_config('role',owner_name,true);
    revoke select(domain_sid) on public.domains from adlog_storage_owner;
    perform set_config('role',starting_role,true);
end $$;
delete from public.schema_migrations where version=706 and name='problem_object_grants';
commit;
