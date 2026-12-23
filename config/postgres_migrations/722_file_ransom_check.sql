begin;
select pg_advisory_xact_lock(hashtext('sli_file_ransom_check722'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=720 and name='file_outside_hours')
       or exists(select 1 from public.schema_migrations where version>=722) then
        raise exception 'file_ransom_check722_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- A checkpoint can contain many episodes. Probe only members eligible for this check.
create index file_ransom_check722_episode on public.semantic_file_ransom_members(episode_key)
    where evaluation_mode='enabled' and exclusion_json is null;

create function public.file_ransom_check722(p_id bigint,p_domains bigint[],p_check text)
returns boolean language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    select exists (
        select 1
        from public.semantic_finding_publications p
        join public.semantic_security_scenarios s on s.scenario_id=p.scenario_id and s.scenario_kind='qw.file-ransom'
        join public.semantic_file_ransom_episodes e on e.episode_key=s.strict_keys_json->>'episode'
            and e.entity_key=s.strict_keys_json->>'entity'
        join public.semantic_file_ransom_members m on m.episode_key=e.episode_key
            and m.scope_json=e.scope_json and m.checkpoint_key=e.checkpoint_key
        join sli_plugin_file_audit.rule_results r on r.result_id=m.result_id
            and r.source_instance_id=m.scope_json->>'source_instance_id'
            and r.collection_scope_id=m.scope_json->>'collection_scope_id'
        where p.finding_id=p_id and (p_domains is null or public.semantic_finding_in_domains_v265(p_id,p_domains))
          and m.evaluation_mode='enabled' and m.exclusion_json is null
          and r.conclusion_state='observed' and r.rule_code=case p_check
              when 'write' then 'file-audit.mass-write' when 'delete' then 'file-audit.mass-delete' end
    )
$$;

revoke all on function public.file_ransom_check722(bigint,bigint[],text) from public;
grant execute on function public.file_ransom_check722(bigint,bigint[],text) to adlog_user;
insert into public.schema_migrations(version,name) values(722,'file_ransom_check');
reset role;
commit;
