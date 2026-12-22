begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_file_alert_facts714'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=713 and name='file_audit_problem_domain')
       or exists(select 1 from public.schema_migrations where version>=714) then
        raise exception 'file_alert_facts714_preflight' using errcode='55000';
    end if;
end $$;

set local role adlog_storage_owner;
-- Names for the message about a mass file change. The problem comes only from the job's own live lease.
-- The account rule repeats FileAuditAdEnrichment.AccountAtSql; the recipient never gets the SID.
create function public.notification_file_ransom_facts_714(p_job uuid,p_lease uuid,p_domains bigint[],p_identity boolean,p_technical boolean)
returns jsonb language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    select jsonb_build_object('files',p.facts->'files','minutes',p.facts->'minutes',
        'share',case when p_technical then p.facts->>'share' end,
        'folder',case when p_technical then p.facts->>'folder' end,
        'actor',case when p_identity then left(name.account,256) end,
        'computer',case when p_identity then (
            select case when count(distinct nullif(agent.registration_host_name,''))=1
                then left(min(nullif(agent.registration_host_name,'')),240) end
            from public.semantic_finding_publications published
            join public.semantic_security_scenarios scenario on scenario.scenario_id=published.scenario_id
                and scenario.scenario_kind='qw.file-ransom'
            join public.semantic_file_ransom_episodes episode on episode.episode_key=scenario.strict_keys_json->>'episode'
                and episode.entity_key=scenario.strict_keys_json->>'entity'
            join public.semantic_file_ransom_members member using(episode_key)
            join sli_plugin_file_audit.rule_results rr on rr.result_id=member.result_id
            join public.sli_agents agent on agent.id=rr.agent_id
            where published.finding_id=p.finding_id) end)
    from public.notification_alert_finding(p_job,p_lease) brief
    cross join lateral public.file_ransom_problem_facts462(array[(brief->>'id')::bigint],p_domains) p
    cross join lateral (select p.facts->>'subject_sid' as sid,
        (p.facts->>'account_at')::timestamptz as observed_at) a
    cross join lateral (
        select case when count(distinct concat(d.fqdn,chr(92),v.attributes_json#>>'{attributes,sam_account_name}'))=1
            then min(concat(d.fqdn,chr(92),v.attributes_json#>>'{attributes,sam_account_name}')) end as account
        from public.domains d
        join public.ad_context_entity_aliases alias on alias.domain_id=d.id and alias.alias_type='object_sid'
            and alias.normalized_value=lower(a.sid)
        join public.ad_context_entity_versions v on v.entity_id=alias.entity_id
        join public.ad_context_runs run on run.run_id=v.source_run_id and run.status='completed'
        where lower(d.domain_sid)=lower(regexp_replace(a.sid,'-[0-9]+$',''))
          and nullif(d.fqdn,'') is not null and v.source_section='directory_accounts'
          and v.valid_from_utc<=a.observed_at and (v.valid_to_utc is null or v.valid_to_utc>a.observed_at)
          and nullif(v.attributes_json#>>'{attributes,sam_account_name}','') is not null
    ) name
    where brief->>'rule_code'='semantic.qw.file-ransom'
$$;
revoke all on function public.notification_file_ransom_facts_714(uuid,uuid,bigint[],boolean,boolean) from public;
grant execute on function public.notification_file_ransom_facts_714(uuid,uuid,bigint[],boolean,boolean) to adlog_notification_worker;

insert into public.schema_migrations(version,name) values(714,'file_alert_facts');
reset role;
commit;
