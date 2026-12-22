begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_file_audit_problem_domain713'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=711 and name='file_decoy_pending')
       or exists(select 1 from public.schema_migrations where version>=713) then
        raise exception 'file_audit_problem_domain713_preflight' using errcode='55000';
    end if;
end $$;

set local role adlog_storage_owner;
CREATE OR REPLACE FUNCTION public.semantic_finding_in_domains_v265(p_finding bigint, p_domains bigint[])
 RETURNS boolean
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare
    allowed boolean;
    has_native boolean;
    has_snapshot boolean;
    has_directory boolean;
begin
    if p_finding is null then
        return false;
    end if;

    select
        coalesce(bool_or(storage_kind not in ('core_event','file_audit_snapshot','ad_directory_observation')),false),
        coalesce(bool_or(storage_kind='file_audit_snapshot'),false),
        coalesce(bool_or(storage_kind='ad_directory_observation'),false)
    into has_native,has_snapshot,has_directory
    from public.finding_evidence_refs
    where finding_id=p_finding and storage_kind is distinct from 'core_event';

    if not has_native and not has_snapshot and not has_directory then
        if cardinality(p_domains)=1 and array_lower(p_domains,1)=1 and p_domains[1] is not null then
            return exists(select 1 from public.finding_event_copies337 where finding_id=p_finding)
                and not exists(select 1 from public.finding_event_copies337 where finding_id=p_finding and domain_id<p_domains[1])
                and not exists(select 1 from public.finding_event_copies337 where finding_id=p_finding and domain_id>p_domains[1]);
        end if;
        return exists(select 1 from public.finding_event_copies337 where finding_id=p_finding)
            and not exists(
                select 1 from public.finding_event_copies337
                where finding_id=p_finding
                  and (domain_id is null or (p_domains is not null and coalesce(domain_id=any(p_domains),false) is not true)));
    end if;

    if not has_native and not has_snapshot and has_directory then
        select count(*)>0 and coalesce(bool_and(domain_id is not null and (p_domains is null or domain_id=any(p_domains))),false)
        into allowed
        from (
            select c.domain_id from public.finding_event_copies337 c where c.finding_id=p_finding
            union all
            select case when proof.sha256=ref.sha256 then run.domain_id end
            from public.finding_evidence_refs ref
            left join public.ad_context_evidence evidence on evidence.id=ref.native_id::bigint
            left join public.ad_context_runs run on run.run_id=evidence.source_run_id
            left join lateral public.identity_snapshot_rows_v301(jsonb_build_object('plugin_id',ref.plugin_id,
                'source_instance_id',ref.source_instance_id,'source_generation',ref.source_generation,
                'collection_scope_id',ref.collection_scope_id),array[ref.native_id::bigint]) proof on true
            where ref.finding_id=p_finding and ref.storage_kind='ad_directory_observation'
        ) evidence_domains;
        return allowed;
    end if;

    if has_native and not has_snapshot and not has_directory then
        with scope_domains as materialized (
            select scopes.*,
                case when count(distinct b.agent_id)=1 then min(b.agent_id::text)::uuid end as agent_id,
                bool_or(host.by_id) as by_id,
                count(distinct server.domain_id) as name_domains,
                min(server.domain_id) as name_domain,
                bool_and(server.domain_id is not null) filter (where not host.by_id) as names_known
            from (
                select distinct installation_id,plugin_id,source_instance_id,source_generation,collection_scope_id,storage_kind
                from public.finding_evidence_refs
                where finding_id=p_finding
                  and storage_kind not in ('core_event','file_audit_snapshot','ad_directory_observation')
            ) scopes
            left join public.finding_evidence_source_bindings b
              on b.installation_id=scopes.installation_id and b.plugin_id=scopes.plugin_id
             and b.source_instance_id=scopes.source_instance_id and b.source_generation=scopes.source_generation
             and b.collection_scope_id=scopes.collection_scope_id and b.storage_kind=scopes.storage_kind
            left join public.file_audit_source_hosts624 receipt_hosts
              on b.agent_id is not null and b.plugin_id='sli.file-audit'
             and receipt_hosts.agent_id=b.agent_id and receipt_hosts.source_instance_id=b.source_instance_id
             and receipt_hosts.source_generation=b.source_generation
            -- The agent sends the source id as packet header when its configuration has no source_name.
            cross join lateral (select coalesce(receipt_hosts.source_host=lower(b.source_instance_id),false) as by_id) host
            left join public.servers server
              on not host.by_id
             and (lower(server.hostname)=receipt_hosts.source_host or lower(server.fqdn)=receipt_hosts.source_host)
            group by scopes.installation_id,scopes.plugin_id,scopes.source_instance_id,scopes.source_generation,scopes.collection_scope_id,scopes.storage_kind
        ), native_domains as materialized (
            select scoped.*,
                case
                    when not scoped.by_id then
                        case when scoped.name_domains=1 and scoped.names_known then scoped.name_domain end
                    when scoped.names_known is not false and (scoped.name_domains=0
                        or (scoped.name_domains=1 and scoped.name_domain=source_server.domain_id)) then source_server.domain_id
                end as domain_id
            from scope_domains scoped
            -- One lookup for a scope, by the agent of the evidence itself: a replaced or disabled agent keeps its old problems.
            -- A server of another role with the same name is not the agent's own server.
            left join lateral (
                select public.file_audit_server_domain_709(scoped.agent_id,null) as domain_id
                where scoped.by_id and exists(
                    select 1 from public.sli_agents a
                    left join public.sli_agent_module_bindings dc on dc.agent_id=a.id and dc.module_id='sli.windows.ad-dc'
                    join public.servers own on lower(coalesce(a.registration_host_name,dc.source_name))
                        in (lower(own.hostname),lower(own.fqdn))
                    where a.id=scoped.agent_id and own.is_active
                      and own.role=coalesce(a.machine_role,'domain_controller'))
                offset 0
            ) source_server on true
        ), evidence_domains as (
            select c.domain_id from public.finding_event_copies337 c where c.finding_id=p_finding
            union all
            select case when o.evidence_key is not null then domains.domain_id end
            from public.finding_evidence_refs ref
            left join native_domains domains on domains.installation_id=ref.installation_id
              and domains.plugin_id=ref.plugin_id and domains.source_instance_id=ref.source_instance_id
              and domains.source_generation=ref.source_generation and domains.collection_scope_id=ref.collection_scope_id
              and domains.storage_kind=ref.storage_kind
            left join sli_plugin_file_audit.observations o on o.evidence_key=ref.native_id and o.agent_id=domains.agent_id
              and o.source_instance_id=ref.source_instance_id and o.generation=ref.source_generation and o.payload_sha256=ref.sha256
            where ref.finding_id=p_finding
              and ref.storage_kind not in ('core_event','file_audit_snapshot','ad_directory_observation')
        )
        select count(*)>0 and coalesce(bool_and(domain_id is not null and (p_domains is null or domain_id=any(p_domains))),false)
          into allowed from evidence_domains;
        return allowed;
    end if;

    with scope_domains as materialized (
        select scopes.*,
            case when count(distinct b.agent_id)=1 then min(b.agent_id::text)::uuid end as agent_id,
            bool_or(host.by_id) as by_id,
            count(distinct server.domain_id) as name_domains,
            min(server.domain_id) as name_domain,
            bool_and(server.domain_id is not null) filter (where not host.by_id) as names_known
        from (
            select distinct installation_id,plugin_id,source_instance_id,source_generation,collection_scope_id,storage_kind
            from public.finding_evidence_refs
            where has_native and finding_id=p_finding
              and storage_kind not in ('core_event','file_audit_snapshot','ad_directory_observation')
        ) scopes
        left join public.finding_evidence_source_bindings b
          on b.installation_id=scopes.installation_id and b.plugin_id=scopes.plugin_id
         and b.source_instance_id=scopes.source_instance_id and b.source_generation=scopes.source_generation
         and b.collection_scope_id=scopes.collection_scope_id and b.storage_kind=scopes.storage_kind
        left join public.file_audit_source_hosts624 receipt_hosts
          on b.agent_id is not null and b.plugin_id='sli.file-audit'
         and receipt_hosts.agent_id=b.agent_id and receipt_hosts.source_instance_id=b.source_instance_id
         and receipt_hosts.source_generation=b.source_generation
        -- The agent sends the source id as packet header when its configuration has no source_name.
        cross join lateral (select coalesce(receipt_hosts.source_host=lower(b.source_instance_id),false) as by_id) host
        left join public.servers server
          on not host.by_id
         and (lower(server.hostname)=receipt_hosts.source_host or lower(server.fqdn)=receipt_hosts.source_host)
        group by scopes.installation_id,scopes.plugin_id,scopes.source_instance_id,scopes.source_generation,scopes.collection_scope_id,scopes.storage_kind
    ), native_domains as materialized (
        select scoped.*,
            case
                when not scoped.by_id then
                    case when scoped.name_domains=1 and scoped.names_known then scoped.name_domain end
                when scoped.names_known is not false and (scoped.name_domains=0
                    or (scoped.name_domains=1 and scoped.name_domain=source_server.domain_id)) then source_server.domain_id
            end as domain_id
        from scope_domains scoped
        -- One lookup for a scope, by the agent of the evidence itself: a replaced or disabled agent keeps its old problems.
        -- A server of another role with the same name is not the agent's own server.
        left join lateral (
            select public.file_audit_server_domain_709(scoped.agent_id,null) as domain_id
            where scoped.by_id and exists(
                select 1 from public.sli_agents a
                left join public.sli_agent_module_bindings dc on dc.agent_id=a.id and dc.module_id='sli.windows.ad-dc'
                join public.servers own on lower(coalesce(a.registration_host_name,dc.source_name))
                    in (lower(own.hostname),lower(own.fqdn))
                where a.id=scoped.agent_id and own.is_active
                  and own.role=coalesce(a.machine_role,'domain_controller'))
            offset 0
        ) source_server on true
    ), evidence_domains as (
        select c.domain_id from public.finding_event_copies337 c where c.finding_id=p_finding
        union all
        select case when o.evidence_key is not null then domains.domain_id end
        from public.finding_evidence_refs ref
        left join native_domains domains on domains.installation_id=ref.installation_id
          and domains.plugin_id=ref.plugin_id and domains.source_instance_id=ref.source_instance_id
          and domains.source_generation=ref.source_generation and domains.collection_scope_id=ref.collection_scope_id
          and domains.storage_kind=ref.storage_kind
        left join sli_plugin_file_audit.observations o on o.evidence_key=ref.native_id and o.agent_id=domains.agent_id
          and o.source_instance_id=ref.source_instance_id and o.generation=ref.source_generation and o.payload_sha256=ref.sha256
        where has_native and ref.finding_id=p_finding
          and ref.storage_kind not in ('core_event','file_audit_snapshot','ad_directory_observation')
        union all
        select (public.file_acl_link_binding_v265(p_finding,ref.installation_id,ref.source_instance_id,ref.source_generation,
            ref.collection_scope_id,ref.native_id,ref.sha256)->>'domain_id')::bigint
        from public.finding_evidence_refs ref
        where has_snapshot and ref.finding_id=p_finding and ref.storage_kind='file_audit_snapshot'
        union all
        select case when proof.sha256=ref.sha256 then run.domain_id end
        from public.finding_evidence_refs ref
        left join public.ad_context_evidence evidence on evidence.id=case when ref.storage_kind='ad_directory_observation' then ref.native_id::bigint end
        left join public.ad_context_runs run on run.run_id=evidence.source_run_id
        left join lateral public.identity_snapshot_rows_v301(jsonb_build_object('plugin_id',ref.plugin_id,
            'source_instance_id',ref.source_instance_id,'source_generation',ref.source_generation,
            'collection_scope_id',ref.collection_scope_id),array[case when ref.storage_kind='ad_directory_observation' then ref.native_id::bigint end]) proof on true
        where has_directory and ref.finding_id=p_finding and ref.storage_kind='ad_directory_observation'
    )
    select count(*)>0 and coalesce(bool_and(domain_id is not null and (p_domains is null or domain_id=any(p_domains))),false)
      into allowed from evidence_domains;
    return allowed;
end $function$;

reset role;
insert into public.schema_migrations(version,name) values(713,'file_audit_problem_domain');
commit;
