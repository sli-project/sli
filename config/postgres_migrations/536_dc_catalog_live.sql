begin;
select pg_advisory_xact_lock(hashtext('sli_dc_catalog_live536'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=534 and name='system_status_notifications')
       or exists(select 1 from public.schema_migrations where version>=536) then
        raise exception 'dc_catalog_live536_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create index event_hot_dc_catalog_live536 on public.event_hot(time_created_utc,event_id)
    where source_sha256 is not null and event_kind in (4697,4698,7045);

-- Return only attested live events that can enter the existing normalization
-- lease. The action reader still verifies policy, provenance and host on publish.
create function public.read_live_dc_catalog536(p_version text,p_limit integer)
returns table(id bigint) language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    select h.event_id
    from public.event_hot h
    join public.dc_catalog_event_origins401 origin on origin.event_id=h.event_id
      and origin.source_sha256=h.source_sha256 and origin.module_id='sli.windows.ad-dc'
    join public.storage_v2_event_identity_allocations allocation on allocation.id=h.event_id
      and allocation.time_created_utc=h.time_created_utc and allocation.normalized_hash=h.source_sha256
    join public.servers host on host.id=allocation.server_id and host.domain_id=h.domain_id
      and host.is_active and host.role='domain_controller'
    where h.time_created_utc between now()-interval '5 minutes' and now()
      and h.source_sha256 is not null and h.event_kind in (4697,4698,7045)
      and ((h.event_kind in (4697,4698) and h.method->>'$channel'='Security'
            and h.method->>'$provider'='Microsoft-Windows-Security-Auditing')
        or (h.event_kind=7045 and h.method->>'$channel'='System'
            and h.method->>'$provider'='Service Control Manager'))
      and not exists (
          select 1 from public.semantic_processing_outbox job
          where job.source_event_id=h.event_id and job.processor_version=p_version
            and job.job_kind='normalize_event' and job.semantic_contract_version=1 and job.processor_id='semantic-shadow'
            and not (job.available_at<=now() and (
                job.status in ('queued','failed') and job.attempt_count<job.max_attempts
                or job.status='leased' and job.lease_until<now()))
      )
    order by h.time_created_utc,h.event_id
    limit greatest(0,least(coalesce(p_limit,0),16))
$$;
revoke all on function public.read_live_dc_catalog536(text,integer) from public;
grant execute on function public.read_live_dc_catalog536(text,integer) to adlog_semantic_worker;

insert into public.schema_migrations(version,name) values(536,'dc_catalog_live');
commit;
