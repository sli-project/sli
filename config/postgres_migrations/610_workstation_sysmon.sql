begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_sysmon610'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=609 and name='certificate_authority_audit')
       or exists(select 1 from public.schema_migrations where version>=610) then
        raise exception 'workstation_sysmon610_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Only a scoped, single-use request and counters. No event text or image hashes here.
create table public.sli_workstation_sysmon610 (
    agent_id uuid primary key references public.sli_agents(id) on delete cascade,
    binding_sha256 text not null check(binding_sha256 ~ '^[0-9a-f]{64}$'),
    generation bigint not null check(generation>0),
    enabled boolean not null, probe boolean not null, changed_at timestamptz not null,
    after_record bigint not null default 0 check(after_record>=0), anchor timestamptz,
    offered jsonb check(jsonb_typeof(offered)='object' and octet_length(offered::text)<=2048),
    received_at timestamptz,
    summary jsonb check(jsonb_typeof(summary)='object' and octet_length(summary::text)<=1024),
    check(not enabled or not probe),
    check((after_record=0)=(anchor is null)),
    check(offered is null or probe or enabled),
    check(summary is null or received_at is not null)
);
revoke all on public.sli_workstation_sysmon610 from public;
grant select,insert,update on public.sli_workstation_sysmon610 to adlog_user;
create index workstation_sysmon_expiry610 on public.sli_workstation_sysmon610(received_at) where summary is not null;

-- Projection of Microsoft-Windows-Sysmon/Operational, event 1 v5 only.
-- No join to Security events, general reports, signatures or Sigma.
create table public.workstation_sysmon_events610 (
    agent_id uuid not null, source_id uuid not null, domain_id bigint not null, server_id bigint not null,
    generation bigint not null check(generation>0), revision bigint not null check(revision>0),
    challenge uuid not null, report_sha256 bytea not null check(octet_length(report_sha256)=32),
    process_guid uuid not null, record_id bigint not null check(record_id>0), occurred_at timestamptz not null,
    image text not null check(octet_length(image) between 4 and 512),
    hash_status text not null check(hash_status in ('present','missing','other','invalid')),
    file_sha256 bytea check(octet_length(file_sha256)=32),
    check((hash_status='present')=(file_sha256 is not null)),
    primary key(agent_id,source_id,process_guid),
    unique(agent_id,generation,record_id)
);
revoke all on public.workstation_sysmon_events610 from public;
grant select,insert on public.workstation_sysmon_events610 to adlog_user;
create index workstation_sysmon_recent610 on public.workstation_sysmon_events610
    (agent_id,source_id,domain_id,server_id,occurred_at desc,record_id desc);
create index workstation_sysmon_prune610 on public.workstation_sysmon_events610(occurred_at);

create function public.expire_workstation_sysmon610() returns integer
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare removed integer;
begin
    update public.sli_workstation_sysmon610 set summary=null
    where agent_id in (select agent_id from public.sli_workstation_sysmon610
        where received_at < statement_timestamp()-interval '24 hours' and summary is not null
        order by received_at limit 1000 for update skip locked);
    get diagnostics removed = row_count;
    return removed;
end $$;
revoke all on function public.expire_workstation_sysmon610() from public;
grant execute on function public.expire_workstation_sysmon610() to adlog_storage_lifecycle_delete;

create function public.prune_workstation_sysmon610(p_cutoff timestamptz,p_batch integer)
returns bigint language sql security definer set search_path=pg_catalog,pg_temp as $$
    with due as (
        select ctid from public.workstation_sysmon_events610
        where occurred_at<p_cutoff order by occurred_at limit greatest(0,least(p_batch,1000))
        for update skip locked
    ), removed as (
        delete from public.workstation_sysmon_events610 e using due where e.ctid=due.ctid returning 1
    )
    select count(*) from removed
$$;
revoke all on function public.prune_workstation_sysmon610(timestamptz,integer) from public;
grant execute on function public.prune_workstation_sysmon610(timestamptz,integer) to adlog_storage_lifecycle_delete;
reset role;
insert into public.schema_migrations(version,name) values(610,'workstation_sysmon');
commit;
