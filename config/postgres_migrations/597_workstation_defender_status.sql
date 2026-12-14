begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_defender_status597'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=596 and name='workstation_host_integrity')
       or exists(select 1 from public.schema_migrations where version>=597) then
        raise exception 'workstation_defender597_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- One bounded, replaceable observation per registration. No Defender event bodies.
create table public.sli_workstation_defender597 (
    agent_id uuid primary key references public.sli_agents(id) on delete cascade,
    binding_sha256 text not null check(binding_sha256 ~ '^[0-9a-f]{64}$'),
    enabled boolean not null,
    generation bigint not null check(generation>0),
    challenge uuid not null,
    changed_at timestamptz not null,
    received_at timestamptz,
    observation jsonb check(jsonb_typeof(observation)='object' and octet_length(observation::text)<=4096),
    check(observation is null or enabled and received_at is not null)
);
revoke all on public.sli_workstation_defender597 from public;
grant select,insert,update on public.sli_workstation_defender597 to adlog_user;
create index sli_workstation_defender_expiry597 on public.sli_workstation_defender597(received_at)
    where observation is not null;

create function public.expire_workstation_defender597() returns integer
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare removed integer;
begin
    update public.sli_workstation_defender597 set observation=null
    where agent_id in (select agent_id from public.sli_workstation_defender597
                       where received_at < statement_timestamp()-interval '24 hours' and observation is not null
                       order by received_at limit 1000 for update skip locked);
    get diagnostics removed = row_count;
    return removed;
end $$;
revoke all on function public.expire_workstation_defender597() from public;
grant execute on function public.expire_workstation_defender597() to adlog_storage_lifecycle_delete;
reset role;
insert into public.schema_migrations(version,name) values(597,'workstation_defender_status');
commit;
