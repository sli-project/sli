begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_app_control604'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=603 and name='workstation_firewall_audit')
       or exists(select 1 from public.schema_migrations where version>=604) then
        raise exception 'workstation_app_control604_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Independent subscriptions. An observation replaces the entire bounded header sample.
create table public.sli_workstation_app_control604 (
    agent_id uuid not null references public.sli_agents(id) on delete cascade,
    log_key text not null check(log_key in ('deployment','script','integrity')),
    primary key (agent_id,log_key),
    binding_sha256 text not null check(binding_sha256 ~ '^[0-9a-f]{64}$'),
    generation bigint not null check(generation>0),
    subscribed boolean not null,
    event_ids integer[] not null check(cardinality(event_ids)<=3),
    command text check(command in ('probe','enable','restore')),
    lease uuid,
    changed_at timestamptz not null,
    offered jsonb check(jsonb_typeof(offered)='object' and octet_length(offered::text)<=2048),
    received_at timestamptz,
    observation jsonb check(jsonb_typeof(observation)='object' and octet_length(observation::text)<=16384),
    check(not subscribed or command is null and cardinality(event_ids)>0),
    check(command not in ('enable','restore') or lease is not null),
    check(observation is null or received_at is not null)
);
revoke all on public.sli_workstation_app_control604 from public;
grant select,insert,update on public.sli_workstation_app_control604 to adlog_user;
create index sli_app_control_expiry604 on public.sli_workstation_app_control604(received_at)
    where observation is not null;

create function public.expire_workstation_app_control604() returns integer
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare removed integer;
begin
    update public.sli_workstation_app_control604 set observation=null
    where (agent_id,log_key) in (select agent_id,log_key from public.sli_workstation_app_control604
        where received_at < statement_timestamp()-interval '24 hours' and observation is not null
        order by received_at limit 1000 for update skip locked);
    get diagnostics removed = row_count;
    return removed;
end $$;
revoke all on function public.expire_workstation_app_control604() from public;
grant execute on function public.expire_workstation_app_control604() to adlog_storage_lifecycle_delete;
reset role;
insert into public.schema_migrations(version,name) values(604,'workstation_app_control');
commit;
