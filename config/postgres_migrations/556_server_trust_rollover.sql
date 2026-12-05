begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_server_trust_rollover556'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=548 and name='hot_processing_retention')
       or exists(select 1 from public.schema_migrations where version>=556) then
        raise exception 'server_trust_rollover556_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create table public.sli_agent_server_trust552 (
    agent_id uuid primary key references public.sli_agents(id) on delete cascade,
    accepted_sha256 text[] not null,
    reported_at timestamptz not null default clock_timestamp(),
    check (cardinality(accepted_sha256)<=2 and array_position(accepted_sha256,null) is null
           and array_to_string(accepted_sha256,',') ~ '^([0-9a-f]{64}(,[0-9a-f]{64})?)?$')
);

create view public.server_trust_rollover_agents552 with (security_invoker=true) as
select a.id,a.registration_host_name,t.accepted_sha256
from public.sli_agents a
left join public.sli_agent_server_trust552 t on t.agent_id=a.id
where not exists(select 1 from public.sli_agent_removals r where r.agent_id=a.id);

create function public.server_trust_rollover_ready552(p_next_sha256 text) returns boolean
language sql stable set search_path=pg_catalog,pg_temp as $$
    select not exists (
        select 1 from public.server_trust_rollover_agents552
        where (p_next_sha256=any(accepted_sha256)) is not true
    )
$$;

revoke all on public.sli_agent_server_trust552,public.server_trust_rollover_agents552 from public;
grant select,insert,update(accepted_sha256,reported_at) on public.sli_agent_server_trust552 to adlog_user;
grant select on public.server_trust_rollover_agents552 to adlog_user;
revoke all on function public.server_trust_rollover_ready552(text) from public;
grant execute on function public.server_trust_rollover_ready552(text) to adlog_user;
insert into public.schema_migrations(version,name) values(556,'server_trust_rollover');
commit;
