begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_rollover_ignores_inactive_agents582'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=581 and name='agent_update_agent_clock')
       or exists(select 1 from public.schema_migrations where version>=582) then
        raise exception 'rollover_ignores_inactive_agents582_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create view public.server_trust_rollover_agents582 with (security_invoker=true) as
select a.id,a.registration_host_name,t.accepted_sha256
from public.sli_agents a
left join public.sli_agent_server_trust552 t on t.agent_id=a.id
where a.status='active'
  and not exists(select 1 from public.sli_agent_removals r where r.agent_id=a.id);

create function public.server_trust_rollover_ready582(p_next_sha256 text) returns boolean
language sql stable set search_path=pg_catalog,pg_temp as $$
    select not exists (
        select 1 from public.server_trust_rollover_agents582
        where (p_next_sha256=any(accepted_sha256)) is not true
    )
$$;

revoke all on public.server_trust_rollover_agents582 from public;
grant select on public.server_trust_rollover_agents582 to adlog_user;
revoke all on function public.server_trust_rollover_ready582(text) from public;
grant execute on function public.server_trust_rollover_ready582(text) to adlog_user;
insert into public.schema_migrations(version,name) values(582,'rollover_ignores_inactive_agents');
commit;
