begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_file_server_spn_audit594'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=593 and name='weekly_domain_print')
       or exists(select 1 from public.schema_migrations where version>=594) then
        raise exception 'file_server_spn_audit594_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- The consent and transport checkpoint belong to one registration, never to a share.
create table public.sli_file_server_spn (
    agent_id uuid primary key references public.sli_agents(id) on delete cascade,
    source_id uuid not null,
    file_revision bigint not null check(file_revision>0),
    revision bigint not null check(revision>0),
    enabled boolean not null,
    changed_at timestamptz not null,
    challenge uuid not null,
    record_id bigint check(record_id>=0),
    received_at timestamptz,
    policy_state text check(policy_state in ('enabled','disabled','unknown')),
    journal_state text check(journal_state in ('ok','denied','unavailable','gap','partial')),
    check ((received_at is null)=(policy_state is null) and (received_at is null)=(journal_state is null))
);

create table public.sli_file_server_spn_daily (
    agent_id uuid not null references public.sli_file_server_spn(agent_id) on delete cascade,
    source_id uuid not null,
    observed_day date not null,
    failures bigint not null check(failures>0),
    primary key (observed_day,agent_id,source_id)
);
revoke all on public.sli_file_server_spn, public.sli_file_server_spn_daily from public;
grant select,insert,update on public.sli_file_server_spn, public.sli_file_server_spn_daily to adlog_user;

-- Limit both reads and physical retention to seven UTC dates even for retired agents.
create function public.expire_file_server_spn594() returns integer
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare removed integer;
begin
    delete from public.sli_file_server_spn_daily d
    using (select observed_day,agent_id,source_id from public.sli_file_server_spn_daily
           where observed_day<(statement_timestamp() at time zone 'UTC')::date-6
           order by observed_day,agent_id,source_id limit 1000 for update skip locked) old
    where (d.observed_day,d.agent_id,d.source_id)=(old.observed_day,old.agent_id,old.source_id);
    get diagnostics removed = row_count;
    return removed;
end $$;
revoke all on function public.expire_file_server_spn594() from public;
grant execute on function public.expire_file_server_spn594() to adlog_storage_lifecycle_delete;
reset role;
insert into public.schema_migrations(version,name) values(594,'file_server_spn_audit');
commit;
