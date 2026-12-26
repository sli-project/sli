begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('agent_journal_gaps763'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=759 and name='password_first_pass')
       or not exists(select 1 from public.schema_migrations where version=760 and name='agent_dc_gap_list')
       or not exists(select 1 from public.schema_migrations where version=761 and name='workstation_software_categories')
       or not exists(select 1 from public.schema_migrations where version=762 and name='last_account_logon')
       or exists(select 1 from public.schema_migrations where version>=763) then
        raise exception 'agent_journal_gaps763_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
create table public.agent_journal_gaps763 (
    host_id uuid not null,
    channel text not null check(length(channel) between 1 and 256),
    anchor_id bigint not null check(anchor_id>0),
    anchor_utc timestamptz not null check(isfinite(anchor_utc)),
    first_id bigint not null check(first_id>1 and first_id-1>anchor_id),
    first_utc timestamptz not null check(isfinite(first_utc) and first_utc>anchor_utc),
    received_at timestamptz not null,
    primary key(host_id,channel,anchor_id,anchor_utc)
);
create index agent_journal_gaps763_recent on public.agent_journal_gaps763(host_id,channel,first_utc desc);
create index agent_journal_gaps763_expiry on public.agent_journal_gaps763(first_utc);
revoke all on public.agent_journal_gaps763 from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;
grant select,insert on public.agent_journal_gaps763 to adlog_user;

create function public.prune_agent_journal_gaps763(p_cutoff timestamptz,p_batch integer)
returns bigint language sql security definer set search_path=pg_catalog,pg_temp as $$
    with due as (
        select ctid from public.agent_journal_gaps763
        where first_utc<p_cutoff order by first_utc limit greatest(0,least(p_batch,1000))
        for update skip locked
    ), removed as (
        delete from public.agent_journal_gaps763 e using due where e.ctid=due.ctid returning 1
    )
    select count(*) from removed
$$;
revoke all on function public.prune_agent_journal_gaps763(timestamptz,integer) from public;
grant execute on function public.prune_agent_journal_gaps763(timestamptz,integer) to adlog_storage_lifecycle_delete;
insert into public.schema_migrations(version,name) values(763,'agent_journal_gaps');
reset role;
commit;
