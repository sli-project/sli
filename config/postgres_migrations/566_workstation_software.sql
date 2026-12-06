begin;
select pg_advisory_xact_lock(hashtext('sli_workstation_software566'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=563 and name='short_event_write_plans')
       or exists(select 1 from public.schema_migrations where version>=566) then
        raise exception 'workstation_software566_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create table public.workstation_software_checks566 (
    server_id bigint not null,
    domain_id bigint not null,
    source_id uuid not null,
    checked_at timestamptz not null,
    received_at timestamptz not null,
    compared_at timestamptz,
    previous_at timestamptz,
    primary key(server_id,domain_id,source_id)
);
create table public.workstation_software_parts566 (
    server_id bigint not null,
    domain_id bigint not null,
    source_id uuid not null,
    checked_at timestamptz not null,
    part integer not null,
    parts integer not null check (part between 1 and parts and parts>=2),
    received_at timestamptz not null,
    scopes jsonb not null,
    primary key(server_id,domain_id,source_id,checked_at,part)
);
create index workstation_software_parts566_expiry on public.workstation_software_parts566(received_at);

create table public.workstation_software_scopes566 (
    server_id bigint not null,
    domain_id bigint not null,
    source_id uuid not null,
    scope text not null,
    status text not null check (status in ('complete','failed','not_collected')),
    attempted_at timestamptz not null,
    successful_at timestamptz,
    previous_at timestamptz,
    primary key(server_id,domain_id,source_id,scope)
);
create table public.workstation_software_entries566 (
    server_id bigint not null,
    domain_id bigint not null,
    source_id uuid not null,
    scope text not null,
    entry_id text not null,
    entry jsonb not null,
    latest_change uuid,
    primary key(server_id,domain_id,source_id,scope,entry_id)
);
create table public.workstation_software_changes566 (
    id uuid primary key default gen_random_uuid(),
    server_id bigint not null,
    domain_id bigint not null,
    source_id uuid not null,
    scope text not null,
    entry_id text not null,
    kind text not null check (kind in ('appeared','version_changed','not_found')),
    before_entry jsonb,
    after_entry jsonb,
    previous_at timestamptz not null,
    checked_at timestamptz not null check (checked_at>previous_at),
    reviewed_at timestamptz,
    reviewed_by text,
    check ((reviewed_at is null) = (reviewed_by is null))
);
create index workstation_software_changes566_check on public.workstation_software_changes566
    (server_id,domain_id,source_id,checked_at desc);
create index workstation_software_changes566_open on public.workstation_software_changes566
    (server_id,domain_id,source_id,checked_at desc) where reviewed_at is null;
create index workstation_software_changes566_expiry on public.workstation_software_changes566
    (checked_at,id) where reviewed_at is not null;

revoke all on public.workstation_software_checks566,public.workstation_software_parts566,
    public.workstation_software_scopes566,public.workstation_software_entries566,public.workstation_software_changes566 from public;
grant select,insert,update on public.workstation_software_checks566,public.workstation_software_scopes566 to adlog_user;
grant select,insert,delete on public.workstation_software_parts566 to adlog_user;
grant select,insert,update,delete on public.workstation_software_entries566 to adlog_user;
grant select,insert,update(reviewed_at,reviewed_by) on public.workstation_software_changes566 to adlog_user;

create function public.prune_workstation_software566(p_cutoff timestamptz,p_parts_cutoff timestamptz,p_batch integer)
returns bigint language sql security definer set search_path=pg_catalog,pg_temp as $$
    with due_changes as (
        select id from public.workstation_software_changes566 where reviewed_at is not null and checked_at<p_cutoff
        order by checked_at,id limit greatest(0,least(p_batch,1000))
    ), changes as (
        delete from public.workstation_software_changes566 c using due_changes d
        where c.id=d.id and c.reviewed_at is not null returning 1
    ), due_parts as (
        select server_id,domain_id,source_id,checked_at,part from public.workstation_software_parts566
        where received_at<p_parts_cutoff order by received_at limit greatest(0,least(p_batch,1000))
    ), parts as (
        delete from public.workstation_software_parts566 p using due_parts d
        where (p.server_id,p.domain_id,p.source_id,p.checked_at,p.part)=(d.server_id,d.domain_id,d.source_id,d.checked_at,d.part)
            and p.received_at<p_parts_cutoff returning 1
    )
    select (select count(*) from changes)+(select count(*) from parts)
$$;
revoke all on function public.prune_workstation_software566(timestamptz,timestamptz,integer) from public;
grant execute on function public.prune_workstation_software566(timestamptz,timestamptz,integer) to adlog_storage_lifecycle_delete;

insert into public.schema_migrations(version,name) values(566,'workstation_software');
commit;
