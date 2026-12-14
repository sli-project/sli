begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_certificate_authority609'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=608 and name='workstation_sigma')
       or exists(select 1 from public.schema_migrations where version>=609) then
        raise exception 'certificate_authority609_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;
-- Optional CA registration per agent. No generic Security grant, event payload or durable event stream.
create table public.sli_certificate_authority609 (
    agent_id uuid primary key references public.sli_agents(id) on delete cascade,
    binding_sha256 text not null check(binding_sha256 ~ '^[0-9a-f]{64}$'),
    generation bigint not null check(generation>0),
    authority text check(authority ~ '^[0-9a-f]{64}$'),
    probe boolean not null default false,
    changed_at timestamptz not null,
    offered jsonb check(jsonb_typeof(offered)='object' and octet_length(offered::text)<=2048),
    received_at timestamptz,
    observation jsonb check(jsonb_typeof(observation)='object' and octet_length(observation::text)<=16384),
    check(not probe or authority is null),
    check(offered is null or probe or authority is not null),
    check(observation is null or received_at is not null)
);
revoke all on public.sli_certificate_authority609 from public;
grant select,insert,update on public.sli_certificate_authority609 to adlog_user;
create index sli_ca_expiry609 on public.sli_certificate_authority609(received_at) where observation is not null;

create function public.expire_certificate_authority609() returns integer
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare removed integer;
begin
    update public.sli_certificate_authority609 set observation=null
    where agent_id in (select agent_id from public.sli_certificate_authority609
        where received_at < statement_timestamp()-interval '24 hours' and observation is not null
        order by received_at limit 1000 for update skip locked);
    get diagnostics removed = row_count;
    return removed;
end $$;
revoke all on function public.expire_certificate_authority609() from public;
grant execute on function public.expire_certificate_authority609() to adlog_storage_lifecycle_delete;
reset role;
insert into public.schema_migrations(version,name) values(609,'certificate_authority_audit');
commit;
