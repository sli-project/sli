begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_agent_restore_epoch578'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=577 and name='password_guess_loopback')
       or exists(select 1 from public.schema_migrations where version>=578) then
        raise exception 'agent_restore_epoch578_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create table public.sli_agent_restore_epochs (
    restore_id uuid primary key,
    captured_at timestamptz not null,
    restored_at timestamptz not null default clock_timestamp(),
    check (captured_at <= restored_at)
);
create index on public.sli_agent_restore_epochs (restored_at desc);
revoke all on public.sli_agent_restore_epochs from public, adlog_user;
grant select on public.sli_agent_restore_epochs to adlog_user;

insert into public.schema_migrations(version,name) values(578,'agent_restore_epoch');
commit;
