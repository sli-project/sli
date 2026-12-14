begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_weekly_telegram595'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=594 and name='file_server_spn_audit')
       or exists(select 1 from public.schema_migrations where version>=595) then
        raise exception 'weekly_telegram595_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create table public.weekly_telegram_schedules (
    owner_user_id bigint primary key check(owner_user_id>0),
    domain_id bigint not null check(domain_id>0),
    subscription_id uuid not null,
    subscription_revision bigint not null check(subscription_revision>0),
    channel_revision bigint not null check(channel_revision>0),
    binding_revision uuid not null,
    timezone text not null check(length(timezone) between 1 and 100),
    local_time text not null check(local_time ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'),
    weekday integer not null check(weekday between 0 and 6),
    language text not null check(language in ('en','ru')),
    enabled boolean not null default false,
    revision bigint not null default 1 check(revision>0),
    activated_at timestamptz not null default clock_timestamp(),
    last_enqueued_slot timestamptz
);

create table public.weekly_telegram_jobs (
    owner_user_id bigint not null references public.weekly_telegram_schedules(owner_user_id),
    slot timestamptz not null,
    schedule_revision bigint not null check(schedule_revision>0),
    period_from timestamptz not null,
    period_to timestamptz not null,
    payload jsonb check(jsonb_typeof(payload)='object' and octet_length(payload::text)<=4096),
    state text not null default 'pending' check(state in ('pending','sending','accepted','denied','unavailable','delivery_unknown')),
    started_at timestamptz,
    finished_at timestamptz,
    primary key(owner_user_id,slot),
    check(period_from<period_to and period_to<=slot),
    check((state in ('pending','sending'))=(payload is not null))
);
create index weekly_telegram_jobs_pending595 on public.weekly_telegram_jobs(slot,owner_user_id) where state='pending';
create index weekly_telegram_jobs_sending595 on public.weekly_telegram_jobs(started_at) where state='sending';
create index weekly_telegram_jobs_expire595 on public.weekly_telegram_jobs(slot,owner_user_id);

revoke all on public.weekly_telegram_schedules,public.weekly_telegram_jobs from public;
grant select,insert,update on public.weekly_telegram_schedules to adlog_user;
grant select,insert on public.weekly_telegram_jobs to adlog_user;
grant update(state,started_at,finished_at,payload) on public.weekly_telegram_jobs to adlog_user;

-- Each schedule retains one monotonic slot after the job or its payload is erased.
create function public.expire_weekly_telegram595() returns integer
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare removed integer;
begin
    delete from public.weekly_telegram_jobs j
    using (select slot,owner_user_id from public.weekly_telegram_jobs
           where slot<statement_timestamp()-interval '30 days'
           order by slot,owner_user_id limit 1000 for update skip locked) old
    where (j.slot,j.owner_user_id)=(old.slot,old.owner_user_id);
    get diagnostics removed = row_count;
    return removed;
end $$;
revoke all on function public.expire_weekly_telegram595() from public;
grant execute on function public.expire_weekly_telegram595() to adlog_storage_lifecycle_delete;

reset role;
insert into public.schema_migrations(version,name) values(595,'weekly_telegram');
commit;
