begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_guess_address_cohort576'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=574 and name='password_success_problem')
       or not exists(select 1 from public.schema_migrations where version=575 and name='problem_repeat_notifications')
       or exists(select 1 from public.schema_migrations where version>=576) then
        raise exception 'password_guess_address_cohort576_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create function public.store_password_guess_address576() returns trigger
language plpgsql set search_path=pg_catalog,pg_temp as $$
declare
    prior_aliases jsonb;
    cohort_key jsonb;
begin
    if tg_op='UPDATE' then
        prior_aliases:=old.password_aliases;
    else
        -- The queue refresh inserts with ON CONFLICT. Reuse the existing
        -- value on that path before looking at evidence.
        select q.password_aliases into prior_aliases from public.problem_queue_rows q where q.id=new.id;
    end if;

    if prior_aliases ? 'guess_address_key' then
        cohort_key:=prior_aliases->'guess_address_key';
    else
        select to_jsonb('address:'||host(public.password_address557(left(btrim(coalesce(
            c.method#>>'{$principals,IpAddress}',c.fields->>'IpAddress')),256))))
        into cohort_key
        from public.finding_event_copies337 c
        where c.finding_id=new.id and c.evidence_role='semantic_scenario'
            and (c.event_kind=4625 or c.event_kind=4771 and
                public.password_kerberos_bad_password573(c.outcome,c.fields,c.method)
                or c.event_kind=4776 and coalesce(c.outcome->>'Status',c.fields->>'Status',c.method->>'Status')
                    ~* '^(0x)?[0-9a-f]*[1-9a-f][0-9a-f]*$')
        order by c.time_created_utc,c.event_id
        limit 1;
    end if;

    -- JSON null records that the first failure supplied no usable address.
    new.password_aliases:=coalesce(new.password_aliases,'{}'::jsonb)
        ||jsonb_build_object('guess_address_key',cohort_key);
    return new;
end $$;
revoke all on function public.store_password_guess_address576() from public;
create trigger store_password_guess_address576 before insert or update on public.problem_queue_rows
    for each row when (new.rule_code='semantic.qw.password-brute-force')
    execute function public.store_password_guess_address576();

update public.problem_queue_rows set password_aliases=password_aliases
where rule_code='semantic.qw.password-brute-force';

insert into public.schema_migrations(version,name) values(576,'password_guess_address_cohort');
commit;
