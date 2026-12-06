begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_spray_campaign_deltas565'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=563 and name='short_event_write_plans')
       or exists(select 1 from public.schema_migrations where version>=565) then
        raise exception 'spray_campaign_deltas565_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create table public.spray_campaign_totals565(
    finding_id bigint primary key references public.problem_campaigns444(finding_id) on delete cascade,
    valid boolean not null default false,
    base_facts jsonb,
    counted_attempts bigint,
    counted_last_at timestamptz,
    name_count bigint,
    sample jsonb
);
create table public.spray_campaign_names565(
    finding_id bigint not null references public.spray_campaign_totals565(finding_id) on delete cascade,
    name_key text,
    label text,
    attempts numeric not null,
    member boolean not null,
    unique nulls not distinct(finding_id,name_key)
);
create table public.spray_campaign_restore565(signature regprocedure primary key,definition text not null);
revoke all on public.spray_campaign_totals565,public.spray_campaign_names565,public.spray_campaign_restore565
    from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

create function public.invalidate_spray_campaign_members565() returns trigger
language plpgsql set search_path=pg_catalog,pg_temp as $$
begin
    if tg_op='UPDATE' and (new.finding_id,new.facts) is not distinct from (old.finding_id,old.facts) then
        return null;
    end if;
    if tg_op<>'INSERT' then
        update public.spray_campaign_totals565 set valid=false where finding_id=old.finding_id and valid;
    end if;
    if tg_op<>'DELETE' then
        update public.spray_campaign_totals565 set valid=false where finding_id=new.finding_id and valid;
    end if;
    return null;
end $$;
create trigger invalidate_spray_campaign_members565 after insert or update or delete on public.problem_campaign_sources444
    for each row execute function public.invalidate_spray_campaign_members565();

create function public.invalidate_retired_spray_names565() returns trigger
language plpgsql set search_path=pg_catalog,pg_temp as $$
begin
    update public.spray_campaign_totals565 set valid=false where finding_id=new.finding_id and valid;
    return null;
end $$;
create trigger invalidate_retired_spray_names565 after update of retired_spray_names535 on public.problem_campaigns444
    for each row when (old.retired_spray_names535 is distinct from new.retired_spray_names535)
    execute function public.invalidate_retired_spray_names565();

create function public.apply_spray_campaign_delta565(p_finding bigint,p_names jsonb) returns jsonb
language plpgsql set search_path=pg_catalog,pg_temp as $$
declare totals public.spray_campaign_totals565;
begin
    -- The writer holds the campaign lock from episode selection. The cache
    -- and the publication marker commit in the same transaction as the names.
    select * into totals from public.spray_campaign_totals565 where finding_id=p_finding for update;
    if totals.valid is not true then
        -- Bootstrap lazily after upgrade and rebuild only after an archive,
        -- restore, or change to a contributing scenario's facts/membership.
        insert into public.spray_campaign_totals565(finding_id) values(p_finding) on conflict do nothing;
        delete from public.spray_campaign_names565 where finding_id=p_finding;
        with counted_parts as (
            select n.name_key,n.display_name as label,n.attempts,n.last_at
            from public.spray_finding_names n where n.finding_id=p_finding
            union all
            select x.name_key,x.label,x.attempts,x.last_at from public.problem_campaigns444 campaign,
                jsonb_to_recordset(campaign.retired_spray_names535) x(name_key text,label text,attempts bigint,last_at timestamptz)
            where campaign.finding_id=p_finding
        ), counted as materialized (
            select name_key,min(label) as label,sum(attempts)::bigint as attempts,max(last_at) as last_at
            from counted_parts group by name_key
        ), members as (
            select casefold(member.name collate pg_catalog.pg_unicode_fast) as name_key,min(member.name) as label,
                sum(coalesce((p.facts->'account_attempts'->>(member.ordinal::integer-1))::bigint,1)) as attempts
            from public.problem_campaign_sources444 p,
            jsonb_array_elements_text(coalesce(p.facts->'account_members',p.facts->'accounts','[]'))
                with ordinality member(name,ordinal)
            where p.finding_id=p_finding group by 1
        ), names as (
            insert into public.spray_campaign_names565(finding_id,name_key,label,attempts,member)
            select p_finding,coalesce(m.name_key,c.name_key),coalesce(m.label,c.label),
                coalesce(c.attempts,0)+coalesce(m.attempts,0),m.attempts is not null
            from counted c full join members m using(name_key)
            returning name_key,label,attempts
        )
        update public.spray_campaign_totals565 t set valid=true,
            base_facts=public.password_campaign_stored_facts535(p_finding,true),
            counted_attempts=(select sum(attempts)::bigint from counted),
            counted_last_at=(select max(last_at) from counted),
            name_count=(select count(*) from names),
            sample=(select jsonb_agg(to_jsonb(s) order by s.attempts desc,s.label) from (
                select name_key,label,attempts from names order by attempts desc,label limit 20
            ) s)
        where t.finding_id=p_finding returning t.* into totals;
    else
        with delta as materialized (
            select name_key,min(label) as label,sum(attempts) as attempts,max(last_at) as last_at
            from jsonb_to_recordset(p_names) d(name_key text,label text,attempts bigint,last_at timestamptz)
            group by name_key
        ), changed as (
            insert into public.spray_campaign_names565 as n(finding_id,name_key,label,attempts,member)
            select p_finding,name_key,label,attempts,false from delta order by name_key
            on conflict(finding_id,name_key) do update set attempts=n.attempts+excluded.attempts,
                label=case when n.member then n.label else least(n.label,excluded.label) end
            returning with (old as previous,new as stored)
                stored.name_key,stored.label,stored.attempts,previous.finding_id is null as added
        ), candidates as (
            -- Every touched name gains attempts. An unchanged name outside
            -- the previous top 20 cannot overtake the new top 20.
            select name_key,label,attempts from changed
            union all
            select s.name_key,s.label,s.attempts
            from jsonb_to_recordset(totals.sample) s(name_key text,label text,attempts numeric)
            where not exists(select 1 from changed c where c.name_key=s.name_key)
        )
        update public.spray_campaign_totals565 t set
            counted_attempts=t.counted_attempts+(select sum(attempts)::bigint from delta),
            counted_last_at=greatest(t.counted_last_at,(select max(last_at) from delta)),
            name_count=t.name_count+(select count(*) from changed where added),
            sample=(select jsonb_agg(to_jsonb(s) order by s.attempts desc,s.label) from (
                select name_key,label,attempts from candidates order by attempts desc,label limit 20
            ) s)
        where t.finding_id=p_finding returning t.* into totals;
    end if;

    return totals.base_facts||jsonb_build_object(
        'attempts',(totals.base_facts->>'attempts')::bigint+totals.counted_attempts,
        'last_failure',greatest((totals.base_facts->>'last_failure')::timestamptz,totals.counted_last_at),
        'last',greatest((totals.base_facts->>'last')::timestamptz,totals.counted_last_at),
        'account_count',totals.name_count,
        'accounts',(select jsonb_agg(s.value->'label' order by s.ordinal)
            from jsonb_array_elements(totals.sample) with ordinality s(value,ordinal))
    )||case when totals.base_facts ? 'first' then
        jsonb_build_object('first',(totals.base_facts->>'first')::timestamptz) else '{}'::jsonb end;
end $$;
revoke all on function public.invalidate_spray_campaign_members565(),public.invalidate_retired_spray_names565(),
    public.apply_spray_campaign_delta565(bigint,jsonb) from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

do $patch$
declare
    signature constant regprocedure:='public.partition_failed_logons535(jsonb)';
    original text:=pg_get_functiondef(signature);
    declaration constant text:='spray_partition_oid oid;';
    names_start constant text:='    insert into public.spray_finding_names as n(';
    names_end constant text:=$old$        first_at=least(n.first_at,excluded.first_at),last_at=greatest(n.last_at,excluded.last_at);

    with affected as ($old$;
    names_delta constant text:=$new$        first_at=least(n.first_at,excluded.first_at),last_at=greatest(n.last_at,excluded.last_at)
    returning with (old as previous,new as stored)
        stored.finding_id,stored.name_key,stored.display_name as label,
        stored.attempts-coalesce(previous.attempts,0) as attempts,stored.last_at
    ), by_finding as (
        select finding_id,jsonb_agg(to_jsonb(w)-'finding_id') as names from written w group by finding_id
    )
    select coalesce(jsonb_object_agg(finding_id,names),'{}') into spray_deltas from by_finding;

    with affected as ($new$;
    facts_update constant text:=$old$    update public.findings f set password_threshold_facts418=public.password_campaign_facts444(f.id,true)
    where f.id in (select r.finding_id from jsonb_to_recordset(summaries) r(finding_id bigint) where r.finding_id>0);$old$;
    delta_update constant text:=$new$    update public.findings f set password_threshold_facts418=public.apply_spray_campaign_delta565(f.id,d.value)
    from jsonb_each(spray_deltas) d where f.id=d.key::bigint;$new$;
    last_name constant text:=$old$                left join lateral (select max(n.last_at) last_at from public.spray_finding_names n
                    where n.scope_key=e.scope_key and n.entity_key=e.entity_key and n.episode_key=e.episode_key) counted_names on true$old$;
    newest_name constant text:=$new$                left join lateral (select n.last_at from public.spray_finding_names n
                    where n.scope_key=e.scope_key and n.entity_key=e.entity_key and n.episode_key=e.episode_key
                    order by n.last_at desc limit 1) counted_names on true$new$;
begin
    if length(original)-length(replace(original,declaration,''))<>length(declaration)
       or length(original)-length(replace(original,names_start,''))<>length(names_start)
       or length(original)-length(replace(original,names_end,''))<>length(names_end)
       or length(original)-length(replace(original,facts_update,''))<>length(facts_update)
       or length(original)-length(replace(original,last_name,''))<>length(last_name) then
        raise exception 'spray_campaign_deltas565_writer_shape' using errcode='55000';
    end if;
    insert into public.spray_campaign_restore565 values(signature,original);
    execute replace(replace(replace(replace(replace(original,declaration,declaration||' spray_deltas jsonb;'),
        names_start,'    with written as ('||chr(10)||names_start),names_end,names_delta),facts_update,delta_update),
        last_name,newest_name);
end $patch$;

-- The quiet interval is in seconds. Use UTC wall time for an immutable
-- index expression even when the caller's session uses another zone.
create index problem_campaign_deadline565 on public.problem_campaigns444
    (((last_failure at time zone 'UTC')+quiet_seconds*interval '1 second'))
    where quiet_seconds is not null;

insert into public.spray_campaign_restore565
select 'public.expire_password_campaigns444()'::regprocedure,
    pg_get_functiondef('public.expire_password_campaigns444()'::regprocedure);

create or replace function public.expire_password_campaigns444() returns integer
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare candidate text; expired integer:=0;
begin
    -- Take an upper bound from the event stores used to prove progress.
    -- A compact row's last_at lies inside its own hour, so only the newest
    -- compact hour can hold the latest observation. Keep contributor proofs
    -- in the closer, under the campaign lock.
    for candidate in
        select distinct c.group_key from public.problem_campaigns444 c join public.findings f on f.id=c.finding_id
        where c.quiet_seconds is not null and f.status in ('new','confirmed','repeated','active','review')
          and (c.last_failure at time zone 'UTC')+c.quiet_seconds*interval '1 second'<=greatest(
              (select time_created_utc from public.event_hot order by time_created_utc desc limit 1),
              (select max(n.last_at) from public.failed_logon_counts n where n.hour=
                  (select hour from public.failed_logon_counts order by hour desc limit 1))
          ) at time zone 'UTC'
        order by c.group_key
    loop
        if pg_try_advisory_xact_lock(hashtextextended('problem-campaign:'||candidate,0)) then
            expired:=expired+public.close_quiet_password_campaigns444(candidate,'infinity');
        end if;
    end loop;
    return expired;
end $$;

insert into public.schema_migrations(version,name) values(565,'spray_campaign_deltas');
reset role;
commit;
