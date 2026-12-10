begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_threshold418'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','SET')
       or not exists(select 1 from public.schema_migrations where version=572 and name='problem_autoclose_grants')
       or exists(select 1 from public.schema_migrations where version>=573) then
        raise exception 'password_kerberos_failures573_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create table public.password_kerberos_restore573(signature regprocedure primary key,definition text not null);
revoke all on public.password_kerberos_restore573 from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

-- Windows reports bad preauthentication credentials as 0x18. Revoked clients
-- (0x12) and expired keys (0x17) do not establish a wrong password.
create function public.password_kerberos_bad_password573(o jsonb,f jsonb,m jsonb) returns boolean
language sql immutable set search_path=pg_catalog,pg_temp as $$
    select count(*)>0 and bool_and(code ~* '^(0x0*18|0*24)$')
    from (values (coalesce(o->>'Status',f->>'Status',m->>'Status')),
        (coalesce(o->>'FailureCode',f->>'FailureCode',m->>'FailureCode')),
        (coalesce(o->>'ResultCode',f->>'ResultCode',m->>'ResultCode'))) codes(value)
    cross join lateral (select nullif(btrim(value),'') as code) normalized
    where code is not null
$$;
revoke all on function public.password_kerberos_bad_password573(jsonb,jsonb,jsonb) from public;

-- Keep the existing indexes for Windows/NTLM and add narrow Kerberos indexes
-- for the time-window page and the history cursor respectively.
create index event_hot_password_kerberos_time573 on public.event_hot
    ((method#>>'{$origin,source_instance_id}'),time_created_utc,event_id)
    where source_sha256 is not null and method->>'$channel'='Security' and event_kind=4771
      and public.password_kerberos_bad_password573(outcome,fields,method);
create index event_hot_password_kerberos_cursor573 on public.event_hot
    ((method#>>'{$origin,source_instance_id}'),event_id)
    where source_sha256 is not null and method->>'$channel'='Security' and event_kind=4771
      and public.password_kerberos_bad_password573(outcome,fields,method);

create view public.password_threshold_inputs573 as
    select * from public.password_threshold_inputs555 h
    where h.source_sha256 is not null and h.method->>'$channel'='Security' and h.event_kind in (4624,4625,4776)
    union all
    select * from public.password_threshold_inputs555 h
    where h.source_sha256 is not null and h.method->>'$channel'='Security' and h.event_kind=4771
      and public.password_kerberos_bad_password573(h.outcome,h.fields,h.method);
revoke all on public.password_threshold_inputs573 from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

create function public.patch_password_kerberos573(p_signature regprocedure,p_old text,p_new text,p_matches integer default 1)
returns void language plpgsql set search_path=pg_catalog,pg_temp as $$
declare original text:=pg_get_functiondef(p_signature);
    patched text:=replace(original,p_old,p_new);
begin
    if length(original)-length(replace(original,p_old,''))<>p_matches*length(p_old) then
        raise exception 'password_kerberos_failures573_function_shape: %',p_signature using errcode='55000';
    end if;
    insert into public.password_kerberos_restore573 values(p_signature,original) on conflict do nothing;
    execute patched;
end $$;

do $$ declare signature regprocedure;
begin
    foreach signature in array array[
        'public.password_threshold_pass539(jsonb,text,timestamptz,boolean)',
        'public.password_spray_eligible568(jsonb,public.finding_evidence_source_bindings,timestamptz,timestamptz,text,boolean,bigint,bigint)',
        'public.password_spray_gaps568(jsonb,public.finding_evidence_source_bindings,timestamptz,text,boolean,bigint,bigint,bigint)',
        'public.password_spray_due568(jsonb,public.finding_evidence_source_bindings,jsonb)',
        'public.read_password_threshold_events517(jsonb,text,timestamptz,timestamptz,bigint,timestamptz,bigint,integer)'
    ]::regprocedure[] loop
        perform public.patch_password_kerberos573(signature,'public.password_threshold_inputs555 h',
            'public.password_threshold_inputs573 h',case when signature::text like '%password_spray_eligible568(%' then 2 else 1 end);
        perform public.patch_password_kerberos573(signature,' and h.event_kind in (4624,4625,4776)', '',
            case when signature::text like '%password_spray_eligible568(%' then 2 else 1 end);
    end loop;
end $$;

select public.patch_password_kerberos573(
    'public.read_password_threshold_events517(jsonb,text,timestamptz,timestamptz,bigint,timestamptz,bigint,integer)',
    $old$'Status',left(coalesce(h.outcome->>'Status',h.fields->>'Status',h.method->>'Status'),32)$old$,
    $new$'Status',case when h.event_kind=4771 then '0x18'
                else left(coalesce(h.outcome->>'Status',h.fields->>'Status',h.method->>'Status'),32) end$new$);

-- The per-source episode key already lives under the DC scope. Preserve that
-- boundary when a local spray is routed to a visible campaign as well.
select public.patch_password_kerberos573('public.problem_campaign_route444(uuid,bigint)',
    $old$key:=public.password_campaign_key444(rule,domain,facts);$old$,
    $new$key:=public.password_campaign_key444(rule,domain,facts);
        if rule='qw.password-spray' and facts->>'source'='::1' then
            key:=key||':'||(proof#>>'{scope,source_instance_id}');
        end if;$new$);

select public.patch_password_kerberos573('public.password_address557(text)',
    $old$select ip from normalized where not (ip <<= '127.0.0.0/8'::inet) and ip not in ('::1','::','0.0.0.0')$old$,
    $new$select case when ip <<= '127.0.0.0/8'::inet then '::1'::inet else ip end
    from normalized where ip not in ('::','0.0.0.0')$new$);

-- Recheck the native failure and successful logon before marking a published
-- problem successful. The two retained copies must share the DC scope for
-- Kerberos and belong to the same producer signal for a routed campaign.
insert into public.password_kerberos_restore573
select 'public.password_success_pair557(bigint,jsonb,boolean)'::regprocedure,
    pg_get_functiondef('public.password_success_pair557(bigint,jsonb,boolean)'::regprocedure);
create or replace function public.password_success_pair557(p_finding bigint,p_facts jsonb,p_campaign boolean)
returns bigint[] language sql stable set search_path=pg_catalog,pg_temp as $$
    with events as materialized (
        select c.event_id,c.time_created_utc as at,c.event_kind,c.domain_id,c.source_sha256,
            (c.method->'$origin')-'agent_id'-'log_source_id' as scope,
            coalesce(d.netbios_name,'') as netbios,coalesce(d.fqdn,'') as fqdn,
            public.password_account557(coalesce(c.method#>>'{$principals,TargetUserName}',c.fields->>'TargetUserName'),
                coalesce(d.netbios_name,''),coalesce(d.fqdn,'')) as account,
            public.password_address557(btrim(coalesce(c.method#>>'{$principals,IpAddress}',c.fields->>'IpAddress'))) as address
        from public.finding_event_copies337 c left join public.domains d on d.id=c.domain_id
        where c.finding_id=p_finding and c.evidence_role='semantic_scenario'
          and exists (select 1 from public.finding_event_copies337 success where success.finding_id=p_finding
              and success.evidence_role='semantic_scenario' and success.event_kind=4624)
          and (c.event_kind in (4624,4625) or c.event_kind=4776 and
              coalesce(c.outcome->>'Status',c.fields->>'Status',c.method->>'Status') ~* '^(0x)?[0-9a-f]*[1-9a-f][0-9a-f]*$'
              or c.event_kind=4771 and public.password_kerberos_bad_password573(c.outcome,c.fields,c.method))
    ), pairs as materialized (
        select s.event_id as success_id,f.event_id as failure_id,s.at as success_at,f.at as failure_at,
            s.source_sha256 as success_hash,f.source_sha256 as failure_hash,s.account,f.address,s.netbios,s.fqdn,
            f.event_kind=4771 as kerberos
        from events s join events f on f.domain_id=s.domain_id and f.account=s.account
        where s.event_kind=4624 and s.at>f.at
          and (f.event_kind in (4625,4776) and s.address=f.address
            or f.event_kind=4771 and f.scope=s.scope and f.scope->>'source_instance_id' is not null
                and s.at<=f.at+interval '600 seconds')
          and (p_facts->>'account' is null or s.account=public.password_account557(p_facts->>'account',s.netbios,s.fqdn))
    )
    select array[p.success_id,p.failure_id] from pairs p
    where (not p_campaign and (p_facts is null or public.password_address557(p_facts->>'source')=p.address
        or p.kerberos and p_facts->>'account' is not null
        or exists (select 1 from jsonb_array_elements_text(coalesce(p_facts->'address_members',p_facts->'addresses','[]')) a(address)
            where public.password_address557(a.address)=p.address))) or exists (
        select 1 from public.problem_campaign_sources444 part
        where p_campaign and part.finding_id=p_finding and p.failure_at >= (part.facts->>'first')::timestamptz
          and p.failure_at <= (part.facts->>'last_failure')::timestamptz and p.success_at <= (part.facts->>'last')::timestamptz
          and (public.password_address557(part.facts->>'source')=p.address or p.kerberos and part.facts->>'account' is not null
              or exists (select 1 from jsonb_array_elements_text(coalesce(part.facts->'address_members',part.facts->'addresses','[]')) a(address)
                  where public.password_address557(a.address)=p.address))
          and (part.facts->>'account' is null or p.account=public.password_account557(part.facts->>'account',p.netbios,p.fqdn))
          and (part.facts->>'source' is null or exists (
              select 1 from jsonb_array_elements_text(coalesce(part.facts->'account_members',part.facts->'accounts','[]')) member(name)
              where public.password_account557(member.name,p.netbios,p.fqdn)=p.account
          ))
          and exists (
              select 1 from public.semantic_scenario_steps step
              join public.semantic_qw_signals q on q.signal_id=step.qw_signal_id
              cross join lateral jsonb_array_elements(q.document_json->'evidence_refs') ref
              where step.scenario_id=part.scenario_id and ref->>'storage_kind'='core_event'
                and (not p.kerberos or p.success_at<=p.failure_at+make_interval(secs=>
                    (q.document_json#>>'{password_threshold_context,policy,window_seconds}')::integer))
                and ((ref->>'native_id'=p.success_id::text and ref->>'sha256'=encode(p.success_hash,'hex'))
                  or (ref->>'native_id'=p.failure_id::text and ref->>'sha256'=encode(p.failure_hash,'hex')))
              group by step.qw_signal_id
              having bool_or(ref->>'native_id'=p.success_id::text) and bool_or(ref->>'native_id'=p.failure_id::text)
          )
    )
    order by p.success_at,p.success_id,p.failure_at,p.failure_id limit 1
$$;

-- Rank accounts by when they were first targeted in this campaign. Keep
-- exact counts and reuse the bounded cache for compact event publications.
alter table public.spray_campaign_names565 add column first_at timestamptz not null default '-infinity';

create function public.spray_campaign_names573(p_finding bigint)
returns table(name_key text,label text,attempts numeric,member boolean,first_at timestamptz,
    counted_attempts bigint,counted_last_at timestamptz)
language sql stable set search_path=pg_catalog,pg_temp as $$
    with counted_parts as (
        select n.name_key,n.display_name label,n.attempts,n.first_at,n.last_at
        from public.spray_finding_names n where n.finding_id=p_finding
        union all
        select x.name_key,x.label,x.attempts,coalesce(x.first_at,'-infinity'),x.last_at
        from public.problem_campaigns444 campaign,
            jsonb_to_recordset(campaign.retired_spray_names535) x(name_key text,label text,attempts bigint,first_at timestamptz,last_at timestamptz)
        where campaign.finding_id=p_finding
    ), counted as (
        select c.name_key,min(c.label) label,sum(c.attempts)::bigint attempts,min(c.first_at) first_at,max(c.last_at) last_at
        from counted_parts c group by name_key
    ), members as (
        select casefold(m.name collate pg_catalog.pg_unicode_fast) name_key,min(m.name) label,
            sum(coalesce((p.facts->'account_attempts'->>(m.ordinal::integer-1))::bigint,1)) attempts,
            min(coalesce((p.facts->'account_first_seen'->>(m.ordinal::integer-1))::timestamptz,
                (p.facts->>'first')::timestamptz,'-infinity')) first_at
        from public.problem_campaign_sources444 p,
            jsonb_array_elements_text(coalesce(p.facts->'account_members',p.facts->'accounts','[]')) with ordinality m(name,ordinal)
        where p.finding_id=p_finding group by 1
    )
    select coalesce(m.name_key,c.name_key),coalesce(m.label,c.label),coalesce(c.attempts,0)+coalesce(m.attempts,0),
        m.attempts is not null,least(c.first_at,m.first_at),c.attempts,c.last_at
    from counted c full join members m using(name_key)
$$;
revoke all on function public.spray_campaign_names573(bigint) from public;

insert into public.password_kerberos_restore573
select signature,pg_get_functiondef(signature) from unnest(array[
    'public.spray_campaign_counts535(bigint,jsonb)', 'public.apply_spray_campaign_delta565(bigint,jsonb)'
]::regprocedure[]) signature;

create or replace function public.spray_campaign_counts535(p_finding bigint,p_facts jsonb) returns jsonb
language sql stable set search_path=pg_catalog,pg_temp as $$
    with names as materialized (select * from public.spray_campaign_names573(p_finding)), totals as (
        select sum(counted_attempts)::bigint attempts,max(counted_last_at) last_at,count(*) account_count from names
    )
    select case when p_facts is null or account_count=0 then p_facts else p_facts||jsonb_build_object(
        'attempts',(p_facts->>'attempts')::bigint+coalesce(totals.attempts,0),
        'last_failure',greatest((p_facts->>'last_failure')::timestamptz,totals.last_at),
        'last',greatest((p_facts->>'last')::timestamptz,totals.last_at),
        'account_count',greatest((p_facts->>'account_count')::bigint,totals.account_count),
        'accounts',(select jsonb_agg(label order by first_at desc,attempts desc,label) from (
            select label,attempts,first_at from names order by first_at desc,attempts desc,label limit 20) sample)
    ) end from totals
$$;

create or replace function public.apply_spray_campaign_delta565(p_finding bigint,p_names jsonb) returns jsonb
language plpgsql set search_path=pg_catalog,pg_temp as $$
declare totals public.spray_campaign_totals565;
begin
    select * into totals from public.spray_campaign_totals565 where finding_id=p_finding for update;
    if totals.valid is not true or not coalesce(totals.sample->0 ? 'first_at',false) then
        insert into public.spray_campaign_totals565(finding_id) values(p_finding) on conflict do nothing;
        delete from public.spray_campaign_names565 where finding_id=p_finding;
        with names as materialized (select * from public.spray_campaign_names573(p_finding)), written as (
            insert into public.spray_campaign_names565(finding_id,name_key,label,attempts,member,first_at)
            select p_finding,name_key,label,attempts,member,first_at from names
        )
        update public.spray_campaign_totals565 t set valid=true,
            base_facts=public.password_campaign_stored_facts535(p_finding,true),
            counted_attempts=(select sum(counted_attempts)::bigint from names),
            counted_last_at=(select max(counted_last_at) from names),
            name_count=(select count(*) from names),
            sample=(select jsonb_agg(to_jsonb(s) order by s.first_at desc,s.attempts desc,s.label) from (
                select name_key,label,attempts,first_at from names order by first_at desc,attempts desc,label limit 20
            ) s)
        where t.finding_id=p_finding returning t.* into totals;
    else
        with delta as materialized (
            select name_key,min(label) label,sum(attempts) attempts,min(first_at) first_at,max(last_at) last_at
            from jsonb_to_recordset(p_names) d(name_key text,label text,attempts bigint,first_at timestamptz,last_at timestamptz)
            group by name_key
        ), changed as (
            insert into public.spray_campaign_names565 as n(finding_id,name_key,label,attempts,member,first_at)
            select p_finding,name_key,label,attempts,false,first_at from delta order by name_key
            on conflict(finding_id,name_key) do update set attempts=n.attempts+excluded.attempts,
                label=case when n.member then n.label else least(n.label,excluded.label) end,
                first_at=least(n.first_at,excluded.first_at)
            returning with (old as previous) previous.finding_id is null as added
        )
        update public.spray_campaign_totals565 t set
            counted_attempts=t.counted_attempts+(select sum(attempts)::bigint from delta),
            counted_last_at=greatest(t.counted_last_at,(select max(last_at) from delta)),
            name_count=t.name_count+(select count(*) from changed where added)
        where t.finding_id=p_finding returning t.* into totals;

        -- An out-of-order failure can move a name down the ranking. Read the
        -- first twenty from the ordered cache after applying the whole delta.
        update public.spray_campaign_totals565 t set sample=(
            select jsonb_agg(to_jsonb(s) order by s.first_at desc,s.attempts desc,s.label) from (
                select name_key,label,attempts,first_at from public.spray_campaign_names565 where finding_id=p_finding
                order by first_at desc,attempts desc,label limit 20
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

create index spray_campaign_names_priority573 on public.spray_campaign_names565(finding_id,first_at desc,attempts desc,label);

select public.patch_password_kerberos573('public.partition_failed_logons_batch570(jsonb,jsonb)',
    $old$stored.attempts-coalesce(previous.attempts,0) as attempts,stored.last_at$old$,
    $new$stored.attempts-coalesce(previous.attempts,0) as attempts,stored.first_at,stored.last_at$new$);

insert into public.password_kerberos_restore573
select 'public.archive_spray_names535(date)'::regprocedure,pg_get_functiondef('public.archive_spray_names535(date)'::regprocedure);
create or replace function public.archive_spray_names535(p_day date) returns void
language sql set search_path=pg_catalog,pg_temp as $$
    with retiring as materialized (
        select n.finding_id,n.name_key,n.display_name label,n.attempts,n.first_at,n.last_at
        from public.spray_finding_names n where n.day=p_day
    ), findings as (
        select distinct finding_id from retiring
    ), combined as (
        select * from retiring
        union all
        select f.finding_id,x.name_key,x.label,x.attempts,coalesce(x.first_at,'-infinity'),x.last_at from findings f
        join public.problem_campaigns444 campaign using(finding_id),
            jsonb_to_recordset(campaign.retired_spray_names535) x(name_key text,label text,attempts bigint,first_at timestamptz,last_at timestamptz)
    ), folded as (
        select finding_id,name_key,min(label) label,sum(attempts)::bigint attempts,min(first_at) first_at,max(last_at) last_at
        from combined group by finding_id,name_key
    ), facts as (
        select finding_id,jsonb_agg(to_jsonb(folded)-'finding_id' order by name_key) names from folded group by finding_id
    )
    update public.problem_campaigns444 campaign set retired_spray_names535=facts.names
    from facts where campaign.finding_id=facts.finding_id
$$;

select public.patch_password_kerberos573('public.password_spray_campaign_facts568(bigint,boolean)',
    'where finding_id=p_finding and valid;',
    $new$where finding_id=p_finding and valid and sample->0 ? 'first_at';$new$);

drop function public.patch_password_kerberos573(regprocedure,text,text,integer);
insert into public.schema_migrations(version,name) values(573,'password_kerberos_failures');
reset role;
commit;
