begin;
select pg_advisory_xact_lock(hashtext('sli_failed_logon_counts535'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=524 and name='short_event_retirement')
       or exists(select 1 from public.schema_migrations where version>=535) then
        raise exception 'failed_logon_counts535_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- A row represents one UTC hour and one finding (zero denotes an
-- independent count). A source and a collector are admitted host text.
create table public.failed_logon_counts(
    hour timestamptz not null check(hour=date_bin(interval '1 hour',hour,'2000-01-01 00:00:00+00')),
    domain_id bigint not null,
    server_id bigint not null,
    computer text not null check(length(computer) between 1 and 256),
    event_kind integer not null check(event_kind in (4625,4771,4776)),
    source text not null check(length(source)<=256),
    finding_id bigint not null default 0 check(finding_id>=0),
    attempts bigint not null check(attempts>0),
    first_at timestamptz not null,
    last_at timestamptz not null,
    samples jsonb not null check(jsonb_typeof(samples)='array' and jsonb_array_length(samples)<=20),
    primary key(hour,domain_id,computer,event_kind,source,finding_id),
    check(hour<=first_at and first_at<=last_at and last_at<hour+interval '1 hour')
) partition by range(hour);
create index failed_logon_counts_scope535 on public.failed_logon_counts(domain_id,last_at desc);
create index failed_logon_counts_finding535 on public.failed_logon_counts(finding_id,hour) where finding_id>0;

create table public.spray_finding_names(
    day date not null,
    finding_id bigint not null,
    scope_key text not null,
    entity_key text not null,
    episode_key text not null,
    name_key text not null check(length(name_key) between 1 and 768),
    display_name text not null check(length(display_name) between 1 and 256),
    attempts bigint not null check(attempts>0),
    first_at timestamptz not null,
    last_at timestamptz not null,
    primary key(day,finding_id,scope_key,entity_key,episode_key,name_key),
    check(first_at<=last_at)
) partition by range(day);
create index spray_finding_names_episode535 on public.spray_finding_names(scope_key,entity_key,episode_key,last_at desc);
create index spray_finding_names_finding535 on public.spray_finding_names(finding_id,name_key);
revoke all on public.failed_logon_counts,public.spray_finding_names from public,adlog_user,adlog_semantic_worker,adlog_storage_worker;
grant select on public.failed_logon_counts to adlog_user;

-- The finding retains its lifetime facts after the hot name rows expire.
alter table public.problem_campaigns444 add column retired_spray_names535 jsonb not null default '[]';

create table public.failed_logon_cleanup535(
    finding_id bigint primary key,
    prior_status text not null,
    prior_reason text,
    prior_closed text,
    prior_updated timestamptz not null,
    changed_at timestamptz not null,
    history_id bigint
);
revoke all on public.failed_logon_cleanup535 from public;

create table public.failed_logon_restore_functions535(signature regprocedure primary key,definition text not null);
revoke all on public.failed_logon_restore_functions535 from public;

create function public.create_failed_logon_partitions535(p_day date) returns void
language plpgsql set search_path=pg_catalog,pg_temp as $$
declare counts text:='failed_logon_counts_d'||to_char(p_day,'YYYYMMDD');
    names text:='spray_finding_names_d'||to_char(p_day,'YYYYMMDD');
begin
    if to_regclass(format('public.%I',counts)) is not null
       and to_regclass(format('public.%I',names)) is not null then return; end if;
    perform pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
    if to_regclass(format('public.%I',counts)) is null then
        execute format('create table if not exists public.%I partition of public.failed_logon_counts for values from (%L) to (%L)',
            counts,p_day::timestamp at time zone 'UTC',(p_day+1)::timestamp at time zone 'UTC');
    end if;
    if to_regclass(format('public.%I',names)) is null then
        execute format('create table if not exists public.%I partition of public.spray_finding_names for values from (%L) to (%L)',
            names,p_day,p_day+1);
    end if;
end $$;
revoke all on function public.create_failed_logon_partitions535(date) from public;

-- Directory context belongs to the bootstrap role in existing installations.
reset role;
create index failed_logon_protected_names535 on public.ad_context_entity_versions
    ((casefold((attributes_json#>>'{attributes,sam_account_name}') collate pg_catalog.pg_unicode_fast)),entity_id)
    where source_section='directory_accounts';
create index failed_logon_protected_upns535 on public.ad_context_entity_versions
    ((casefold((attributes_json#>>'{attributes,user_principal_name}') collate pg_catalog.pg_unicode_fast)),entity_id)
    where source_section='directory_accounts';
set local role adlog_storage_owner;

create function public.failed_logon_account_intervals535(p_domain bigint,p_name text)
returns tstzmultirange language sql stable set search_path=pg_catalog,pg_temp as $$
    select coalesce(range_agg(tstzrange(v.valid_from_utc,v.valid_to_utc)*registry.active_at),'{}')
    from public.ad_context_entity_versions v join public.ad_context_runs r on r.run_id=v.source_run_id
    cross join lateral (
        select tstzrange(d.active_from,d.active_to) as active_at from public.decoy_label_versions d
        where d.entity_id=v.entity_id and d.collection_scope_id='ad-domain:'||p_domain and d.kind='account' and d.active
        union all
        select tstzrange(w.active_from,w.expires_at)*tstzrange(w.valid_from,w.valid_to)
        from public.watch_entry_versions w
        where w.entity_id=v.entity_id and w.collection_scope_id='ad-domain:'||p_domain and w.active
    ) registry
    where r.domain_id=p_domain and r.status='completed' and v.source_section='directory_accounts'
      and (casefold((v.attributes_json#>>'{attributes,sam_account_name}') collate pg_catalog.pg_unicode_fast)=p_name
        or casefold((v.attributes_json#>>'{attributes,user_principal_name}') collate pg_catalog.pg_unicode_fast)=p_name)
$$;
revoke all on function public.failed_logon_account_intervals535(bigint,text) from public;

-- Both paths use the original packet, receipt and allocation attestation.
-- The new path can verify a row without first inserting that row into hot storage.
do $$
declare original text:=pg_get_functiondef('public.attest_short_event337()'::regprocedure);
    derived text;
begin
    derived:=replace(original,'public.attest_short_event337()',
        'public.attest_short_event_input535(new public.event_hot,old public.event_hot,tg_op text)');
    derived:=replace(derived,'RETURNS trigger','RETURNS public.event_hot');
    if derived not like '%public.attest_short_event_input535(%' or derived not like '%RETURNS public.event_hot%' then
        raise exception 'failed_logon_counts535_attestation_shape';
    end if;
    insert into public.failed_logon_restore_functions535 values('public.attest_short_event337()'::regprocedure,original);
    execute derived;
end $$;
revoke all on function public.attest_short_event_input535(public.event_hot,public.event_hot,text) from public;

create or replace function public.attest_short_event337() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    if tg_op='UPDATE' then return public.attest_short_event_input535(new,old,tg_op); end if;
    return public.attest_short_event_input535(new,null,tg_op);
end $$;

create table public.failed_logon_publications535(
    generation bigint not null references public.short_event_generation524(generation) on delete cascade,
    block bigint not null,
    event_ids int8multirange not null check(not isempty(event_ids)),
    primary key(generation,block)
);
revoke all on public.failed_logon_publications535 from public;

create function public.failed_logon_was_counted535(p_id bigint,p_time timestamptz) returns boolean
language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    select exists(select 1 from public.failed_logon_publications535 p
        join public.short_event_generation524 g using(generation)
        where g.day=(p_time at time zone 'UTC')::date and p.block=p_id>>12 and p.event_ids @> p_id)
$$;
revoke all on function public.failed_logon_was_counted535(bigint,timestamptz) from public;

create function public.failed_logon_samples535(p_prior jsonb,p_fresh jsonb) returns jsonb
language sql immutable set search_path=pg_catalog,pg_temp as $$
    select coalesce(jsonb_agg(jsonb_build_object('name',name,'count',attempts) order by prior desc,attempts desc,name),'[]')
    from (
        select v.name,sum(v.count)::bigint as attempts,bool_or(j.prior) as prior
        from (values (p_prior,true),(p_fresh,false)) j(items,prior),
            jsonb_to_recordset(j.items) v(name text,count bigint)
        group by v.name order by bool_or(j.prior) desc,sum(v.count) desc,v.name limit 20
    ) sample
$$;
revoke all on function public.failed_logon_samples535(jsonb,jsonb) from public;

create function public.spray_campaign_counts535(p_finding bigint,p_facts jsonb) returns jsonb
language sql stable set search_path=pg_catalog,pg_temp as $$
    with counted_parts as (
        select n.name_key,n.display_name label,n.attempts,n.last_at
        from public.spray_finding_names n where n.finding_id=p_finding
        union all
        select x.name_key,x.label,x.attempts,x.last_at from public.problem_campaigns444 campaign,
            jsonb_to_recordset(campaign.retired_spray_names535) x(name_key text,label text,attempts bigint,last_at timestamptz)
        where campaign.finding_id=p_finding
    ), counted as materialized (
        select name_key,min(label) label,sum(attempts)::bigint attempts,max(last_at) last_at
        from counted_parts group by name_key
    ), totals as (
        select sum(attempts)::bigint attempts,max(last_at) last_at from counted
    ), members as (
        select casefold(member.name collate pg_catalog.pg_unicode_fast) name_key,min(member.name) label,
            sum(coalesce((p.facts->'account_attempts'->>(member.ordinal::integer-1))::bigint,1)) attempts
        from public.problem_campaign_sources444 p,
        jsonb_array_elements_text(coalesce(p.facts->'account_members',p.facts->'accounts','[]')) with ordinality member(name,ordinal)
        where p.finding_id=p_finding group by 1
    ), names as (
        select coalesce(m.label,c.label) label,coalesce(c.attempts,0)+coalesce(m.attempts,0) attempts
        from counted c full join members m using(name_key)
    )
    select case when totals.attempts is null then p_facts else p_facts||jsonb_build_object(
        'attempts',(p_facts->>'attempts')::bigint+totals.attempts,
        'last_failure',greatest((p_facts->>'last_failure')::timestamptz,totals.last_at),
        'last',greatest((p_facts->>'last')::timestamptz,totals.last_at),
        'account_count',(select count(*) from names),
        'accounts',(select jsonb_agg(label order by attempts desc,label) from (
            select label,attempts from names order by attempts desc,label limit 20) sample)
    ) end from totals
$$;
revoke all on function public.spray_campaign_counts535(bigint,jsonb) from public;

create function public.archive_spray_names535(p_day date) returns void
language sql set search_path=pg_catalog,pg_temp as $$
    with retiring as materialized (
        select n.finding_id,n.name_key,n.display_name label,n.attempts,n.last_at
        from public.spray_finding_names n where n.day=p_day
    ), findings as (
        select distinct finding_id from retiring
    ), combined as (
        select finding_id,name_key,label,attempts,last_at from retiring
        union all
        select f.finding_id,x.name_key,x.label,x.attempts,x.last_at from findings f
        join public.problem_campaigns444 campaign using(finding_id),
            jsonb_to_recordset(campaign.retired_spray_names535) x(name_key text,label text,attempts bigint,last_at timestamptz)
    ), folded as (
        select finding_id,name_key,min(label) as label,sum(attempts)::bigint as attempts,max(last_at) as last_at
        from combined group by finding_id,name_key
    ), facts as (
        select finding_id,jsonb_agg(to_jsonb(folded)-'finding_id' order by name_key) names from folded group by finding_id
    )
    update public.problem_campaigns444 campaign set retired_spray_names535=facts.names
    from facts where campaign.finding_id=facts.finding_id
$$;
revoke all on function public.archive_spray_names535(date) from public;

do $$
declare signature constant regprocedure:='public.password_campaign_facts444(bigint,boolean)';
    original text:=pg_get_functiondef(signature);
    copied text;
begin
    insert into public.failed_logon_restore_functions535 values(signature,original);
    copied:=replace(original,'public.password_campaign_facts444(','public.password_campaign_stored_facts535(');
    if copied=original then raise exception 'failed_logon_counts535_campaign_facts_shape'; end if;
    execute copied;
end $$;
revoke all on function public.password_campaign_stored_facts535(bigint,boolean) from public;

create or replace function public.password_campaign_facts444(p_finding bigint,p_spray boolean) returns jsonb
language sql stable set search_path=pg_catalog,pg_temp as $$
    select case when p_spray and facts is not null then public.spray_campaign_counts535(p_finding,facts) else facts end
    from (select public.password_campaign_stored_facts535(p_finding,p_spray) as facts) stored
$$;

create function public.partition_failed_logons535(p_rows jsonb)
returns table(full_rows jsonb,counted bigint)
language plpgsql set search_path=pg_catalog,pg_temp as $$
declare raw jsonb; hint jsonb; h public.event_hot; origin jsonb; scope_key_input text; entity_key_input text;
    d date; generation_id bigint; target_finding bigint; target_episode text; display_name_input text; folded text; client text;
    episode_first timestamptz; episode_last_failure timestamptz; quiet integer;
    summaries jsonb:='[]'; admitted jsonb:='[]'; cache jsonb:='{}'; cache_key text; episode jsonb;
    protected_intervals jsonb:='{}'; protection_key text;
    status_code text; sub_code text; principal jsonb;
begin
    full_rows:='[]'; counted:=0;
    if not exists(select 1 from jsonb_array_elements(p_rows) j where j ? '$failed_logon_count') then
        full_rows:=p_rows;
        return next;
        return;
    end if;
    -- A duplicate across concurrent live and history packets consults the
    -- same publication ranges before either transaction can add an attempt.
    for cache_key in select distinct value->'method'->>'$server_id' from jsonb_array_elements(p_rows)
        where value ? '$failed_logon_count' order by 1
    loop
        perform pg_advisory_xact_lock(hashtextextended('failed-logon-counts:'||cache_key,0));
    end loop;
    for raw in select value from jsonb_array_elements(p_rows)
        order by (value->>'time_created_utc')::timestamptz,(value->>'event_id')::bigint
    loop
        hint:=raw->'$failed_logon_count';
        if hint is null then full_rows:=full_rows||jsonb_build_array(raw); continue; end if;
        h:=jsonb_populate_record(null::public.event_hot,raw);
        principal:=h.method->'$principals';
        status_code:=lower(coalesce(h.outcome->>'Status',h.fields->>'Status',''));
        sub_code:=lower(coalesce(h.outcome->>'SubStatus',h.fields->>'SubStatus',''));
        if (case h.event_kind
               when 4625 then sub_code in ('0xc0000064','3221225572')
               when 4776 then status_code in ('0xc0000064','3221225572')
               when 4771 then status_code in ('0x6','0x00000006','6')
           end) is not true
           or status_code in ('0xc0000072','3221225586') or sub_code in ('0xc0000072','3221225586')
           or coalesce(principal->>'SubjectUserSid','') not in ('','-','S-1-0-0')
           or coalesce(principal->>'SubjectUserName','') not in ('','-')
           or coalesce(principal->>'TargetUserSid',principal->>'TargetSid','') not in ('','-','S-1-0-0')
           or coalesce(h.fields->>'SubjectLogonId',h.fields->>'TargetLogonId',h.fields->>'LogonId','')<>''
           or exists(select 1 from public.event_hot stored
                     where stored.event_id=h.event_id and stored.time_created_utc=h.time_created_utc) then
            full_rows:=full_rows||jsonb_build_array(raw); continue;
        end if;
        h:=public.attest_short_event_input535(h,null,'INSERT');
        origin:=h.method->'$origin';
        d:=(h.time_created_utc at time zone 'UTC')::date;
        if h.event_record_id is not null and public.failed_logon_was_counted535(h.event_id,h.time_created_utc) then
            counted:=counted+1; continue;
        end if;
        if h.source_sha256 is null or origin->>'plugin_id' is distinct from 'sli.windows.ad-dc' then
            full_rows:=full_rows||jsonb_build_array(raw); continue;
        end if;
        display_name_input:=hint->>'name'; folded:=hint->>'name_key'; client:=hint->>'client';
        -- An unresolved UPN or qualified name can still map to a watched
        -- identity through the normalizer. Keep that evidence intact.
        if display_name_input is not null then
            if folded is null or length(display_name_input)>256 or length(folded)>768
                or strpos(display_name_input,'@')>0 or strpos(display_name_input,chr(92))>0 then
                full_rows:=full_rows||jsonb_build_array(raw); continue;
            end if;
            protection_key:=h.domain_id||':'||folded;
            if not protected_intervals ? protection_key then
                protected_intervals:=jsonb_set(protected_intervals,array[protection_key],
                    to_jsonb(public.failed_logon_account_intervals535(h.domain_id,folded)::text));
            end if;
            if (protected_intervals->>protection_key)::tstzmultirange @> h.time_created_utc then
                full_rows:=full_rows||jsonb_build_array(raw); continue;
            end if;
        end if;
        target_finding:=0; target_episode:=null; scope_key_input:=null; entity_key_input:=null;
        if h.event_kind=4625 and client is not null then
            scope_key_input:=encode(sha256(convert_to((origin-'agent_id'-'log_source_id')::text,'UTF8')),'hex');
            entity_key_input:=encode(sha256(convert_to(to_jsonb(client)::text,'UTF8')),'hex');
            cache_key:=scope_key_input||entity_key_input;
            if not cache ? cache_key then
                perform pg_advisory_xact_lock(hashtextextended('password-episodes:'||scope_key_input||'qw.password-spray',0));
                perform pg_advisory_xact_lock(hashtextextended('problem-campaign:spray:'||h.domain_id,0));
                select jsonb_build_object('finding',c.finding_id,'episode',e.episode_key,
                    'first',least((e.password_state418->>'first')::timestamptz,(e.password_live519->>'first')::timestamptz),
                    'last_failure',greatest((e.password_state418->>'last_failure')::timestamptz,
                        (e.password_live519->>'last_failure')::timestamptz, counted_names.last_at),
                    'quiet',c.quiet_seconds)
                into episode
                from public.semantic_identity_attack_episodes_v301 e
                join public.problem_campaigns444 c on c.finding_id=e.password_finding418 and c.group_key='spray:'||h.domain_id
                join public.findings f on f.id=c.finding_id and f.status in ('new','confirmed','repeated','active','review')
                left join lateral (select max(n.last_at) last_at from public.spray_finding_names n
                    where n.scope_key=e.scope_key and n.entity_key=e.entity_key and n.episode_key=e.episode_key) counted_names on true
                where e.scope_key=scope_key_input and e.entity_key=entity_key_input and e.rule_id='qw.password-spray'
                order by greatest((e.password_state418->>'last_failure')::timestamptz,
                    (e.password_live519->>'last_failure')::timestamptz,counted_names.last_at) desc nulls last,e.episode_key
                limit 1;
                cache:=jsonb_set(cache,array[cache_key],coalesce(episode,'null'));
            end if;
            episode:=cache->cache_key;
            episode_first:=(episode->>'first')::timestamptz;
            episode_last_failure:=(episode->>'last_failure')::timestamptz;
            quiet:=(episode->>'quiet')::integer;
            if (episode_first<=h.time_created_utc and h.time_created_utc<episode_last_failure+make_interval(secs=>quiet)) is not true then
                full_rows:=full_rows||jsonb_build_array(raw); continue;
            end if;
            target_finding:=(episode->>'finding')::bigint;
            target_episode:=episode->>'episode';
            cache:=jsonb_set(cache,array[cache_key,'last_failure'],to_jsonb(greatest(episode_last_failure,h.time_created_utc)));
        end if;
        select g.generation into strict generation_id from public.short_event_generation524 g where g.day=d and not g.retired;
        admitted:=admitted||jsonb_build_array(jsonb_build_object('generation',generation_id,'event_id',h.event_id));
        summaries:=summaries||jsonb_build_array(jsonb_build_object('day',d,'at',h.time_created_utc,
            'domain_id',h.domain_id,'server_id',h.method->>'$server_id','computer',h.computer,'event_kind',h.event_kind,'source',coalesce(client,h.source,''),
            'finding_id',target_finding,'scope_key',scope_key_input,'entity_key',entity_key_input,'episode_key',target_episode,
            'name',display_name_input,'name_key',folded));
        counted:=counted+1;
    end loop;

    insert into public.failed_logon_publications535 as p(generation,block,event_ids)
    select a.generation,a.event_id>>12,range_agg(int8range(a.event_id,nullif(a.event_id,9223372036854775807)+1,'[)'))
    from jsonb_to_recordset(admitted) a(generation bigint,event_id bigint) group by 1,2 order by 1,2
    on conflict(generation,block) do update set event_ids=p.event_ids+excluded.event_ids;

    with rows as (
        select date_bin(interval '1 hour',r.at,'2000-01-01 00:00:00+00') as hour,r.*
        from jsonb_to_recordset(summaries) r(at timestamptz,domain_id bigint,server_id bigint,computer text,event_kind integer,source text,finding_id bigint,name text)
    ), by_name as (
        select hour,domain_id,computer,event_kind,source,finding_id,name,min(server_id) as server_id,
            count(*) as attempts,min(at) as first_at,max(at) as last_at
        from rows group by hour,domain_id,computer,event_kind,source,finding_id,name
    ), buckets as materialized (
        select hour,domain_id,min(server_id) as server_id,computer,event_kind,source,finding_id,
            sum(attempts) as attempts,min(first_at) as first_at,max(last_at) as last_at,
            jsonb_agg(jsonb_build_object('name',name,'count',attempts)) filter(where name is not null) as samples
        from by_name group by hour,domain_id,computer,event_kind,source,finding_id
    )
    insert into public.failed_logon_counts as c(hour,domain_id,server_id,computer,event_kind,source,finding_id,attempts,first_at,last_at,samples)
    select hour,domain_id,server_id,computer,event_kind,source,finding_id,attempts,first_at,last_at,
        public.failed_logon_samples535('[]',samples)
    from buckets order by hour,domain_id,computer,event_kind,source,finding_id
    on conflict(hour,domain_id,computer,event_kind,source,finding_id) do update set attempts=c.attempts+excluded.attempts,
        first_at=least(c.first_at,excluded.first_at),last_at=greatest(c.last_at,excluded.last_at),
        samples=public.failed_logon_samples535(c.samples,(select b.samples from buckets b
            where (b.hour,b.domain_id,b.computer,b.event_kind,b.source,b.finding_id)
                =(excluded.hour,excluded.domain_id,excluded.computer,excluded.event_kind,excluded.source,excluded.finding_id)));

    insert into public.spray_finding_names as n(day,finding_id,scope_key,entity_key,episode_key,name_key,display_name,attempts,first_at,last_at)
    select r.day,r.finding_id,r.scope_key,r.entity_key,r.episode_key,r.name_key,min(r.name),count(*),min(r.at),max(r.at)
    from jsonb_to_recordset(summaries) r(day date,finding_id bigint,scope_key text,entity_key text,episode_key text,name_key text,name text,at timestamptz)
    where r.finding_id>0 group by r.day,r.finding_id,r.scope_key,r.entity_key,r.episode_key,r.name_key order by 1,2,3,4,5,6
    on conflict on constraint spray_finding_names_pkey do update set attempts=n.attempts+excluded.attempts,
        first_at=least(n.first_at,excluded.first_at),last_at=greatest(n.last_at,excluded.last_at);

    with affected as (
        select r.finding_id,max(r.at) as last_at from jsonb_to_recordset(summaries) r(finding_id bigint,at timestamptz)
        where r.finding_id>0 group by r.finding_id
    )
    update public.problem_campaigns444 c set last_failure=greatest(c.last_failure,a.last_at)
    from affected a where c.finding_id=a.finding_id;

    update public.findings f set password_threshold_facts418=public.password_campaign_facts444(f.id,true)
    where f.id in (select r.finding_id from jsonb_to_recordset(summaries) r(finding_id bigint) where r.finding_id>0);

    return next;
end $$;
revoke all on function public.partition_failed_logons535(jsonb) from public;

create function public.read_spray_continuity535(s jsonb,p_through timestamptz)
returns table(entity_key text,episode_key text,first_at timestamptz,last_failure timestamptz,history boolean)
language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
declare sk text:=public.password_threshold_scope418(s,'qw.password-spray');
begin
    return query
    select distinct on(e.entity_key) e.entity_key,e.episode_key,
        least((e.password_state418->>'first')::timestamptz,(e.password_live519->>'first')::timestamptz),
        n.last_at,e.password_state418 is not null
    from public.semantic_identity_attack_episodes_v301 e
    join public.findings f on f.id=e.password_finding418 and f.status in ('new','confirmed','repeated','active','review')
    cross join lateral (select max(spray.last_at) last_at from public.spray_finding_names spray
        where spray.scope_key=e.scope_key and spray.entity_key=e.entity_key and spray.episode_key=e.episode_key
          and spray.last_at<=p_through) n
    where e.scope_key=sk and e.rule_id='qw.password-spray' and n.last_at is not null
    order by e.entity_key,n.last_at desc,e.episode_key;
end $$;
revoke all on function public.read_spray_continuity535(jsonb,timestamptz) from public;
grant execute on function public.read_spray_continuity535(jsonb,timestamptz) to adlog_semantic_worker;

do $$
declare signature constant regprocedure:='public.write_short_events349(jsonb)';
    original text:=pg_get_functiondef(signature);
    patched text;
begin
    insert into public.failed_logon_restore_functions535 values(signature,original);
    patched:=replace(original,$old$begin
    perform public.create_event_storage_partitions$old$,$new$declare split record;
begin
    perform public.create_event_storage_partitions$new$);
    if patched=original then raise exception 'failed_logon_counts535_writer_declaration_shape'; end if;
    original:=patched;
    patched:=replace(original,$old$    lock table only public.event_hot in row exclusive mode;$old$,
        $new$    perform public.create_failed_logon_partitions535(d) from (
        select distinct ((value->>'time_created_utc')::timestamptz at time zone 'UTC')::date as d
        from jsonb_array_elements(p_rows) where value ? '$failed_logon_count'
    ) days order by d;
    lock table only public.event_hot in row exclusive mode;$new$);
    if patched=original then raise exception 'failed_logon_counts535_writer_partition_shape'; end if;
    original:=patched;
    patched:=replace(original,$old$    perform public.verify_short_event_retirement524(p_rows,false);$old$,
        $new$    select * into strict split from public.partition_failed_logons535(p_rows);
    p_rows:=split.full_rows;
    perform public.verify_short_event_retirement524(p_rows,false);$new$);
    if patched=original then raise exception 'failed_logon_counts535_writer_split_shape'; end if;
    original:=patched;
    patched:=replace(original,$old$                (select count(*) from incoming i where exists($old$,
        $new$                split.counted+(select count(*) from incoming i where exists($new$);
    if patched=original then raise exception 'failed_logon_counts535_writer_proof_shape'; end if;
    execute patched;
end $$;

do $$
declare signature constant regprocedure:='public.write_generic_short_events388(jsonb)';
    original text:=pg_get_functiondef(signature);
    patched text;
begin
    insert into public.failed_logon_restore_functions535 values(signature,original);
    patched:=replace(original,$old$    join public.event_hot h using(event_id,time_created_utc)$old$,
        $new$    left join public.event_hot h using(event_id,time_created_utc)$new$);
    if patched=original then raise exception 'failed_logon_counts535_generic_join_shape'; end if;
    original:=patched;
    patched:=replace(original,$old$    where h.event_record_id=proof.record_id$old$,
        $new$    where (h.event_id is null and public.failed_logon_was_counted535(r.event_id,r.time_created_utc))
       or (h.event_record_id=proof.record_id$new$);
    if patched=original then raise exception 'failed_logon_counts535_generic_proof_shape'; end if;
    original:=patched;
    patched:=replace(original,$old$r.outcome,r.fields);$old$,$new$r.outcome,r.fields));$new$);
    if patched=original then raise exception 'failed_logon_counts535_generic_comparison_shape'; end if;
    execute patched;
end $$;

do $$
declare signature constant regprocedure:='public.expire_short_storage_partitions342(timestamptz,timestamptz,timestamptz)';
    original text:=pg_get_functiondef(signature);
    patched text;
begin
    insert into public.failed_logon_restore_functions535 values(signature,original);
    patched:=replace(original,
        $old$(p.relname='event_hot' and c.relname~'^event_hot_d[0-9]{8}$')$old$,
        $new$(p.relname in ('event_hot','failed_logon_counts','spray_finding_names')
                and c.relname~('^'||p.relname||'_d[0-9]{8}$'))$new$);
    if patched=original then raise exception 'failed_logon_counts535_partition_inventory_shape'; end if;
    original:=patched;
    patched:=replace(original,$old$if child.parent='event_hot' then
            upper_day$old$,
        $new$if child.parent in ('event_hot','failed_logon_counts','spray_finding_names') then
            upper_day$new$);
    if patched=original then raise exception 'failed_logon_counts535_partition_window_shape'; end if;
    original:=patched;
    patched:=replace(original,$old$if child.parent='event_cold_daily' then actual_upper$old$,
        $new$if child.parent in ('event_cold_daily','spray_finding_names') then actual_upper$new$);
    if patched=original then raise exception 'failed_logon_counts535_partition_bound_shape'; end if;
    original:=patched;
    patched:=replace(original,$old$elsif child.parent='ad_snapshot_change_history' then snapshot_partitions$old$,
        $new$elsif child.parent in ('failed_logon_counts','spray_finding_names') then hot_partitions:=hot_partitions+1;
            elsif child.parent='ad_snapshot_change_history' then snapshot_partitions$new$);
    if patched=original then raise exception 'failed_logon_counts535_partition_expiry_shape'; end if;
    original:=patched;
    patched:=replace(original,$old$            execute format('drop table public.%I',child.relname);$old$,
        $new$            if child.parent='spray_finding_names' then perform public.archive_spray_names535(upper_day-1); end if;
            execute format('drop table public.%I',child.relname);$new$);
    if patched=original then raise exception 'failed_logon_counts535_partition_archive_shape'; end if;
    execute patched;
end $$;

do $$
declare
    signature constant regprocedure:='public.read_password_threshold_events517(jsonb,text,timestamptz,timestamptz,bigint,timestamptz,bigint,integer)';
    original text:=pg_get_functiondef(signature);
    patched text;
begin
    insert into public.failed_logon_restore_functions535 values(signature,original);
    patched:=replace(original,$old$            'domain_id',h.domain_id)$old$,
        $new$            'SubStatus',left(coalesce(h.outcome->>'SubStatus',h.fields->>'SubStatus',h.method->>'SubStatus'),32),
            'domain_id',h.domain_id)$new$);
    if patched=original then raise exception 'failed_logon_counts535_threshold_fields_shape'; end if;
    execute patched;
end $$;

-- The bootstrap role owns findings and finding_status_history.
reset role;

insert into public.failed_logon_cleanup535(finding_id,prior_status,prior_reason,prior_closed,prior_updated,changed_at)
select f.id,f.status,f.status_reason,f.closed_at,f.updated_at,transaction_timestamp()
from public.findings f
cross join lateral (
    select count(*) as copied,
        count(distinct (e.time_created_utc,e.event_id)) as distinct_events,
        bool_and((case e.event_kind
            when 4625 then lower(coalesce(e.outcome->>'SubStatus',e.fields->>'SubStatus',e.method->>'SubStatus'))='0xc0000064'
            when 4776 then lower(coalesce(e.outcome->>'Status',e.fields->>'Status',e.method->>'Status'))='0xc0000064'
            when 4771 then lower(coalesce(e.outcome->>'Status',e.fields->>'Status',e.method->>'Status',
                e.outcome->>'FailureCode',e.fields->>'FailureCode')) in ('0x6','0x00000006')
        end) is true) as all_unknown
    from public.finding_event_copies337 e where e.finding_id=f.id
) e
where f.rule_code='semantic.qw.password-brute-force'
  and f.status in ('new','confirmed','repeated','active','review')
  and e.all_unknown and e.copied=e.distinct_events
  and to_jsonb(e.copied)=f.password_threshold_facts418->'attempts'
for update of f;

with closed as (
    update public.findings f set status='closed',status_reason='account_does_not_exist',
        closed_at=r.changed_at::text,updated_at=r.changed_at
    from public.failed_logon_cleanup535 r where f.id=r.finding_id
    returning f.id,r.prior_status,r.changed_at
), history as (
    insert into public.finding_status_history(finding_id,old_status,new_status,changed_at,changed_by,note)
    select id,prior_status,'closed',changed_at,'SLI','account_does_not_exist' from closed
    returning id,finding_id
)
update public.failed_logon_cleanup535 r set history_id=h.id from history h where r.finding_id=h.finding_id;

set local role adlog_storage_owner;
insert into public.schema_migrations(version,name) values(535,'failed_logon_counts');
commit;
