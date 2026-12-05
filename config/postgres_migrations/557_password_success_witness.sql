begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_success_witness557'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=548 and name='hot_processing_retention')
       or exists(select 1 from public.schema_migrations where version>=557) then
        raise exception 'password_success_witness557_preflight' using errcode='55000';
    end if;
end $$;

grant update(severity) on public.findings to adlog_storage_owner;
set local role adlog_storage_owner;

create table public.password_success_functions557(signature regprocedure primary key,definition text not null);
create table public.password_success_repair557(
    singleton boolean primary key default true check(singleton),
    last_id bigint not null default 0,
    end_id bigint not null
);
revoke all on public.password_success_functions557,public.password_success_repair557 from public;
insert into public.password_success_repair557(end_id) select coalesce(max(id),0) from public.findings;

create function public.password_account557(p_name text,p_netbios text,p_fqdn text) returns text
language sql immutable strict set search_path=pg_catalog,pg_temp as $$
    with names as (select casefold(btrim(p_name) collate pg_catalog.pg_unicode_fast) as name,
        casefold(p_netbios collate pg_catalog.pg_unicode_fast) as netbios,
        casefold(p_fqdn collate pg_catalog.pg_unicode_fast) as fqdn),
    subject as (select case
        when name !~ '[@\\]' then name
        when split_part(name,chr(92),1) in (netbios,fqdn) and name ~ '^[^@\\]+\\[^@\\]+$'
            then split_part(name,chr(92),2)
        when split_part(name,'@',2) in (netbios,fqdn) and name ~ '^[^@\\]+@[^@\\]+$'
            then split_part(name,'@',1) end as name from names)
    select btrim(name) from subject
    where btrim(name) not in ('','-','system','local service','network service') and right(btrim(name),1)<>'$'
$$;

create function public.password_address557(p_address text) returns inet
language sql immutable strict set search_path=pg_catalog,pg_temp as $$
    with parsed as (select case when p_address ~ '^[0-9a-fA-F:.]+(%[^%]+)?$'
        and (strpos(p_address,'%')=0 or strpos(split_part(p_address,'%',1),':')>0)
        and pg_input_is_valid(split_part(p_address,'%',1),'inet') then split_part(p_address,'%',1)::inet end as ip),
    normalized as (select case when ip <<= '::ffff:0:0/96'::inet
        then inet '0.0.0.0' + (ip - inet '::ffff:0:0') else ip end as ip from parsed)
    select ip from normalized where not (ip <<= '127.0.0.0/8'::inet) and ip not in ('::1','::','0.0.0.0')
$$;

-- Return one pair from this finding's retained copies. A campaign pair must
-- belong to one producer scenario, with matching hashes for both references.
create function public.password_success_pair557(p_finding bigint,p_facts jsonb,p_campaign boolean)
returns bigint[] language sql stable set search_path=pg_catalog,pg_temp as $$
    with events as materialized (
        select c.event_id,c.time_created_utc as at,c.event_kind,c.domain_id,c.source_sha256,
            coalesce(d.netbios_name,'') as netbios,coalesce(d.fqdn,'') as fqdn,
            public.password_account557(coalesce(c.method#>>'{$principals,TargetUserName}',c.fields->>'TargetUserName'),
                coalesce(d.netbios_name,''),coalesce(d.fqdn,'')) as account,
            public.password_address557(btrim(coalesce(c.method#>>'{$principals,IpAddress}',c.fields->>'IpAddress'))) as address
        from public.finding_event_copies337 c left join public.domains d on d.id=c.domain_id
        where c.finding_id=p_finding and c.evidence_role='semantic_scenario'
          and exists (select 1 from public.finding_event_copies337 success where success.finding_id=p_finding
              and success.evidence_role='semantic_scenario' and success.event_kind=4624)
          and (c.event_kind in (4624,4625) or c.event_kind=4776 and
              coalesce(c.outcome->>'Status',c.fields->>'Status',c.method->>'Status') ~* '^(0x)?[0-9a-f]*[1-9a-f][0-9a-f]*$')
    ), pairs as materialized (
        select s.event_id as success_id,f.event_id as failure_id,s.at as success_at,f.at as failure_at,
            s.source_sha256 as success_hash,f.source_sha256 as failure_hash,s.account,s.address,s.netbios,s.fqdn
        from events s join events f on f.domain_id=s.domain_id and f.account=s.account and f.address=s.address
        where s.event_kind=4624 and f.event_kind in (4625,4776) and s.at>f.at
          and (p_facts->>'account' is null or s.account=public.password_account557(p_facts->>'account',s.netbios,s.fqdn))
    )
    select array[p.success_id,p.failure_id] from pairs p
    where (not p_campaign and (p_facts is null or public.password_address557(p_facts->>'source')=p.address
        or exists (select 1 from jsonb_array_elements_text(coalesce(p_facts->'address_members',p_facts->'addresses','[]')) a(address)
            where public.password_address557(a.address)=p.address))) or exists (
        select 1 from public.problem_campaign_sources444 part
        where p_campaign and part.finding_id=p_finding and p.failure_at >= (part.facts->>'first')::timestamptz
          and p.failure_at <= (part.facts->>'last_failure')::timestamptz and p.success_at <= (part.facts->>'last')::timestamptz
          and (public.password_address557(part.facts->>'source')=p.address or exists (
              select 1 from jsonb_array_elements_text(coalesce(part.facts->'address_members',part.facts->'addresses','[]')) a(address)
              where public.password_address557(a.address)=p.address
          ))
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
                and ((ref->>'native_id'=p.success_id::text and ref->>'sha256'=encode(p.success_hash,'hex'))
                  or (ref->>'native_id'=p.failure_id::text and ref->>'sha256'=encode(p.failure_hash,'hex')))
              having bool_or(ref->>'native_id'=p.success_id::text) and bool_or(ref->>'native_id'=p.failure_id::text)
          )
    )
    order by p.success_at,p.success_id,p.failure_at,p.failure_id limit 1
$$;

revoke all on function public.password_account557(text,text,text),public.password_address557(text),
    public.password_success_pair557(bigint,jsonb,boolean) from public;

do $$
declare signature regprocedure; original text; patched text;
begin
    signature:='public.password_campaign_stored_facts535(bigint,boolean)'::regprocedure;
    original:=pg_get_functiondef(signature);
    insert into public.password_success_functions557 values(signature,original);
    patched:=replace(original,$old$bool_or((facts->>'password_success')::boolean) as success,$old$,'');
    if patched=original then raise exception 'password_success_witness557_campaign_shape'; end if;
    original:=patched;
    patched:=replace(original,$old$'password_success',success,$old$,$new$'password_success',public.password_success_pair557(p_finding,
        (select facts from parts order by (facts->>'first')::timestamptz,facts->>'account' limit 1),true) is not null,$new$);
    if patched=original then raise exception 'password_success_witness557_campaign_flag_shape'; end if;
    execute patched;

    signature:='public.read_password_threshold_events517(jsonb,text,timestamptz,timestamptz,bigint,timestamptz,bigint,integer)'::regprocedure;
    original:=pg_get_functiondef(signature);
    insert into public.password_success_functions557 values(signature,original);
    patched:=replace(original,$old$'domain_id',h.domain_id)$old$,$new$'domain_id',h.domain_id) || case
            when coalesce(h.method#>>'{$principals,TargetUserName}',h.fields->>'TargetUserName') ~ '[@\\]' then
                coalesce((select jsonb_build_object('domain_netbios',d.netbios_name,'domain_fqdn',d.fqdn)
                    from public.domains d where d.id=h.domain_id),'{}'::jsonb)
            else '{}'::jsonb end$new$);
    if patched=original then raise exception 'password_success_witness557_reader_shape'; end if;
    execute patched;

    signature:='public.publish_password_threshold_facts418(bigint,uuid)'::regprocedure;
    original:=pg_get_functiondef(signature);
    insert into public.password_success_functions557 values(signature,original);
    patched:=replace(original,$old$evidence_domain bigint;$old$,$new$evidence_domain bigint; witness bigint[];$new$);
    if patched=original then raise exception 'password_success_witness557_publication_shape'; end if;
    original:=patched;
    patched:=replace(original,$old$    select array_agg(event_id) into keep_ids from ($old$,$new$    select f.password_threshold_facts418 into current_facts from public.findings f where f.id=p_finding for update;
    witness:=public.password_success_pair557(p_finding,case when routed is null then facts else (
        select part.facts from public.problem_campaign_sources444 part where part.finding_id=p_finding and part.facts is not null
        order by (part.facts->>'first')::timestamptz,part.facts->>'account' limit 1) end,routed is not null);
    facts:=facts||jsonb_build_object('password_success',witness is not null);
    if current_facts is not null then
        current_facts:=current_facts||jsonb_build_object('password_success',witness is not null);
    end if;
    select array_agg(event_id) into keep_ids from ($new$);
    if patched=original then raise exception 'password_success_witness557_witness_shape'; end if;
    original:=patched;
    patched:=replace(original,$old$order by (c.event_id is not distinct from (
             select success.event_id from public.finding_event_copies337 success
             where success.finding_id=p_finding and success.evidence_role='semantic_scenario' and success.event_kind=4624
               and doc->>'rule_id'='qw.password-brute-force'
             order by success.time_created_utc,success.event_id limit 1)) desc,
             c.time_created_utc desc,c.event_id desc limit 40$old$,
        $new$order by coalesce(c.event_id=any(witness),false) desc,c.time_created_utc desc,c.event_id desc limit 40$new$);
    if patched=original then raise exception 'password_success_witness557_retention_shape'; end if;
    original:=patched;
    patched:=replace(original,$old$    select f.password_threshold_facts418 into current_facts from public.findings f where f.id=p_finding for update;
    if routed is not null then$old$,$new$    if routed is not null then$new$);
    if patched=original then raise exception 'password_success_witness557_facts_shape'; end if;
    original:=patched;
    patched:=replace(original,$old$        current_facts:=facts;
    end if;$old$,$new$        current_facts:=facts;
    else
        update public.findings set password_threshold_facts418=current_facts where id=p_finding
          and password_threshold_facts418 is distinct from current_facts;
    end if;$new$);
    if patched=original then raise exception 'password_success_witness557_replay_shape'; end if;
    execute patched;

    signature:='public.refresh_problem_queue_rows543(bigint[])'::regprocedure;
    original:=pg_get_functiondef(signature);
    insert into public.password_success_functions557 values(signature,original);
    patched:=replace(original,$old$coalesce(proof.success,false) as has_success$old$,$new$
            case when i.password_threshold_facts418 is not null
                then coalesce((i.password_threshold_facts418->>'password_success')::boolean,false)
                else proof.success end as has_success$new$);
    if patched=original then raise exception 'password_success_witness557_queue_shape'; end if;
    execute patched;
end $$;

-- Each call commits one ordered page with its cursor. A retry starts at the
-- same page if the finding writes or a deferred queue refresh fails.
create function public.repair_password_success557() returns bigint
language plpgsql security definer set search_path=pg_catalog,pg_temp set lock_timeout='2s' as $$
declare cursor_id bigint; end_at bigint; ids bigint[]; problem record; proven boolean;
begin
    select last_id,end_id into cursor_id,end_at from public.password_success_repair557 for update;
    if cursor_id>=end_at then return 0; end if;
    select array_agg(id order by id) into ids from (
        select f.id from public.findings f where f.id>cursor_id and f.id<=end_at order by f.id limit 256
    ) page;
    for problem in
        select f.id,f.severity,f.password_threshold_facts418 as facts,
            exists(select 1 from public.problem_campaigns444 c where c.finding_id=f.id) as campaign
        from public.findings f where f.id=any(ids) and f.status in ('new','confirmed','repeated','active','review')
          and f.rule_code in ('semantic.qw.password-brute-force','semantic.qw.password-spray')
          and f.password_threshold_facts418 is not null
        order by f.id for update of f
    loop
        proven:=public.password_success_pair557(problem.id,problem.facts,problem.campaign) is not null;
        update public.findings f set password_threshold_facts418=problem.facts||jsonb_build_object('password_success',proven),
            severity=case when proven then 'critical' else 'high' end,updated_at=clock_timestamp()
        where f.id=problem.id and (f.severity is distinct from case when proven then 'critical' else 'high' end
            or (problem.facts->>'password_success')::boolean is distinct from proven);
        if not found then perform public.refresh_problem_queue_rows543(array[problem.id]); end if;
    end loop;
    update public.password_success_repair557 set last_id=coalesce(ids[cardinality(ids)],end_at);
    return coalesce(cardinality(ids),0);
end $$;

revoke all on function public.repair_password_success557() from public;
grant execute on function public.repair_password_success557() to adlog_semantic_worker;
insert into public.schema_migrations(version,name) values(557,'password_success_witness');
commit;
