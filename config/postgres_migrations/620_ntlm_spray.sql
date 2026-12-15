begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_password_threshold418'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=619 and name='dpapi_backup_key')
       or exists(select 1 from public.schema_migrations where version>=620) then
        raise exception 'ntlm_spray620_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Preserve the installed definitions, including changes from earlier migrations.
create table public.ntlm_spray_restore620(signature regprocedure primary key,definition text not null);
revoke all on public.ntlm_spray_restore620 from public,adlog_user,adlog_semantic_worker,adlog_storage_worker;
create function public.patch_ntlm620(signature620 regprocedure,needle text,substitution text)
returns void language plpgsql set search_path=pg_catalog,pg_temp as $$
declare original text:=pg_get_functiondef(signature620);
begin
    if length(original)-length(replace(original,needle,''))<>length(needle) then
        raise exception 'ntlm_spray620_shape: % %',signature620,needle;
    end if;
    insert into public.ntlm_spray_restore620 values(signature620,original) on conflict do nothing;
    execute replace(original,needle,substitution);
end $$;
revoke all on function public.patch_ntlm620(regprocedure,text,text) from public;

-- Count unknown users as before, retaining a compact, hash-bound observation in
-- the same daily partitions as 4625. Never substitute the recorder for the client.
alter table public.failed_logon_spray_inputs555
    add column validation_kind integer not null default 4625 check(validation_kind in (4625,4776)),
    add column workstation text check(length(workstation)<=256);
create or replace view public.password_threshold_inputs555 as
    select time_created_utc,event_id,event_record_id,event_kind,domain_id,actor,target,source,computer,
        method,outcome,fields,source_sha256,method#>>'{$origin,source_instance_id}' as source_instance_id,false as counted
    from public.event_hot
    union all
    select time_created_utc,event_id,event_record_id,validation_kind,domain_id,
        null::varchar(512),account::varchar(512),case when validation_kind=4625 then source end::varchar(512),computer::varchar(512),
        jsonb_build_object('$origin',origin,'$channel','Security','$provider',provider,
            '$principals',jsonb_strip_nulls(jsonb_build_object('TargetUserName',account,'TargetDomainName',account_domain,
                'IpAddress',case when validation_kind=4625 then source end,
                'Workstation',case when validation_kind=4776 then workstation end,
                'WorkstationName',case when validation_kind=4625 then workstation end))),
        jsonb_strip_nulls(jsonb_build_object('Status',status,'SubStatus',case when validation_kind=4625 then '0xc0000064' end)),
        '{}'::jsonb,source_sha256,origin->>'source_instance_id',true
    from public.failed_logon_spray_inputs555;

do $$ declare fn regprocedure:='public.partition_failed_logons_batch570(jsonb,jsonb)'::regprocedure;
begin
    perform public.patch_ntlm620(fn,$a$'target_domain',c.principal->>'TargetDomainName',$a$,
        $b$'target_domain',c.principal->>'TargetDomainName',
            'workstation',case when c.event_kind=4776 then coalesce(c.principal->>'Workstation',c.fields->>'Workstation')
                else coalesce(c.principal->>'WorkstationName',c.fields->>'WorkstationName') end,$b$);
    perform public.patch_ntlm620(fn,'client text,name text,name_key text,target_domain text,','workstation text,client text,name text,name_key text,target_domain text,');
    perform public.patch_ntlm620(fn,'(b.event_kind=4625 and b.client is not null and not coalesce(sm.in_episode,false)) as needs_spray_input',
        $b$((b.event_kind=4625 and b.client is not null and not coalesce(sm.in_episode,false))
                 or (b.event_kind=4776 and length(b.name) between 1 and 256 and length(b.workstation)<=256
                     and btrim(b.workstation) not in ('','-'))) as needs_spray_input$b$);
    perform public.patch_ntlm620(fn,$a$'target_domain',r.target_domain,$a$,
        $b$'workstation',case when length(r.workstation)<=256 then r.workstation end,'target_domain',r.target_domain,$b$);
    perform public.patch_ntlm620(fn,'origin,source_sha256,source,account,account_domain,provider,status',
        'origin,source_sha256,source,account,account_domain,provider,status,validation_kind,workstation');
    perform public.patch_ntlm620(fn,'r.client,r.name,r.target_domain,r.provider,r.status',
        $b$coalesce(r.client,'-'),r.name,r.target_domain,r.provider,r.status,r.event_kind,r.workstation$b$);
    perform public.patch_ntlm620(fn,'provider text,status text,needs_spray_input boolean',
        'provider text,status text,needs_spray_input boolean,event_kind integer,workstation text');
end $$;

-- Keep IP-only pages compact. A missing workstation needs no extra field
-- on every read of an overlapping threshold window.
select public.patch_ntlm620(
    'public.read_password_threshold_events517(jsonb,text,timestamptz,timestamptz,bigint,timestamptz,bigint,integer)',
    $a$'domain_id',h.domain_id)$a$,
    $b$'domain_id',h.domain_id) || case
        when r='qw.password-spray' and h.event_kind in (4625,4776)
            and (h.method->'$principals' ?| array['Workstation','WorkstationName']
                or h.fields ?| array['Workstation','WorkstationName'])
        then jsonb_build_object('Workstation',
                left(coalesce(h.method#>>'{$principals,Workstation}',h.method#>>'{$principals,WorkstationName}',
                    h.fields->>'Workstation',h.fields->>'WorkstationName'),257))
        else '{}'::jsonb end$b$);

-- Only warm stations with new activity. Do not widen the paged IP or brute-force pass.
create function public.ntlm_history620(s jsonb,hosts text[],lo timestamptz,hi timestamptz,checkpoint bigint,live boolean,
    witnesses text[],after_id bigint)
returns table(native_id bigint,occurred_at_utc timestamptz,sha256 text,fields jsonb)
language plpgsql stable security definer set search_path=pg_catalog,pg_temp set plan_cache_mode=force_custom_plan as $$
declare k text:=public.password_threshold_scope418(s,'qw.password-spray');
    b public.finding_evidence_source_bindings:=public.password_v2_source_binding(s);
begin
    return query
    select h.event_id,h.time_created_utc,encode(h.source_sha256,'hex'),
        jsonb_build_object('TargetUserName',left(coalesce(h.method#>>'{$principals,TargetUserName}',h.fields->>'TargetUserName'),257),
            'Workstation',w.name,'Status',left(coalesce(h.outcome->>'Status',h.fields->>'Status',h.method->>'Status'),32),
            'domain_id',h.domain_id)
    from public.password_threshold_inputs555 h
    cross join lateral (select coalesce(h.method#>>'{$principals,Workstation}',h.fields->>'Workstation',
        h.method#>>'{$principals,WorkstationName}',h.fields->>'WorkstationName') as name) w
    where h.event_kind=4776 and h.time_created_utc between lo and hi and h.event_id>after_id and h.event_id<=checkpoint
      and lower(coalesce(h.outcome->>'Status',h.fields->>'Status',h.method->>'Status')) in
          ('0xc000006a','0xc0000064','3221225578','3221225572')
      and h.source_instance_id=s->>'source_instance_id' and h.source_sha256 is not null and h.method->>'$channel'='Security'
      and (h.method->'$origin')-'agent_id'-'log_source_id'=s
      and h.method#>>'{$origin,agent_id}'=b.agent_id::text and h.method#>>'{$origin,log_source_id}'=b.log_source_id::text
      and length(w.name)<=256 and (casefold(btrim(w.name) collate pg_catalog.pg_unicode_fast)=any(hosts)
          or (cardinality(witnesses)>0 and casefold((btrim(w.name)||chr(10)||
              btrim(coalesce(h.method#>>'{$principals,TargetUserName}',h.fields->>'TargetUserName')))
              collate pg_catalog.pg_unicode_fast)=any(witnesses)))
      and not exists(select 1 from public.password_threshold_deferred539 d where d.scope_key=k
          and d.rule_id='qw.password-spray' and d.live=$6 and d.native_id=h.event_id)
    order by h.event_id limit 8192;
end $$;
revoke all on function public.ntlm_history620(jsonb,text[],timestamptz,timestamptz,bigint,boolean,text[],bigint) from public;
grant execute on function public.ntlm_history620(jsonb,text[],timestamptz,timestamptz,bigint,boolean,text[],bigint) to adlog_semantic_worker;

-- A workstation episode has its own identity. The domain-wide IP campaign
-- would combine unrelated workstations and discard the station name.
select public.patch_ntlm620('public.problem_campaign_route444(uuid,bigint)',
    $a$key:=public.password_campaign_key444(rule,domain,facts);$a$,
    $b$if rule='qw.password-spray' and facts ? 'workstation' then return null; end if;
        key:=public.password_campaign_key444(rule,domain,facts);$b$);

-- Confirm the pair from retained native evidence before elevating the finding.
select public.patch_ntlm620('public.publish_password_threshold_facts418(bigint,uuid)',
    $a$    facts:=facts||jsonb_build_object('password_success',witness is not null);$a$,
    $b$    if doc->>'rule_id'='qw.password-spray' and facts ? 'workstation' then
        if (facts->>'domain_id')::bigint is distinct from public.password_threshold_domain420(s)
           or exists(select 1 from public.finding_event_copies337 c where c.finding_id=p_finding
              and c.evidence_role='semantic_scenario' and c.domain_id is distinct from (facts->>'domain_id')::bigint)
        then raise exception 'ntlm_spray620_domain_denied' using errcode='42501'; end if;
        with validations as materialized (
            select c.event_id,c.time_created_utc,
                casefold(btrim(coalesce(c.method#>>'{$principals,TargetUserName}',c.fields->>'TargetUserName')) collate pg_catalog.pg_unicode_fast) as account,
                lower(coalesce(c.outcome->>'Status',c.fields->>'Status',c.method->>'Status')) as status
            from public.finding_event_copies337 c
            where c.finding_id=p_finding and c.evidence_role='semantic_scenario' and c.event_kind=4776
              and casefold(btrim(coalesce(c.method#>>'{$principals,Workstation}',c.fields->>'Workstation',
                  c.method#>>'{$principals,WorkstationName}',c.fields->>'WorkstationName')) collate pg_catalog.pg_unicode_fast)
                =casefold((facts->>'workstation') collate pg_catalog.pg_unicode_fast)
        )
        select array[ok.event_id,bad.event_id] into witness
        from validations ok join validations bad using(account)
        where ok.status ~ '^(0x)?0+$' and bad.status in ('0xc000006a','0xc0000064','3221225578','3221225572')
          and ok.time_created_utc>bad.time_created_utc and ok.time_created_utc<=bad.time_created_utc+interval '24 hours'
        order by ok.time_created_utc desc limit 1;
    end if;
    facts:=facts||jsonb_build_object('password_success',witness is not null);$b$);

drop function public.patch_ntlm620(regprocedure,text,text);
reset role;
insert into public.schema_migrations(version,name) values(620,'ntlm_spray');
commit;
