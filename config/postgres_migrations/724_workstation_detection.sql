begin;
select pg_advisory_xact_lock(hashtext('sli_workstation_detection724'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select from public.schema_migrations where version=720 and name='file_outside_hours')
       or exists(select from public.schema_migrations where version>=724) then
        raise exception 'workstation_detection724_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Keep the original activation even across a safe rollback and reinstall.
create table if not exists public.workstation_activation724(
    installation_id uuid not null,rule text not null,activated_at timestamptz not null,
    primary key(installation_id,rule));
revoke all on public.workstation_activation724 from public,adlog_user,adlog_semantic_worker,adlog_storage_worker;
insert into public.workstation_activation724
select installation_id,'qw.workstation-local-admin',clock_timestamp() from public.semantic_default_installation
on conflict do nothing;

create table public.workstation_pending724(
    scope jsonb not null,rule text not null,event_id bigint not null,at_utc timestamptz not null,
    partition_oid oid not null,origin jsonb not null, ticket bigint generated always as identity,
    primary key(scope,rule,event_id));
create index workstation_page724 on public.workstation_pending724(scope,rule,ticket);
create index workstation_cleanup724 on public.workstation_pending724(partition_oid,scope,origin);
-- One scheduling row per scope, rotated independently of the size of its backlog.
create table public.workstation_scopes724(scope jsonb primary key,turn bigint generated always as identity);
create index workstation_turn724 on public.workstation_scopes724(turn);
revoke all on public.workstation_scopes724 from public,adlog_user,adlog_semantic_worker,adlog_storage_worker;
revoke all on public.workstation_pending724 from public,adlog_user,adlog_semantic_worker,adlog_storage_worker;

create table public.workstation_constraints724(rel regclass,con name,prior text,installed text);
create table public.workstation_restore724(signature regprocedure primary key,prior text,owner_oid oid,acl aclitem[],installed text);
revoke all on public.workstation_restore724,public.workstation_constraints724 from public,adlog_user,adlog_semantic_worker,adlog_storage_worker;

do $block$
declare c record; extra text;
begin
    for c in select conrelid::regclass rel,conname,pg_get_constraintdef(oid) def from pg_constraint
        where (conrelid,conname) in (('public.finding_evidence_source_bindings'::regclass,'finding_evidence_source_bindings_check'),
                                     ('public.finding_evidence_refs'::regclass,'finding_evidence_refs_check')) loop
        if c.def not like 'CHECK (%workstation_observation%)' then raise exception 'workstation_constraint_shape724'; end if;
        extra:=case when c.rel='public.finding_evidence_refs'::regclass then
          $x$native_id ~ '^[1-9][0-9]{0,18}$' and pg_input_is_valid(native_id,'bigint')$x$
          else 'agent_id is not null and agent_key is null and log_source_id is not null' end;
        execute format('alter table %s drop constraint %I, add constraint %I %s or
          (plugin_id=''sli.workstations'' and storage_kind=''core_event'' and collection_scope_id='''' and %s))',
          c.rel,c.conname,c.conname,left(c.def,-1),extra);
        insert into public.workstation_constraints724
        select c.rel,c.conname,c.def,pg_get_constraintdef(oid) from pg_constraint where conrelid=c.rel and conname=c.conname;
    end loop;
    if (select count(*) from public.workstation_constraints724)<>2 then raise exception 'missing_constraint724'; end if;
end $block$;

create function public.workstation_active724(o jsonb) returns boolean
language sql stable set search_path=pg_catalog,pg_temp as $$
    select exists(select from public.semantic_default_installation i
      join public.log_sources l on l.name='Security'
      cross join lateral public.workstation_journal_scope412((o->>'agent_id')::uuid,o->>'source_instance_id',null) p
      where i.installation_id::text=o->>'installation_id' and o->>'plugin_id'='sli.workstations'
        and o->>'collection_scope_id'='' and o->>'source_generation'=o->>'source_instance_id'
        and l.id::text=o->>'log_source_id'
        and public.semantic_source_active320((o->>'agent_id')::uuid,'sli.workstations','Security')
        and coalesce(p.config#>'{families,local_admins}','true'::jsonb)='true'::jsonb
        and not exists(select from (values(p.config),(p.config#>'{family_filters,local_admins}')) filters(f)
            where (jsonb_typeof(f->'allow_event_ids')='array' and not (f->'allow_event_ids' @> '[4732]'))
               or f->'deny_event_ids' @> '[4732]'))
$$;
revoke all on function public.workstation_active724(jsonb) from public;

-- No packet payload is retained by the queue. Resolve the original document by
-- allocation and check the projected principals before exposing any facts.
create function public.workstation_proof724(s jsonb,n text,digest text) returns jsonb
language plpgsql stable security definer set search_path=pg_catalog,pg_temp
set plan_cache_mode=force_custom_plan set join_collapse_limit=1 as $$
declare native bigint; occurred timestamptz;
begin
    if n !~ '^[1-9][0-9]{0,18}$' or not pg_input_is_valid(n,'bigint') or digest !~ '^[0-9a-f]{64}$'
       or s->>'plugin_id' is distinct from 'sli.workstations' then return null; end if;
    native:=n::bigint;
    -- Resolve the time before planning the hot read so partition pruning
    -- sees a constant, even on a server with many retained partitions.
    select a.time_created_utc into occurred from public.storage_v2_event_identity_allocations a
    where a.id=native and a.normalized_hash=decode(digest,'hex');
    if not found then return null; end if;
    return (select jsonb_build_object('station',p.computer,'agent',b.agent_id,'member',x.member_sid,
        'member_name',left(x.member_name,256),'actor',x.actor_sid,'actor_name',left(x.actor_name,256),
        'target',x.target_sid,'provider',doc->>'provider_name','channel',doc->>'channel','kind',h.event_kind,
        'at',h.time_created_utc,'activation',v.activated_at,'id',h.event_id::text,'hash',encode(a.normalized_hash,'hex'))
    from public.storage_v2_event_identity_allocations a
    join public.event_source_representations_v2 rep on rep.event_id=a.id and rep.normalized_hash=a.normalized_hash
    join public.event_hot h on h.time_created_utc=a.time_created_utc and h.event_id=a.id
    cross join lateral (select rep.representation doc,h.method->'$origin' o,h.method->'$principals' principals) z
    join public.finding_evidence_source_bindings b on b.principal_name=session_user
        and b.principal_oid=(select oid from pg_roles where rolname=session_user)
        and b.installation_id::text=s->>'installation_id' and b.plugin_id='sli.workstations'
        and b.source_instance_id=s->>'source_instance_id' and b.source_generation=s->>'source_generation'
        and b.collection_scope_id='' and b.storage_kind='core_event'
        and b.agent_id::text=o->>'agent_id' and b.log_source_id::text=o->>'log_source_id'
    join public.workstation_activation724 v on v.installation_id=b.installation_id and v.rule='qw.workstation-local-admin'
    join public.storage_v2_channel ch on ch.id=a.channel_id and ch.value='Security'
    cross join lateral public.workstation_journal_scope412(b.agent_id,b.source_instance_id,null) p
    cross join lateral (select regexp_match(doc->>'time_created',
        '^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})\.([0-9]{6})([0-9]+)(Z|[+-][0-9]{2}:[0-9]{2})$') as parts) clock
    cross join lateral xmltable(xmlnamespaces('http://schemas.microsoft.com/win/2004/08/events/event' as e),
        '/e:Event/e:EventData' passing xmlparse(document (doc->>'xml'))
        columns member_sid text path 'e:Data[@Name="MemberSid"]',
                member_name text path 'e:Data[@Name="MemberName"]',
                target_sid text path 'e:Data[@Name="TargetSid"]',
                actor_sid text path 'e:Data[@Name="SubjectUserSid"]',
                actor_name text path 'e:Data[@Name="SubjectUserName"]',
                actor_domain text path 'e:Data[@Name="SubjectDomainName"]') x
    where a.id=native and h.time_created_utc=occurred
      and pg_has_role(session_user,'adlog_semantic_worker','MEMBER')
      and encode(a.normalized_hash,'hex')=digest and h.source_sha256 is null
      and h.time_created_utc>=v.activated_at and h.event_kind=4732 and h.event_record_id=a.event_record_id
      and a.server_id=p.server_id and h.method->>'$server_id'=p.server_id::text
      and h.domain_id=p.domain_id and h.computer=p.computer and o-'agent_id'-'log_source_id'=s
      and public.workstation_active724(o) and doc->>'computer_name'=b.source_instance_id
      and doc->>'record_id'=a.event_record_id::text and doc->>'event_id'='4732'
      and (case when clock.parts is not null then (clock.parts[1]||clock.parts[4])::timestamptz
            + (clock.parts[2]::integer + case when left(clock.parts[3],1) in ('6','7','8','9')
              or left(clock.parts[3],1)='5' and (substr(clock.parts[3],2) ~ '[1-9]'
                  or clock.parts[2]::integer%2=1) then 1 else 0 end)*interval '1 microsecond'
          when pg_input_is_valid(doc->>'time_created','timestamp with time zone')
              then (doc->>'time_created')::timestamptz end)=h.time_created_utc
      and doc->>'channel'='Security' and h.method->>'$channel'='Security'
      and doc->>'provider_name'='Microsoft-Windows-Security-Auditing' and h.method->>'$provider'=doc->>'provider_name'
      and x.target_sid='S-1-5-32-544' and x.target_sid=principals->>'TargetSid'
      and x.member_sid ~ '^S-1-[1-9][0-9]{0,14}(-[0-9]{1,10}){1,15}$'
      and x.member_sid=h.fields->>'MemberSid'
      and nullif(x.member_name,'-') is not distinct from nullif(h.fields->>'MemberName','-')
      and x.actor_sid is not distinct from principals->>'SubjectUserSid'
      and x.actor_name is not distinct from principals->>'SubjectUserName'
      and x.actor_domain is not distinct from principals->>'SubjectDomainName');
end $$;
revoke all on function public.workstation_proof724(jsonb,text,text) from public;
grant execute on function public.workstation_proof724(jsonb,text,text) to adlog_semantic_worker;

create function public.workstation_sources724() returns setof jsonb
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare r record; login oid;
begin
    if not pg_has_role(session_user,'adlog_semantic_worker','MEMBER') then raise exception 'source_denied724'; end if;
    select oid into strict login from pg_roles where rolname=session_user;
    for r in
        select w.scope,h.origin,h.partition_oid
        from public.workstation_scopes724 w
        left join lateral (
            select q.origin,q.partition_oid from public.workstation_pending724 q
            where q.scope=w.scope and q.rule='qw.workstation-local-admin' order by ticket limit 1
        ) h on true
        order by w.turn limit 128 for update of w skip locked
    loop
        if r.origin is null then
            delete from public.workstation_scopes724 where scope=r.scope
              and not exists(select from public.workstation_pending724 where scope=r.scope);
            continue;
        end if;
        update public.workstation_scopes724 set turn=default where scope=r.scope;
        if not exists(select from pg_inherits where inhrelid=r.partition_oid and inhparent='public.event_hot'::regclass and not inhdetachpending)
           or not public.workstation_active724(r.origin) then
            delete from public.workstation_pending724 where ctid in (
                select q.ctid from public.workstation_pending724 q where q.scope=r.scope and q.origin=r.origin
                    and q.partition_oid=r.partition_oid limit 128 for update skip locked);
            continue;
        end if;
        insert into public.finding_evidence_source_bindings as b(principal_oid,principal_name,installation_id,plugin_id,
            source_instance_id,source_generation,collection_scope_id,storage_kind,log_source_id,agent_id)
        values(login,session_user,(r.scope->>'installation_id')::uuid,'sli.workstations',
            r.scope->>'source_instance_id',r.scope->>'source_generation','','core_event',
            (r.origin->>'log_source_id')::bigint,(r.origin->>'agent_id')::uuid)
        on conflict(principal_oid,installation_id,plugin_id,source_instance_id,source_generation,collection_scope_id,storage_kind)
        do update set agent_id=excluded.agent_id,log_source_id=excluded.log_source_id,principal_name=excluded.principal_name
        where b.plugin_id='sli.workstations' and b.storage_kind='core_event'
          and (b.agent_id,b.log_source_id,b.principal_name) is distinct from
              (excluded.agent_id,excluded.log_source_id,excluded.principal_name);
        return next jsonb_build_object('scope',r.scope);
    end loop;
end $$;
revoke all on function public.workstation_sources724() from public;

create function public.workstation_claim724(s jsonb) returns table(rule_id text,facts jsonb)
language sql security definer set search_path=pg_catalog,pg_temp as $$
    with page as materialized (
        select q.ctid from public.workstation_pending724 q
        where q.scope=s and q.rule='qw.workstation-local-admin'
          and exists(select from public.finding_evidence_source_bindings b
            where b.principal_name=session_user and b.principal_oid=(select oid from pg_roles where rolname=session_user)
              and b.installation_id::text=s->>'installation_id' and b.plugin_id='sli.workstations'
              and b.agent_id::text=q.origin->>'agent_id' and b.storage_kind='core_event'
              and b.log_source_id::text=q.origin->>'log_source_id' and b.collection_scope_id=''
              and b.source_instance_id=s->>'source_instance_id' and b.source_generation=s->>'source_generation')
        order by ticket limit 128 for update of q skip locked
    ), claimed as (
        delete from public.workstation_pending724 q using page where q.ctid=page.ctid returning q.*
    )
    select q.rule,public.workstation_proof724(s,q.event_id::text,encode(a.normalized_hash,'hex'))
    from claimed q join public.storage_v2_event_identity_allocations a on a.id=q.event_id and a.time_created_utc=q.at_utc
    join pg_inherits i on i.inhrelid=q.partition_oid and i.inhparent='public.event_hot'::regclass and not i.inhdetachpending
    order by q.ticket
$$;
revoke all on function public.workstation_claim724(jsonb) from public;
grant execute on function public.workstation_claim724(jsonb) to adlog_semantic_worker;

-- Save each installed body once, including patches from other pending releases.
create function public.workstation_patch724(sig regprocedure,needle text,replacement text)
returns void language plpgsql set search_path=pg_catalog,pg_temp as $$
declare body text:=pg_get_functiondef(sig);
begin
    if strpos(body,needle)=0 or strpos(substr(body,strpos(body,needle)+length(needle)),needle)>0 then
        raise exception 'workstation_shape724 % %',sig,needle;
    end if;
    insert into public.workstation_restore724(signature,prior,owner_oid,acl)
        select sig,body,proowner,proacl from pg_proc where oid=sig and proowner='adlog_storage_owner'::regrole and prosecdef
        on conflict do nothing;
    execute replace(body,needle,replacement);
    update public.workstation_restore724 r set installed=pg_get_functiondef(sig) from pg_proc p
        where r.signature=sig and p.oid=sig and r.owner_oid=p.proowner and r.acl is not distinct from p.proacl;
    if not found then raise exception 'workstation_metadata724 %',sig; end if;
end $$;
revoke all on function public.workstation_patch724(regprocedure,text,text) from public;

select public.workstation_patch724('public.catalog_detection_hot_stmt570()',
$old$    if tg_op='INSERT' then
        if not exists(
            select 1 from new_rows n
            where n.source_sha256 is not null and n.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
        ) then
            return null;
        end if;$old$,
$new$    declare has_dc boolean; has_station boolean;
    begin
        if tg_op in ('DELETE','UPDATE') then
            delete from public.workstation_pending724 q using old_rows o
            where o.event_kind=4732 and o.method#>>'{$origin,plugin_id}'='sli.workstations'
              and q.scope=(o.method->'$origin')-'agent_id'-'log_source_id' and q.event_id=o.event_id;
        end if;
        if tg_op in ('INSERT','UPDATE') then
            select bool_or(n.source_sha256 is not null and n.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'),
                   bool_or(case when n.event_kind=4732 then n.method#>>'{$origin,plugin_id}'='sli.workstations' else false end)
            into has_dc,has_station from new_rows n
            where n.event_kind=4732 or n.source_sha256 is not null;
            if has_station then
                with pending as (
                insert into public.workstation_pending724(scope,rule,event_id,at_utc,partition_oid,origin)
                select o-'agent_id'-'log_source_id',v.rule,n.event_id,n.time_created_utc,
                       public.event_hot_partition_oid570(n.time_created_utc),o
                from new_rows n cross join lateral (select n.method->'$origin' o) z
                join public.workstation_activation724 v on v.installation_id::text=o->>'installation_id'
                  and v.rule='qw.workstation-local-admin' and n.time_created_utc>=v.activated_at
                where n.event_kind=4732 and n.source_sha256 is null and o->>'plugin_id'='sli.workstations'
                  and n.method->>'$channel'='Security' and n.method->>'$provider'='Microsoft-Windows-Security-Auditing'
                  and n.method#>>'{$principals,TargetSid}'='S-1-5-32-544' and public.workstation_active724(o)
                on conflict do nothing returning scope)
                insert into public.workstation_scopes724(scope)
                select distinct scope from pending order by scope
                on conflict(scope) do update set scope=excluded.scope;
            end if;
        end if;
        if tg_op='INSERT' and has_dc is not true then return null; end if;
    end;
    if tg_op='INSERT' then$new$);

select public.workstation_patch724('public.short_detection_sources337()',
    'select oid into strict login from pg_roles where rolname=session_user;',
    'select oid into strict login from pg_roles where rolname=session_user;
    return query select distinct w from public.workstation_sources724() w;');

select public.workstation_patch724('public.t109_detection_sources()',
    'return query select * from public.short_detection_sources337();',
    $new$return query select v.source from public.short_detection_sources337() v
        where v.source#>>'{scope,plugin_id}'='sli.windows.ad-dc';$new$);

select public.workstation_patch724('public.short_ref_allowed337(jsonb,text,text)',
    $old$select exists ($old$,
    $new$select case when s->>'plugin_id'='sli.workstations' then
        public.workstation_proof724(s,p_native,p_hash) is not null else false end or exists ($new$);
select public.workstation_patch724('public.qw_signal_evidence_allowed_v228(jsonb,boolean)',
    'select first_at,last_at into evidence_first,evidence_last',
    $new$if document->>'rule_id'='qw.workstation-local-admin'
        or (not document ? 'rule_id' and document#>>'{evidence_refs,0,scope,plugin_id}'='sli.workstations'
            and document#>>'{evidence_refs,0,storage_kind}'='core_event') then
        return coalesce(jsonb_array_length(document->'evidence_refs')=1
            and document#>>'{evidence_refs,0,storage_kind}'='core_event'
            and document#>>'{evidence_refs,0,scope,plugin_id}'='sli.workstations'
            and public.workstation_proof724(document#>'{evidence_refs,0,scope}',
                document#>>'{evidence_refs,0,native_id}',document#>>'{evidence_refs,0,sha256}') is not null,false);
    end if;
    select first_at,last_at into evidence_first,evidence_last$new$);

select public.workstation_patch724('public.copy_finding_event337(bigint,text,text,text,text)',
    $old$h.fields,h.source_sha256,p_role,p_note,h.event_record_id from public.event_hot h
    where h.event_id=p_native::bigint
      and h.event_id::text=p_native and encode(h.source_sha256,'hex')=p_hash$old$,
    $new$h.fields,coalesce(h.source_sha256,decode(p_hash,'hex')),p_role,p_note,h.event_record_id from public.event_hot h
    where h.event_id=p_native::bigint and h.event_id::text=p_native
      and (encode(h.source_sha256,'hex')=p_hash or
          (h.source_sha256 is null and h.method#>>'{$origin,plugin_id}'='sli.workstations'
           and exists(select from public.storage_v2_event_identity_allocations a
              where a.id=h.event_id and a.time_created_utc=h.time_created_utc)
           and public.workstation_proof724((h.method->'$origin')-'agent_id'-'log_source_id',p_native,p_hash) is not null))$new$);

-- The copy is mandatory even on replay. A conflicting copy cannot satisfy a new link.
select public.workstation_patch724('public.link_finding_evidence_ref(bigint,uuid,text,text,text,text,text,text,text)',
    $old$v_added:=public.copy_finding_event337(p_finding,p_native,p_sha256,'semantic_scenario','enabled semantic scenario evidence');$old$,
    $new$v_added:=public.copy_finding_event337(p_finding,p_native,p_sha256,'semantic_scenario','enabled semantic scenario evidence');
            if p_plugin='sli.workstations' and not exists(
                select from public.finding_event_copies337 c
                join public.storage_v2_event_identity_allocations a on a.id=c.event_id and a.time_created_utc=c.time_created_utc
                join public.event_hot h on h.event_id=a.id and h.time_created_utc=a.time_created_utc
                where c.finding_id=p_finding and c.event_id=p_native::bigint and c.evidence_role='semantic_scenario'
                  and c.source_sha256=a.normalized_hash and encode(c.source_sha256,'hex')=p_sha256
                  and (c.event_kind,c.domain_id,c.event_record_id,c.computer,c.method,c.fields,c.actor,c.target,c.source,c.outcome)
                      is not distinct from (h.event_kind,h.domain_id,h.event_record_id,h.computer,h.method,h.fields,h.actor,h.target,h.source,h.outcome)
            ) then raise exception 'workstation_copy_conflict724'; end if;$new$);

select public.workstation_patch724('public.ensure_default_qw_policy_v262(text,integer,text)',
    $old$pin->>'rule_id' not in ('qw.account-decoy'$old$,
    $new$(pin->>'rule_id'='qw.workstation-local-admin' and (
           s->>'plugin_id' is distinct from 'sli.workstations' or s->>'collection_scope_id' is distinct from ''
           or s->>'source_generation' is distinct from s->>'source_instance_id'
           or pin->>'version' is distinct from 'sli.qw.execution.v1' or pin->>'kind' is distinct from 'threshold'
           or pin->'rule_version' is distinct from '1'::jsonb
           or pin->>'rule_sha256' is distinct from '792c8e4aede33d633fbcb9433e07c4fd96e9efd25c03cd48bdd8c6da89319cf7'
           or d->>'scenario_kind' is distinct from pin->>'rule_id' or d#>>'{risk,class}' is distinct from 'high'
           or d->'expected_evidence_count' is distinct from '1'::jsonb))
       or pin->>'rule_id' not in ('qw.workstation-local-admin','qw.account-decoy'$new$);
select public.workstation_patch724('public.ensure_default_qw_policy_v262(text,integer,text)',
    $old$when s->>'plugin_id'='sli.workstations' then 'workstation_observation'$old$,
    $new$when pin->>'rule_id'='qw.workstation-local-admin' then 'core_event'
                when s->>'plugin_id'='sli.workstations' then 'workstation_observation'$new$);
select public.workstation_patch724('public.enqueue_problem_repeat575(uuid,uuid,bigint[],timestamptz)',
    $old$when 'qw.privileged-group-addition' then$old$,
    $new$when 'qw.workstation-local-admin' then c.event_kind=4732 and c.method#>>'{$origin,plugin_id}'='sli.workstations'
              when 'qw.privileged-group-addition' then$new$);
drop function public.workstation_patch724(regprocedure,text,text);
insert into public.notification_kinds681 values('qw.workstation-local-admin','endpoints');
insert into public.schema_migrations(version,name) values(724,'workstation_detection');
reset role;
commit;
