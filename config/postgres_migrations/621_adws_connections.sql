begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_adws_connections621'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=619 and name='dpapi_backup_key')
       or exists(select 1 from public.schema_migrations where version>=621) then
        raise exception 'adws_connections621_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

create table public.adws_learning621(
    agent_id uuid primary key references public.sli_agents(id) on delete cascade,
    enabled_at timestamptz not null default clock_timestamp(),
    learned_peak integer not null default 0
);
create table public.adws_clients621(
    agent_id uuid not null references public.adws_learning621(agent_id) on delete cascade,
    address inet not null, first_seen timestamptz not null, last_seen timestamptz not null,
    connections bigint not null, recent timestamptz[] not null,
    new_event bigint, burst_event bigint,
    primary key(agent_id,address)
);
revoke all on public.adws_learning621, public.adws_clients621 from public;
grant select on public.adws_clients621 to adlog_semantic_worker,adlog_user;
create index adws_new_event621 on public.adws_clients621(new_event) where new_event is not null;
create index adws_burst_event621 on public.adws_clients621(burst_event) where burst_event is not null;

-- Start the clock on explicit registration-bound consent, even on an idle DC.
-- Edits to the threshold or unrelated groups must not restart learning.
create function public.adws_consent621() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    if new.collection_policy @> '{"manage_windows_audit":true,"audit_adws_connections":true,"dc_audit_groups":["adws_connections"]}'
       and new.collection_policy->>'dc_audit_consent_agent_id'=new.id::text then
        insert into public.adws_learning621(agent_id) values(new.id) on conflict do nothing;
    else
        delete from public.adws_learning621 where agent_id=new.id;
    end if;
    return new;
end $$;
revoke all on function public.adws_consent621() from public;
create trigger adws_consent621 after insert or update of collection_policy on public.sli_agents
    for each row execute function public.adws_consent621();

-- Consume only a verified, scoped short event inside the producer's seen transaction.
create function public.adws_observe621(s jsonb, native bigint, stamp timestamptz, digest text)
returns text language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare
    dc uuid;
    addr inet;
    started timestamptz;
    threshold bigint;
    client public.adws_clients621%rowtype;
    frequency integer;
begin
    if s->>'plugin_id'<>'sli.windows.ad-dc' then return null; end if;
    select l.agent_id,l.enabled_at,(h.fields->>'SourceAddress')::inet,
        coalesce(nullif((a.collection_policy->>'adws_burst_threshold')::integer,0),3::bigint*greatest(1,l.learned_peak))
      into dc,started,addr,threshold
      from public.event_hot h
      join public.adws_learning621 l on l.agent_id=(h.method#>>'{$origin,agent_id}')::uuid
      join public.sli_agents a on a.id=l.agent_id and a.status='active'
      where h.event_id=native and h.time_created_utc=stamp and h.event_kind=5156
        and stamp>=l.enabled_at and stamp<=statement_timestamp()
        and h.method->>'$channel'='Security' and h.method->>'$provider'='Microsoft-Windows-Security-Auditing'
        and (h.method->'$origin')-'agent_id'-'log_source_id'=s
        and encode(h.source_sha256,'hex')=digest and public.short_ref_allowed337(s,native::text,digest)
      for update of l;
    if not found or addr is null or exists(select 1 from public.semantic_t109_seen where scope_json=s and native_id=native::text)
        then return null; end if;
    insert into public.adws_clients621 as c(agent_id,address,first_seen,last_seen,connections,recent)
        values(dc,addr,stamp,stamp,1,array[stamp])
    on conflict(agent_id,address) do update set
        first_seen=least(c.first_seen,stamp),last_seen=greatest(c.last_seen,stamp),connections=c.connections+1,
        recent=case when c.burst_event is not null then '{}'::timestamptz[] else
            array(select t from unnest(c.recent||array[stamp]) t where t>greatest(c.last_seen,stamp)-interval '10 minutes') end
    returning * into client;
    frequency:=cardinality(client.recent);
    if stamp<started+interval '168 hours' then
        update public.adws_learning621 set learned_peak=frequency where agent_id=dc and learned_peak<frequency;
    elsif client.first_seen>=started+interval '168 hours' then
        if client.connections=1 then
            update public.adws_clients621 set new_event=native where agent_id=dc and address=addr;
            return 'medium';
        elsif frequency>threshold and client.burst_event is null then
            update public.adws_clients621 set burst_event=native,recent='{}' where agent_id=dc and address=addr;
            return 'high';
        end if;
    end if;
    return null;
end $$;
revoke all on function public.adws_observe621(jsonb,bigint,timestamptz,text) from public;
grant execute on function public.adws_observe621(jsonb,bigint,timestamptz,text) to adlog_semantic_worker;

do $patch$
declare
    reader regprocedure:='public.short_t109_events337(jsonb,timestamptz,timestamptz)'::regprocedure;
    policy regprocedure:='public.ensure_default_qw_policy_v262(text,integer,text)'::regprocedure;
    body text;
    old_reader constant text:='h.event_kind in(4612,4616,4621,4702,4704,4705,4794,4865,4866,4867,4906,4907,4912)';
    new_reader constant text:='('||old_reader||' or h.event_kind=5156)';
    old_rule constant text:=$rule$'qw.dc-dsrm-password'$rule$;
    new_rule constant text:=$rule$'qw.dc-adws-client','qw.dc-dsrm-password'$rule$;
begin
    body:=pg_get_functiondef(reader);
    if strpos(body,old_reader)=0 then raise exception 'adws_reader_shape621'; end if;
    execute replace(body,old_reader,new_reader);
    body:=pg_get_functiondef(policy);
    if strpos(body,old_rule)=0 then raise exception 'adws_policy_shape621'; end if;
    execute replace(body,old_rule,new_rule);
end $patch$;

update public.semantic_policy_admission set enabled=true,updated_by='system:defaults',updated_at=now()
where not enabled and policy_id like 'default:qw.dc-adws-client:%' and updated_by='system:adws-rollback621';

insert into public.schema_migrations(version,name) values(621,'adws_connections');
reset role;
commit;
