begin;
select pg_advisory_xact_lock(hashtext('sli_journal_hourly550'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=624 and name='cold_idx_and_domain_cache')
       or exists(select 1 from public.schema_migrations where version>=625) then
        raise exception 'journal_codes625_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

-- Never publish transaction ids to the reader. A packet invalidates an hour
-- in the same snapshot as its events, including late updates and deletes.
create view public.journal_clean_hours625 as
select ready.hour from public.journal_hourly_ready550 ready
where not exists (select from public.journal_hourly_dirty550 dirty where dirty.hour=ready.hour);

create table public.journal_codes625(
    hour timestamptz not null references public.journal_hourly_ready550(hour) on delete cascade,
    bucket timestamptz not null, domain_id bigint, server_id bigint, computer text, domain_label text,
    workstation boolean not null, native boolean not null,
    event_kind integer not null, result text, service boolean not null,
    events bigint not null, groups_visible bigint not null, usable boolean not null
);
create index journal_codes_hour625 on public.journal_codes625(hour,event_kind);
revoke all on public.journal_clean_hours625,public.journal_codes625 from public;
grant select on public.journal_clean_hours625,public.journal_codes625 to adlog_user;

-- Keep the existing lock, revision check, pruning and worker interface.
alter function public.refresh_journal_hour550(timestamptz) rename to refresh_journal_outcomes625;
revoke execute on function public.refresh_journal_outcomes625(timestamptz) from adlog_storage_lifecycle_worker;
create function public.refresh_journal_hour550(p_hour timestamptz) returns boolean
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    if not public.refresh_journal_outcomes625(p_hour) then return false; end if;
    delete from public.journal_codes625 where hour=p_hour;
    -- Repeat keys span computers and recorders. Only combine a domain's
    -- groups when a single recorder and computer owns them. Irregular
    -- identity inputs send the hour through the full journal resolver.
    insert into public.journal_codes625
    with inputs as materialized (
        select h.domain_id,(h.method->>'$server_id')::bigint as server_id,h.computer,s.role,
               coalesce(h.method#>>'{$origin,plugin_id}'='sli.workstations',false) as station,
               coalesce(nullif(d.netbios_name,''),d.fqdn) as label,
               h.method->>'$channel'='Security' and h.method->>'$provider'='Microsoft-Windows-Security-Auditing' as native,
               date_bin(interval '10 minutes',h.time_created_utc,timestamptz 'epoch') as bucket,
               nullif(nullif(nullif(nullif(btrim(h.actor),''),'-'),'—'),'S-1-0-0') as actor_name,
               coalesce(h.method#>>'{$principals,TargetUserSid}',h.method#>>'{$principals,TargetSid}') as sid,
               left(coalesce(nullif(nullif(nullif(btrim(h.method#>>'{$principals,WorkstationName}'),''),'-'),'—'),
                             nullif(nullif(nullif(btrim(h.method#>>'{$principals,Workstation}'),''),'-'),'—'),
                             nullif(nullif(nullif(btrim(h.fields->>'Workstation'),''),'-'),'—')),256) as workstation,
               case when nullif(btrim(h.outcome->>'Status'),'') is not null then
                    case when lower(btrim(h.outcome->>'Status')) in ('0','0x0','0x00000000','00000000')
                         then 'success' else 'failure' end
                    when lower(replace(btrim(h.outcome->>'keywords'),' ','')) in
                        ('auditfailure','4503599627370496','0x10000000000000','0x8010000000000000','-9218868437227405312') then 'failure'
                    when lower(replace(btrim(h.outcome->>'keywords'),' ','')) in
                        ('auditsuccess','9007199254740992','0x20000000000000','0x8020000000000000','-9214364837600034816') then 'success'
               end as result
        from public.event_hot h
        left join public.servers s on s.id=(h.method->>'$server_id')::bigint and s.domain_id=h.domain_id
        left join public.domains d on d.id=h.domain_id
        where h.event_kind=4776 and h.time_created_utc>=p_hour and h.time_created_utc<p_hour+interval '1 hour'
    ), resolved as (
        select *,left(label||chr(92)||btrim(split_part(regexp_replace(actor_name,'^.*'||chr(92)||chr(92),''),'@',1)),256) as account
        from inputs
    ), grouped as (
        select domain_id,server_id,computer,label,result,right(account,1)='$' as service,bucket,station,native,
               count(*) as events,count(distinct (bucket,casefold(account collate pg_unicode_fast),
                  casefold(workstation collate pg_unicode_fast))) as groups_visible,
               bool_and((native and role='domain_controller' and nullif(computer,'') is not null
                   and lower(actor_name) not in (lower(computer),split_part(lower(computer),'.',1))
                   and sid is null and lower(left(actor_name,4))<>'s-1-'
                   and right(account,1)<>chr(92) and lower(label) not in ('nt authority','nt virtual machine')
                   and workstation is not null and result is not null) is true) as usable
        from resolved group by 1,2,3,4,5,6,7,8,9
    )
    select p_hour,bucket,domain_id,server_id,computer,label,station,native is true,4776,result,coalesce(service,false),events,groups_visible,
           usable and not station and min(server_id) over w=max(server_id) over w and min(computer) over w=max(computer) over w
    from grouped window w as (partition by domain_id,bucket);

    -- The edge of a rolling day rarely coincides with a UTC hour. Keep
    -- the six repeat buckets of each hour separately for exact clipping.
    insert into public.journal_codes625
    select p_hour,date_bin(interval '10 minutes',h.time_created_utc,timestamptz 'epoch'),
           h.domain_id,(h.method->>'$server_id')::bigint,h.computer,null,
           coalesce(h.method#>>'{$origin,plugin_id}'='sli.workstations',false),
           (h.method->>'$channel'='Security' and h.method->>'$provider'='Microsoft-Windows-Security-Auditing') is true,
           h.event_kind,
           case when h.event_kind in (4625,4771,4740,6273) then 'failure'
                when h.event_kind in (4624,4672,6272) then 'success'
                when lower(replace(btrim(h.outcome->>'keywords'),' ','')) in
                    ('auditfailure','4503599627370496','0x10000000000000','0x8010000000000000','-9218868437227405312') then 'failure'
                when lower(replace(btrim(h.outcome->>'keywords'),' ','')) in
                    ('auditsuccess','9007199254740992','0x20000000000000','0x8020000000000000','-9214364837600034816') then 'success'
           end,false,count(*),count(*),
           -- Other native authentication codes can be service events.
           -- Resolve unusual principals from their source rows.
           bool_and(h.event_kind not in (4634,4648,4768,4769,4771) or (
               h.method->'$principals' is null and h.target is null and
               coalesce(right(btrim(h.actor),1)<>'$' and strpos(h.actor,chr(92))=0,true)))
    from public.event_hot h
    where h.event_kind<>4776 and h.time_created_utc>=p_hour and h.time_created_utc<p_hour+interval '1 hour'
    group by 2,3,4,5,7,8,9,10;
    return true;
end $$;
revoke all on function public.refresh_journal_hour550(timestamptz) from public;
grant execute on function public.refresh_journal_hour550(timestamptz) to adlog_storage_lifecycle_worker;

insert into public.journal_hourly_dirty550
select hour,pg_current_xact_id() from public.journal_hourly_ready550 on conflict do nothing;
insert into public.schema_migrations(version,name) values(625,'journal_codes');
reset role;
commit;
