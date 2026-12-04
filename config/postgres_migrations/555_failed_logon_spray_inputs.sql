begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_failed_logon_spray_inputs555'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=548 and name='hot_processing_retention')
       or exists(select 1 from public.schema_migrations where version>=555) then
        raise exception 'failed_logon_spray_inputs555_preflight' using errcode='55000';
    end if;
end $$;

-- A counted observation has already been authenticated against its full
-- representation. Keep replay digests with the native identity allocation.
-- The alias digest permits exactly the two local AD/DC transport aliases.
set local role adlog_storage_owner;
alter table public.storage_v2_event_identity_allocations
    add column if not exists failed_logon_representation_sha555 bytea,
    add column if not exists failed_logon_alias_sha555 bytea;
create or replace function public.compact_failed_logon_representations555(p_events jsonb)
returns void language sql set search_path=pg_catalog,pg_temp as $$
    with proofs as (
        update public.storage_v2_event_identity_allocations a
        set failed_logon_representation_sha555=sha256(convert_to(r.representation::text,'UTF8')),
            failed_logon_alias_sha555=sha256(convert_to((r.representation-'computer_name'-'connect_address')::text,'UTF8'))
        from public.event_source_representations_v2 r
        join jsonb_to_recordset(p_events) observed(event_id bigint) using(event_id)
        where a.id=r.event_id and a.normalized_hash=r.normalized_hash
        returning a.id
    )
    delete from public.event_source_representations_v2 r using proofs p where r.event_id=p.id
$$;
revoke all on function public.compact_failed_logon_representations555(jsonb) from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

-- Keep source conflict protection when rolling back to a server which still
-- attempts to materialize the XML on replay.
create or replace function public.guard_failed_logon_representation555()
returns trigger language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    if exists(select 1 from public.storage_v2_event_identity_allocations a
        where a.id=new.event_id and a.failed_logon_alias_sha555 is not null and
            (a.normalized_hash is distinct from new.normalized_hash or a.failed_logon_alias_sha555 is distinct from
                sha256(convert_to((new.representation-'computer_name'-'connect_address')::text,'UTF8')))) then
        raise exception 'failed_logon_representation_conflict' using errcode='23514';
    end if;
    return new;
end $$;
revoke all on function public.guard_failed_logon_representation555() from public;
create or replace trigger guard_failed_logon_representation555 before insert or update on public.event_source_representations_v2
    for each row execute function public.guard_failed_logon_representation555();

-- Opening an episode still needs the exact order and distinct names in a
-- rolling window. Keep only the fields the threshold evaluator and its
-- evidence checks use. Established episodes continue to use 535 name totals.
alter table if exists public.failed_logon_spray_rollback555 rename to failed_logon_spray_inputs555;
create table if not exists public.failed_logon_spray_inputs555(
    time_created_utc timestamptz not null,
    event_id bigint not null,
    event_record_id bigint not null,
    domain_id bigint not null,
    computer text not null check(length(computer) between 1 and 256),
    origin jsonb not null,
    source_sha256 bytea not null check(octet_length(source_sha256)=32),
    source text not null check(length(source) between 1 and 128),
    account text not null check(length(account) between 1 and 256),
    account_domain text check(length(account_domain)<=256),
    provider text not null check(length(provider)<=256),
    status text check(length(status)<=32),
    primary key(time_created_utc,event_id)
) partition by range(time_created_utc);
create index if not exists failed_logon_spray_source555 on public.failed_logon_spray_inputs555
    ((origin->>'source_instance_id'),time_created_utc,event_id);
create index if not exists failed_logon_spray_event555 on public.failed_logon_spray_inputs555(event_id);
revoke all on public.failed_logon_spray_inputs555 from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

create view public.password_threshold_inputs555 as
    select time_created_utc,event_id,event_record_id,event_kind,domain_id,actor,target,source,computer,
        method,outcome,fields,source_sha256,method#>>'{$origin,source_instance_id}' as source_instance_id,false as counted
    from public.event_hot
    union all
    -- Match event_hot's column types so evidence joins can use both event ID indexes.
    select time_created_utc,event_id,event_record_id,4625,domain_id,
        null::varchar(512),account::varchar(512),source::varchar(512),computer::varchar(512),
        jsonb_build_object('$origin',origin,'$channel','Security','$provider',provider,
            '$principals',jsonb_build_object('TargetUserName',account,'TargetDomainName',account_domain,'IpAddress',source)),
        jsonb_build_object('Status',status,'SubStatus','0xc0000064'),
        '{}'::jsonb,source_sha256,origin->>'source_instance_id',true
    from public.failed_logon_spray_inputs555;
revoke all on public.password_threshold_inputs555 from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

create table public.failed_logon_restore_functions555(signature regprocedure primary key,definition text not null);
revoke all on public.failed_logon_restore_functions555 from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

create function public.patch_failed_logon_function555(p_signature regprocedure,p_old text,p_new text,p_matches int default 1)
returns void language plpgsql set search_path=pg_catalog,pg_temp as $$
declare definition text:=pg_get_functiondef(p_signature);
begin
    if length(definition)-length(replace(definition,p_old,''))<>p_matches*length(p_old) then
        raise exception 'failed_logon_spray_inputs555_definition_shape: %',p_signature using errcode='55000';
    end if;
    insert into public.failed_logon_restore_functions555 values(p_signature,definition) on conflict do nothing;
    execute replace(definition,p_old,p_new);
end $$;
revoke all on function public.patch_failed_logon_function555(regprocedure,text,text,int) from public;

select public.patch_failed_logon_function555('public.create_failed_logon_partitions535(date)',
    $old$       and to_regclass(format('public.%I',names)) is not null then return; end if;
    perform pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));$old$,
    $new$       and to_regclass(format('public.%I',names)) is not null
       and to_regclass(format('public.failed_logon_spray_inputs555_d%s',to_char(p_day,'YYYYMMDD'))) is not null then return; end if;
    perform pg_advisory_xact_lock(hashtext('sli_event_storage_partitions_v335'));
    if to_regclass(format('public.failed_logon_spray_inputs555_d%s',to_char(p_day,'YYYYMMDD'))) is null then
        execute format('create table if not exists public.%I partition of public.failed_logon_spray_inputs555 for values from (%L) to (%L)',
            'failed_logon_spray_inputs555_d'||to_char(p_day,'YYYYMMDD'),
            p_day::timestamp at time zone 'UTC',(p_day+1)::timestamp at time zone 'UTC');
    end if;$new$);

-- A busy retention or partition lock must return control to the inbox worker.
insert into public.failed_logon_restore_functions555
select 'public.write_short_events349(jsonb)'::regprocedure,pg_get_functiondef('public.write_short_events349(jsonb)'::regprocedure);
alter function public.write_short_events349(jsonb) set lock_timeout='5s';

select public.patch_failed_logon_function555('public.expire_short_storage_partitions342(timestamptz,timestamptz,timestamptz)',
    $old$'failed_logon_counts','spray_finding_names'$old$,
    $new$'failed_logon_counts','spray_finding_names','failed_logon_spray_inputs555'$new$,3);

select public.patch_failed_logon_function555('public.partition_failed_logons535(jsonb)',
    'status_code text; sub_code text; principal jsonb;',
    'status_code text; sub_code text; principal jsonb; spray_partition_oid oid;');
select public.patch_failed_logon_function555('public.partition_failed_logons535(jsonb)',
    $old$        -- Unknown NTLM credentials can carry a qualified name. Check both
        -- the exact name (including a UPN) and the account after the domain.
        if display_name_input is not null then
            if folded is null or length(display_name_input)>256 or length(folded)>768
                or (h.event_kind<>4776 and (strpos(display_name_input,'@')>0 or strpos(display_name_input,chr(92))>0)) then$old$,
    $new$        -- Qualified failures can still refer to a watched name. Keep the
        -- protection lookup for both the reported name and its account aliases.
        if display_name_input is not null then
            if folded is null or length(display_name_input)>256 or length(folded)>768 then$new$);
select public.patch_failed_logon_function555('public.partition_failed_logons535(jsonb)',
    $old$                    + case when h.event_kind=4776 and strpos(folded,chr(92))>0 then$old$,
    $new$                    + case when strpos(folded,'@')>0 then
                        public.failed_logon_account_intervals535(h.domain_id,
                            regexp_replace(split_part(split_part(folded,chr(92),-1),'@',1) collate pg_catalog.pg_unicode_fast,
                                '^[[:space:]]+|[[:space:]]+$','','g'))
                      else '{}'::tstzmultirange end
                    + case when strpos(folded,chr(92))>0 then$new$);
select public.patch_failed_logon_function555('public.partition_failed_logons535(jsonb)',
    $old$            if (episode_first<=h.time_created_utc and h.time_created_utc<episode_last_failure+make_interval(secs=>quiet)) is not true then
                full_rows:=full_rows||jsonb_build_array(raw); continue;
            end if;
            target_finding:=(episode->>'finding')::bigint;
            target_episode:=episode->>'episode';
            cache:=jsonb_set(cache,array[cache_key,'last_failure'],to_jsonb(greatest(episode_last_failure,h.time_created_utc)));$old$,
    $new$            if episode_first<=h.time_created_utc and h.time_created_utc<episode_last_failure+make_interval(secs=>quiet) then
                target_finding:=(episode->>'finding')::bigint;
                target_episode:=episode->>'episode';
                cache:=jsonb_set(cache,array[cache_key,'last_failure'],to_jsonb(greatest(episode_last_failure,h.time_created_utc)));
            else
                insert into public.failed_logon_spray_inputs555(time_created_utc,event_id,event_record_id,domain_id,computer,
                    origin,source_sha256,source,account,account_domain,provider,status)
                values(h.time_created_utc,h.event_id,h.event_record_id,h.domain_id,h.computer,
                    origin,h.source_sha256,client,display_name_input,principal->>'TargetDomainName',h.method->>'$provider',
                    left(coalesce(h.outcome->>'Status',h.fields->>'Status',h.method->>'Status'),32))
                returning tableoid into spray_partition_oid;
                insert into public.detection_source_catalog451(partition_oid,origin,channel)
                select spray_partition_oid,origin,'"Security"'::jsonb where not exists(
                    select 1 from public.detection_source_catalog451 c
                    where c.partition_oid=spray_partition_oid and c.origin=h.method->'$origin' and c.channel='"Security"'::jsonb)
                on conflict do nothing;
            end if;$new$);
select public.patch_failed_logon_function555('public.partition_failed_logons535(jsonb)',
    $old$    with rows as ($old$,
    $new$    perform public.compact_failed_logon_representations555(admitted);

    with rows as ($new$);

-- A replay can be attested without recreating the XML. In both cases the
-- already-admitted native record must match its immutable source proof.
select public.patch_failed_logon_function555('public.attest_short_event_input535(public.event_hot,public.event_hot,text)',
    'join public.event_source_representations_v2 rep on rep.event_id=a.id and rep.normalized_hash=a.normalized_hash',
    'left join public.event_source_representations_v2 rep on rep.event_id=a.id and rep.normalized_hash=a.normalized_hash');
select public.patch_failed_logon_function555('public.attest_short_event_input535(public.event_hot,public.event_hot,text)',
    $old$native.doc->>'xml'=rep.representation->>'xml'$old$,
    $new$(case when a.failed_logon_alias_sha555 is not null then
        a.failed_logon_alias_sha555=sha256(convert_to((native.doc-'computer_name'-'connect_address')::text,'UTF8'))
      else native.doc->>'xml'=rep.representation->>'xml' end)$new$);
select public.patch_failed_logon_function555('public.attest_short_event_input535(public.event_hot,public.event_hot,text)',
    $old$native.doc->>'time_created'=rep.representation->>'time_created'$old$,
    $new$(a.failed_logon_alias_sha555 is not null or native.doc->>'time_created'=rep.representation->>'time_created')$new$);
select public.patch_failed_logon_function555('public.attest_short_event_input535(public.event_hot,public.event_hot,text)',
    $old$rep.representation->>'provider_name'=new.method->>'$provider'$old$,
    $new$(case when a.failed_logon_alias_sha555 is not null then native.doc->>'provider_name'
          else rep.representation->>'provider_name' end)=new.method->>'$provider'$new$);

-- Use the same scope, cursor, policy, evidence hash and live/history windows
-- for compact observations. Brute force continues to use real accounts.
select public.patch_failed_logon_function555('public.password_threshold_pass539(jsonb,text,timestamptz,boolean)',
    $old$        from public.event_hot h
        where$old$,
    $new$        from public.password_threshold_inputs555 h
        where (r='qw.password-spray' or not h.counted) and$new$);
select public.patch_failed_logon_function555('public.password_threshold_pass539(jsonb,text,timestamptz,boolean)',
    $old$h.method#>>'{$origin,source_instance_id}'$old$, 'h.source_instance_id');
select public.patch_failed_logon_function555('public.read_password_threshold_events517(jsonb,text,timestamptz,timestamptz,bigint,timestamptz,bigint,integer)',
    $old$    from public.event_hot h
    where$old$,
    $new$    from public.password_threshold_inputs555 h
    where (r='qw.password-spray' or not h.counted) and$new$);
select public.patch_failed_logon_function555('public.read_password_threshold_events517(jsonb,text,timestamptz,timestamptz,bigint,timestamptz,bigint,integer)',
    $old$h.method#>>'{$origin,source_instance_id}'$old$, 'h.source_instance_id');
select public.patch_failed_logon_function555('public.short_ref_allowed337(jsonb,text,text)',
    'join public.event_hot h','join public.password_threshold_inputs555 h');
select public.patch_failed_logon_function555('public.qw_signal_evidence_allowed_v228(jsonb,boolean)',
    'join public.event_hot h','join public.password_threshold_inputs555 h');
select public.patch_failed_logon_function555('public.publish_password_threshold_facts418(bigint,uuid)',
    'join public.event_hot h','join public.password_threshold_inputs555 h');
select public.patch_failed_logon_function555('public.problem_campaign_route444(uuid,bigint)',
    $old$select 1 from public.event_hot h where h.event_id=(proof->>'native_id')::bigint$old$,
    $new$select 1 from public.password_threshold_inputs555 h where h.event_id=(proof->>'native_id')::bigint$new$);
select public.patch_failed_logon_function555('public.short_detection_sources337()',
    $old$i.inhparent in ('public.event_hot'::regclass,'public.event_cold_daily'::regclass)$old$,
    $new$i.inhparent in ('public.event_hot'::regclass,'public.event_cold_daily'::regclass,'public.failed_logon_spray_inputs555'::regclass)$new$);
select public.patch_failed_logon_function555('public.short_detection_sources337()',
    $old$public.detection_catalog_witness451(c.partition_oid::regclass,c.origin,c.channel,i.inhparent='public.event_hot'::regclass)$old$,
    $new$(case when i.inhparent='public.failed_logon_spray_inputs555'::regclass then exists(
          select 1 from public.failed_logon_spray_inputs555 observed
          where observed.tableoid=c.partition_oid and observed.origin->>'source_instance_id'=c.origin->>'source_instance_id'
            and observed.origin=c.origin and c.channel='"Security"'::jsonb)
      else public.detection_catalog_witness451(c.partition_oid::regclass,c.origin,c.channel,i.inhparent='public.event_hot'::regclass) end)$new$);

drop function public.patch_failed_logon_function555(regprocedure,text,text,int);
insert into public.schema_migrations(version,name) values(555,'failed_logon_spray_inputs');
reset role;
commit;
