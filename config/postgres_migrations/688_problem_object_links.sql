begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_problem_object_links688'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not pg_has_role(session_user,'adlog_user','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=673 and name='action_journal')
       or exists(select 1 from public.schema_migrations where version>=688) then
        raise exception 'problem_object_links688_preflight' using errcode='55000';
    end if;
end $$;

set local role adlog_user;
grant select(id),update(entity_id),insert(finding_id,entity_id,entity_type,entity_role,display_name)
    on public.finding_entities to adlog_storage_owner;
grant usage on sequence public.finding_entities_id_seq to adlog_storage_owner;
set local role adlog_storage_owner;

-- AD DNS names need not share the account's short name.
create index problem_computer_dns688 on public.entity_details_v2
    ((split_part(lower(attributes_json->>'dns_host_name'),'.',1)))
    where length(attributes_json->>'dns_host_name') between 1 and 256;

-- Strict keys can be tagged (sid:, guid:, dn:, name:) or plain AD values.
-- A qualified name from another domain must never become a local short name.
create function public.problem_object688(p_domain bigint,p_type text,p_label text,p_sid text default null,p_guid text default null)
returns bigint language plpgsql stable set search_path=pg_catalog,pg_temp as $$
declare
    label text:=casefold(btrim(p_label) collate pg_catalog.pg_unicode_fast);
    realm text;
    dns text;
    short_name text;
    sid text:=lower(p_sid);
    guid text:=lower(trim(both '{}' from p_guid));
    dn text;
    is_host boolean:=p_type in ('host','computer','ad_computer');
    resolved bigint;
begin
    if label is null or length(label)>2048 or p_type not in
        ('account','user','ad_user','host','computer','ad_computer','group','ad_group','object') then return null; end if;
    if label ~ '^(sid:)?s-1-' then sid:=regexp_replace(label,'^sid:',''); label:=null;
    elsif label ~ '^(guid:)?\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?$' then
        guid:=trim(both '{}' from regexp_replace(label,'^guid:','')); label:=null;
    elsif label ~ '^(dn:|[a-z]+=)' then dn:=regexp_replace(label,'^dn:',''); label:=null;
    else
        select lower(netbios_name),lower(fqdn) into realm,dns from public.domains where id=p_domain;
        label:=regexp_replace(label,'^(name:|host:)','');
        if is_host then label:=rtrim(ltrim(label,chr(92)),'.'); end if;
        if strpos(label,chr(92))>0 then
            if not coalesce(split_part(label,chr(92),1) in (realm,dns),false) then return null; end if;
            label:=substr(label,strpos(label,chr(92))+1);
        elsif strpos(label,'@')>0 then
            if label !~ '^[^@]+@[^@]+$' or not coalesce(split_part(label,'@',2) in (realm,dns),false) then return null; end if;
            label:=split_part(label,'@',1);
        end if;
        if label in ('','-','n/a','—') or label ~ '[@\\:]' or length(label)>256 then return null; end if;
        if is_host then
            short_name:=rtrim(split_part(label,'.',1),'$');
            if strpos(label,'.')>0 and label is distinct from short_name||'.'||dns then short_name:=null; end if;
        end if;
    end if;

    with candidates as (
        select k.priority,a.entity_id
        from (values (1,'object_sid',sid),(2,'object_guid',guid),(3,'distinguished_name',dn),
            (4,'sam_account_name',label),(4,'sam_account_name',short_name||'$'),
            (4,'sam_account_name',short_name)) k(priority,kind,value)
        join public.ad_context_entity_aliases a on a.domain_id=p_domain and a.alias_type=k.kind and a.normalized_value=k.value
        union all
        select 4,v.entity_id from public.ad_context_entity_versions v
        where v.source_section='directory_accounts' and v.valid_to_utc is null
          and casefold((v.attributes_json#>>'{attributes,sam_account_name}') collate pg_catalog.pg_unicode_fast)
              in (label,short_name||'$',short_name)
        union all
        select 4,v.entity_id from public.entity_details_v2 v
        where is_host and length(v.attributes_json->>'dns_host_name') between 1 and 256
          and split_part(lower(v.attributes_json->>'dns_host_name'),'.',1)=split_part(label,'.',1)
          and (strpos(label,'.')=0 or lower(rtrim(v.attributes_json->>'dns_host_name','.'))=label)
        union all
        select 4,h.id from public.entities_v2 h where is_host and h.domain_id=p_domain
            and lower(h.display_name) in (label,short_name,short_name||'$',short_name||'.'||dns)
    )
    select case when count(distinct e.id)=1 then min(e.id) end into resolved
    from candidates c join public.entities_v2_active e on e.id=c.entity_id and e.domain_id=p_domain
    join public.storage_v2_entity_type t on t.id=e.entity_type_id
    where case when is_host then t.value in ('ad_computer','computer','domain_controller','server')
        when p_type in ('group','ad_group') then t.value in ('ad_group','group')
        when p_type='object' then starts_with(t.value,'ad_')
        else t.value in ('ad_user','user','account','service_account','ad_computer','computer') end
    group by c.priority order by c.priority limit 1;
    return resolved;
end $$;
revoke all on function public.problem_object688(bigint,text,text,text,text) from public;

-- Run once per changed finding, after both publication paths have retained their
-- witnesses and before flush_problem_queue_row543 materializes the entity array.
create function public.link_problem_objects688() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare
    domain_key bigint;
    rule text;
    account text;
    single_account boolean;
    source_label text;
    address inet;
    item record;
    object_id bigint;
    principal_sid text;
    object_guid text;
    candidate_count integer;
    foreign_principal boolean;
begin
    select w.domain_ids[1],f.rule_code,coalesce(f.password_threshold_facts418->>'account',f.target),
        coalesce(f.password_threshold_facts418->>'source',f.source),
        coalesce(f.password_threshold_facts418->>'account_count','1')='1'
    into domain_key,rule,account,source_label,single_account
    from public.problem_queue_evidence443 w join public.findings f on f.id=w.finding_id
    where w.finding_id=new.finding_id and cardinality(w.domain_ids)=1;
    if domain_key is null then return null; end if;

    if rule in ('semantic.qw.password-brute-force','semantic.qw.password-success','semantic.qw.password-spray') then
        -- Other rules can report a workstation name instead of an IP address.
        if rule='semantic.qw.password-spray' and pg_input_is_valid(split_part(source_label,'%',1),'inet') then
            address:=public.password_address557(source_label);
        end if;
        -- A sample of spray failures is neither exhaustive nor a list of compromised accounts.
        -- Look only at retained sign-ins from the source. A single-account attack
        -- may have no successful sign-in and can outlive its sampled failures.
        with witnesses as materialized (
            select e.event_id,public.password_account557(e.target_user_name,coalesce(d.netbios_name,''),coalesce(d.fqdn,'')) as name,
                case when e.target_user_sid ~* '^S-1-5-21-' then lower(e.target_user_sid) end as sid,
                public.password_address557(e.ip_address) as ip,
                coalesce(lower(e.target_domain_name),'') in ('','-','n/a',lower(d.netbios_name),lower(d.fqdn)) as local_account
            from public.finding_event_details337 e join public.domains d on d.id=e.domain_id
            where e.finding_id=new.finding_id and e.evidence_role='semantic_scenario'
              and (e.event_id=4624 or rule='semantic.qw.password-brute-force' and e.event_id in (4625,4771,4776))
        ), subjects as (
            select name,min(sid) as sid from witnesses
            where rule<>'semantic.qw.password-brute-force' and event_id=4624 and local_account
              and (rule='semantic.qw.password-success' or ip=address or exists(
                  select 1 from public.problem_campaign_sources444 part
                  where part.finding_id=new.finding_id and public.password_address557(part.facts->>'source')=ip))
            group by name having count(distinct sid)<=1
            union all
            select coalesce(account,min(name)),min(sid) from witnesses
            having rule='semantic.qw.password-brute-force' and single_account
              and (count(*)=0 or bool_and(local_account is true))
              and count(distinct name)<=1 and count(distinct sid)<=1
        ), links as materialized (
            select name,public.problem_object688(domain_key,'account',coalesce(name,sid),sid) as id from subjects
        )
        insert into public.finding_entities(finding_id,entity_id,entity_type,entity_role,display_name)
        select new.finding_id,id,'account','target',min(name) from links where id is not null
        group by id on conflict(finding_id,entity_id,entity_role) do nothing;
        return null;
    end if;

    for item in select id,entity_type,entity_role,display_name from public.finding_entities
        where finding_id=new.finding_id and entity_id is null and entity_type in ('account','user','ad_user',
            'host','computer','ad_computer','object','group','ad_group') order by id
    loop
        principal_sid:=null;
        object_guid:=null;
        if item.entity_role in ('actor','target','target_entity','affected_entity','session_principal') then
            -- A DC audit strict key may be the name even when its witness has a SID.
            select min(sid),greatest(count(distinct sid),count(distinct guid)),min(guid),
                bool_or(coalesce(lower(proof.realm),'') not in ('','-','n/a',coalesce(lower(d.netbios_name),''),lower(d.fqdn)))
            into principal_sid,candidate_count,object_guid,foreign_principal
            from (
                select case when item.entity_role='actor' then e.subject_user_sid else e.target_user_sid end as sid,
                    null::text as guid,
                    case when item.entity_role='actor' then e.subject_domain_name else e.target_domain_name end as realm
                from public.finding_event_details337 e
                where e.finding_id=new.finding_id and lower(item.display_name)=lower(
                    case when item.entity_role='actor' then e.subject_user_name else e.target_user_name end)
                union all
                select null,c.fields->>'ObjectGUID',null from public.finding_event_copies337 c
                where item.entity_type='object' and c.finding_id=new.finding_id
                    and lower(c.fields->>'ObjectDN')=lower(item.display_name)
            ) proof join public.domains d on d.id=domain_key;
            if candidate_count>1 or foreign_principal then continue; end if;
        end if;
        object_id:=public.problem_object688(domain_key,item.entity_type,item.display_name,principal_sid,object_guid);
        if object_id is not null and not exists(select 1 from public.finding_entities
            where finding_id=new.finding_id and entity_role=item.entity_role and entity_id=object_id) then
            update public.finding_entities set entity_id=object_id where id=item.id and entity_id is null;
        end if;
    end loop;
    return null;
exception when others then
    -- Roll back only this finding's optional links. The separate queue trigger
    -- must still publish the finding and its witnesses. Never log host data.
    raise warning 'problem_object_links688: %',sqlstate;
    return null;
end $$;
revoke all on function public.link_problem_objects688() from public;
create constraint trigger attach_problem_objects688 after insert on public.problem_queue_pending543
    deferrable initially deferred for each row execute function public.link_problem_objects688();

-- Reuse the write path and its deduplicated, transactional queue refresh on upgrade.
insert into public.problem_queue_pending543(finding_id)
select w.finding_id from public.problem_queue_evidence443 w join public.findings f on f.id=w.finding_id
where cardinality(w.domain_ids)=1 and f.status not in ('closed','false_positive')
    and (f.rule_code in ('semantic.qw.password-brute-force','semantic.qw.password-success','semantic.qw.password-spray')
        or exists(select 1 from public.finding_entities l where l.finding_id=f.id and l.entity_id is null))
order by w.finding_id on conflict do nothing;

reset role;
insert into public.schema_migrations(version,name) values(688,'problem_object_links');
commit;
