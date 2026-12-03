begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_problem_queue_rows543'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=535 and name='failed_logon_counts')
       or exists(select 1 from public.schema_migrations where version>=543) then
        raise exception 'problem_queue_rows543_preflight' using errcode='55000';
    end if;
end $$;

lock table public.findings,public.finding_event_copies337,public.problem_queue_scenarios443,
    public.finding_entities,public.password_queue_context399,public.password_queue_source_resets399,
    public.sli_agent_receipts,public.sli_agent_packet_inbox in share row exclusive mode;
grant select(finding_id,entity_id,entity_type,display_name,entity_role) on public.finding_entities to adlog_storage_owner;
set local role adlog_storage_owner;
set local timezone='UTC';

create table public.problem_queue_rows (
    id bigint primary key references public.findings(id) on delete cascade,
    rule_code text not null,
    title text not null,
    actor text,
    target text,
    source text,
    summary text,
    confidence double precision not null,
    status_reason text,
    severity text not null,
    filter_severity text not null,
    status text not null,
    assigned_to text,
    repeat_count bigint not null,
    evidence_count bigint not null,
    created_at timestamptz not null,
    updated_at timestamptz not null,
    closed_at timestamptz,
    first_seen_utc timestamptz,
    last_seen_utc timestamptz,
    first_seen_text text,
    last_seen_text text,
    object_key text not null,
    ordinary_cohort text not null,
    scenario_key bytea,
    domain_ids bigint[],
    entity_ids bigint[],
    entities jsonb not null,
    evidence_preview jsonb not null,
    audit_review_needed boolean not null,
    occurrences bigint not null,
    password_facts jsonb,
    password_aliases jsonb,
    legacy_password boolean not null
);
create index problem_queue_rows_status543 on public.problem_queue_rows
    (status,coalesce(last_seen_utc,updated_at) desc,id desc);
create index problem_queue_rows_seen543 on public.problem_queue_rows
    (coalesce(last_seen_utc,updated_at) desc,id desc);
create index problem_queue_rows_period543 on public.problem_queue_rows (last_seen_utc,id);
create index problem_queue_rows_open543 on public.problem_queue_rows (id)
    where status not in ('deferred','closed','false_positive');
create index problem_queue_rows_severity543 on public.problem_queue_rows
    (filter_severity,last_seen_utc desc,id desc);
create index problem_queue_rows_domain543 on public.problem_queue_rows using gin (domain_ids);
create index problem_queue_rows_entity543 on public.problem_queue_rows using gin (entity_ids);
create index problem_queue_rows_cohort543 on public.problem_queue_rows using hash (ordinary_cohort);
create index problem_queue_rows_scenario543 on public.problem_queue_rows (scenario_key) where scenario_key is not null;
create index problem_queue_rows_legacy_domain543 on public.problem_queue_rows using gin (domain_ids) where legacy_password;

-- The existing publication and supersession checks remain the visibility boundary.
create view public.problem_queue_visible543 with (security_barrier=true) as
select q.*,superseded.new_finding_id as superseded_by_finding_id
from public.problem_queue_rows q
left join public.entity_identity_finding_supersessions_v2 superseded on superseded.old_finding_id=q.id
where (superseded.old_finding_id is null or q.status<>'new' or q.assigned_to is not null)
  and exists(select 1 from public.semantic_finding_publications p where p.finding_id=q.id);
revoke all on public.problem_queue_rows,public.problem_queue_visible543 from public;
grant select on public.problem_queue_visible543 to adlog_user;

create function public.refresh_problem_queue_rows543(p_ids bigint[]) returns void
language sql volatile set search_path=pg_catalog,pg_temp set timezone='UTC' as $$
    with inputs as materialized (
        select q.*,f.title,f.actor,f.target,f.source,f.summary,f.confidence,f.status_reason,f.password_threshold_facts418,
            f.first_seen_utc as first_seen_text,f.last_seen_utc as last_seen_text,
            case when pg_input_is_valid(f.closed_at::text,'timestamptz') then f.closed_at::timestamptz end as closed_at,
            witnesses.domain_ids,witnesses.group_additions,witnesses.log_clears,witnesses.audit_changes,
            case when q.rule_code='semantic.qw.file-ransom' then jsonb_build_array('finding',q.id)::text
                 when scenario.rule_code=q.rule_code then coalesce(scenario.cohort,jsonb_build_array('finding',q.id)::text)
                 else q.object_key end as ordinary_cohort,
            q.rule_code in ('semantic.qw.password-brute-force','semantic.qw.password-spray') as password
        from public.problem_queue_entries443 q join public.findings f using(id)
        left join public.problem_queue_scenarios443 scenario using(scenario_key)
        left join public.problem_queue_evidence443 witnesses on witnesses.finding_id=q.id
        where q.id=any(p_ids)
    ), password as materialized (
        select i.id,public.password_problem_facts395(i.id,i.rule_code) as facts,
            coalesce(proof.success,false) as has_success,proof.aliases
        from inputs i
        cross join lateral (
            select bool_or(event_id=4624) as success,
                jsonb_build_object('finding_id',i.id,
                    'accounts',(array_agg(distinct account order by account) filter(where account is not null))[1:8],
                    'addresses',(array_agg(distinct address order by address) filter(where address is not null))[1:8]) as aliases
            from (
                select event_id,
                    case when target_user_name not in ('','-') and event_id<>4624 then left(btrim(target_user_name),256) end as account,
                    case when event_id in (4624,4625,4771) and ip_address not in ('','-','::','::1','0.0.0.0','127.0.0.1')
                        then left(btrim(ip_address),256) end as address
                from public.finding_event_details337 where finding_id=i.id and event_id in (4624,4625,4771,4776)
                offset 0
            ) names
        ) proof where i.password
    )
    insert into public.problem_queue_rows as q (
        id,rule_code,title,actor,target,source,summary,confidence,status_reason,severity,filter_severity,status,assigned_to,
        repeat_count,evidence_count,created_at,updated_at,closed_at,first_seen_utc,last_seen_utc,first_seen_text,last_seen_text,
        object_key,ordinary_cohort,scenario_key,domain_ids,entity_ids,entities,evidence_preview,audit_review_needed,occurrences,
        password_facts,password_aliases,legacy_password)
    select i.id,i.rule_code,i.title,i.actor,i.target,i.source,i.summary,i.confidence,i.status_reason,i.severity,
        case when i.rule_code in ('semantic.qw.account-decoy','semantic.qw.file-decoy') or p.has_success
             then 'critical' else i.severity end,
        i.status,i.assigned_to,i.repeat_count,i.evidence_count,i.created_at,i.updated_at,
        i.closed_at,i.first_seen_utc,i.last_seen_utc,i.first_seen_text,i.last_seen_text,
        i.object_key,case when p.facts->>'cohort_key' is not null then
            jsonb_build_array('password',i.rule_code,p.facts->>'cohort_key')::text else i.ordinary_cohort end,
        i.scenario_key,i.domain_ids,links.entity_ids,
        coalesce(display.entities,'[]'::jsonb),coalesce(preview.evidence,'[]'::jsonb),not i.password and coalesce(i.audit_changes>0,false),
        case i.rule_code
            when 'semantic.qw.privileged-group-addition' then greatest(1,i.group_additions)
            when 'semantic.qw.security-log-cleared' then greatest(1,i.log_clears)
            when 'semantic.qw.audit-disabled' then greatest(1,i.audit_changes)
            when 'semantic.qw.password-brute-force' then coalesce((p.facts->>'attempts')::bigint,greatest(i.evidence_count,1))
            when 'semantic.qw.password-spray' then coalesce((p.facts->>'attempts')::bigint,greatest(i.evidence_count,1))
            else 1+greatest(i.repeat_count,0) end,
        p.facts,p.aliases,i.password and i.password_threshold_facts418 is null
    from inputs i left join password p using(id)
    cross join lateral (
        select array_agg(distinct entity_id order by entity_id) filter(where entity_id is not null) as entity_ids
        from public.finding_entities where finding_id=i.id
    ) links
    cross join lateral (
        select jsonb_agg(jsonb_build_object('entity_type',entity_type,'display_name',display_name,'entity_role',entity_role)
            order by priority,display_name) as entities
        from (
            select distinct entity_type,display_name,entity_role,
                case entity_role when 'actor' then 1 when 'target' then 2 when 'source' then 3 else 4 end as priority
            from public.finding_entities where finding_id=i.id and not i.password and coalesce(display_name,'')<>''
            order by priority,display_name limit 25
        ) entries
    ) display
    cross join lateral (
        select jsonb_agg(to_jsonb(sample)||to_jsonb(proof) order by sample.time_created_utc desc,sample.event_db_id desc) as evidence
        from (
            select event_id,event_db_id,hostname,channel,time_created_utc,identity_provider,subject_user_sid,
                subject_user_name,subject_domain_name,target_user_sid,target_user_name,target_domain_name,
                ip_address,membership_member_sid
            from public.finding_event_details337 where finding_id=i.id and not i.password
            order by time_created_utc desc,event_db_id desc limit 20
        ) sample
        cross join lateral (
            select min(domain_id) as identity_domain_min,max(domain_id) as identity_domain_max,
                sum(copies)::bigint as identity_event_count
            from public.problem_queue_domains443 where finding_id=i.id
        ) proof
    ) preview
    on conflict(id) do update set rule_code=excluded.rule_code,title=excluded.title,
        actor=excluded.actor,target=excluded.target,source=excluded.source,summary=excluded.summary,
        confidence=excluded.confidence,status_reason=excluded.status_reason,
        severity=excluded.severity,filter_severity=excluded.filter_severity,status=excluded.status,
        assigned_to=excluded.assigned_to,repeat_count=excluded.repeat_count,evidence_count=excluded.evidence_count,
        created_at=excluded.created_at,updated_at=excluded.updated_at,closed_at=excluded.closed_at,first_seen_utc=excluded.first_seen_utc,
        last_seen_utc=excluded.last_seen_utc,first_seen_text=excluded.first_seen_text,last_seen_text=excluded.last_seen_text,
        object_key=excluded.object_key,ordinary_cohort=excluded.ordinary_cohort,scenario_key=excluded.scenario_key,
        domain_ids=excluded.domain_ids,entity_ids=excluded.entity_ids,entities=excluded.entities,evidence_preview=excluded.evidence_preview,
        audit_review_needed=excluded.audit_review_needed,occurrences=excluded.occurrences,
        password_facts=excluded.password_facts,password_aliases=excluded.password_aliases,legacy_password=excluded.legacy_password;
$$;
revoke all on function public.refresh_problem_queue_rows543(bigint[]) from public;

-- Publication can change a finding, its evidence and campaign totals in several statements.
-- Coalesce those changes into one refresh after all writes in the transaction.
create table public.problem_queue_pending543 (finding_id bigint primary key);
revoke all on public.problem_queue_pending543 from public;
create function public.flush_problem_queue_row543() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    perform public.refresh_problem_queue_rows543(array[new.finding_id]);
    delete from public.problem_queue_pending543 where finding_id=new.finding_id;
    return null;
end $$;
revoke all on function public.flush_problem_queue_row543() from public;
create constraint trigger flush_problem_queue_row543 after insert on public.problem_queue_pending543
    deferrable initially deferred for each row execute function public.flush_problem_queue_row543();

create function public.mark_problem_queue_finding543() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    insert into public.problem_queue_pending543 values(new.id) on conflict do nothing;
    return null;
end $$;
revoke all on function public.mark_problem_queue_finding543() from public;

create function public.mark_problem_queue_evidence543() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare changes text;
begin
    changes:=case tg_op
        when 'INSERT' then 'select finding_id from incoming'
        when 'DELETE' then 'select finding_id from previous'
        when 'UPDATE' then 'select finding_id from incoming union all select finding_id from previous'
        when 'TRUNCATE' then case tg_table_name
            when 'finding_entities' then 'select id as finding_id from public.problem_queue_rows where entity_ids is not null or entities<>''[]''::jsonb'
            else 'select id as finding_id from public.problem_queue_rows where domain_ids is not null' end end;
    execute 'insert into public.problem_queue_pending543 select distinct finding_id from ('||changes||
        ') changes order by finding_id on conflict do nothing';
    return null;
end $$;
revoke all on function public.mark_problem_queue_evidence543() from public;
create trigger mark_problem_queue_evidence_insert543 after insert on public.finding_event_copies337
    referencing new table as incoming for each statement execute function public.mark_problem_queue_evidence543();
create trigger mark_problem_queue_evidence_update543 after update on public.finding_event_copies337
    referencing old table as previous new table as incoming for each statement execute function public.mark_problem_queue_evidence543();
create trigger mark_problem_queue_evidence_delete543 after delete on public.finding_event_copies337
    referencing old table as previous for each statement execute function public.mark_problem_queue_evidence543();
create trigger mark_problem_queue_evidence_truncate543 after truncate on public.finding_event_copies337
    for each statement execute function public.mark_problem_queue_evidence543();

create function public.mark_problem_queue_scenario543() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    insert into public.problem_queue_pending543
    select id from public.problem_queue_rows where scenario_key in (old.scenario_key,new.scenario_key)
    order by id on conflict do nothing;
    return null;
end $$;
revoke all on function public.mark_problem_queue_scenario543() from public;
create trigger mark_problem_queue_scenario543 after insert or update or delete on public.problem_queue_scenarios443
    for each row execute function public.mark_problem_queue_scenario543();

create function public.mark_problem_queue_context543() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
    if tg_table_name='password_queue_context399' then
        insert into public.problem_queue_pending543
        select id from public.problem_queue_rows where legacy_password and domain_ids @> array[new.domain_id]
        order by id on conflict do nothing;
    elsif new.relation_name<>'finding_event_copies337' then
        insert into public.problem_queue_pending543
        select id from public.problem_queue_rows where legacy_password order by id on conflict do nothing;
    end if;
    return null;
end $$;
revoke all on function public.mark_problem_queue_context543() from public;
create trigger mark_problem_queue_context543 after insert or update on public.password_queue_context399
    for each row execute function public.mark_problem_queue_context543();
create trigger mark_problem_queue_reset543 after insert or update on public.password_queue_source_resets399
    for each row execute function public.mark_problem_queue_context543();

do $$
declare ids bigint[]; last_id bigint:=0;
begin
    loop
        select array_agg(id order by id) into ids from (
            select id from public.problem_queue_entries443 where id>last_id order by id limit 1000
        ) batch;
        exit when ids is null;
        perform public.refresh_problem_queue_rows543(ids);
        last_id:=ids[cardinality(ids)];
    end loop;
end $$;
analyze public.problem_queue_rows;

-- A quiet module can have no packet in the global recent prefix. Keep a
-- per-module ordered import lookup so it does not fall back to scanning history.
create table public.plugin_packet_imports543 (
    packet_id uuid primary key,
    module_id text not null,
    imported_at timestamptz not null
);
revoke all on public.plugin_packet_imports543 from public;
insert into public.plugin_packet_imports543
select inbox.packet_id,receipt.module_id,inbox.imported_at
from public.sli_agent_packet_inbox inbox join public.sli_agent_receipts receipt using(packet_id)
where inbox.imported_at is not null and receipt.module_id not in ('sli.ad-snapshot','sli.gpo-snapshot');
create index plugin_packet_imports_module543 on public.plugin_packet_imports543(module_id,imported_at desc);
analyze public.plugin_packet_imports543;

create function public.sync_plugin_packet_import543() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare module text;
begin
    if tg_op='TRUNCATE' then
        truncate public.plugin_packet_imports543;
    elsif tg_op='DELETE' then
        delete from public.plugin_packet_imports543 where packet_id=old.packet_id;
    elsif tg_table_name='sli_agent_receipts' then
        if new.module_id in ('sli.ad-snapshot','sli.gpo-snapshot') then
            delete from public.plugin_packet_imports543 where packet_id=new.packet_id;
        else
            insert into public.plugin_packet_imports543
            select new.packet_id,new.module_id,i.imported_at from public.sli_agent_packet_inbox i
            where i.packet_id=new.packet_id and i.imported_at is not null
            on conflict(packet_id) do update set module_id=excluded.module_id;
        end if;
    else
        if tg_op='UPDATE' and old.packet_id is distinct from new.packet_id then
            delete from public.plugin_packet_imports543 where packet_id=old.packet_id;
        end if;
        if new.imported_at is null then
            if tg_op='UPDATE' then delete from public.plugin_packet_imports543 where packet_id=new.packet_id; end if;
        else
            -- Serialize an import with any administrative change of its receipt module.
            select r.module_id into module from public.sli_agent_receipts r where r.packet_id=new.packet_id for share;
            insert into public.plugin_packet_imports543
            select new.packet_id,module,new.imported_at where module not in ('sli.ad-snapshot','sli.gpo-snapshot')
            on conflict(packet_id) do update set module_id=excluded.module_id,imported_at=excluded.imported_at;
        end if;
    end if;
    return null;
end $$;
revoke all on function public.sync_plugin_packet_import543() from public;
create trigger sync_plugin_packet_import543 after insert or update of imported_at,packet_id or delete
    on public.sli_agent_packet_inbox for each row execute function public.sync_plugin_packet_import543();
create trigger sync_plugin_packet_module543 after update of module_id on public.sli_agent_receipts
    for each row when (old.module_id is distinct from new.module_id) execute function public.sync_plugin_packet_import543();
create trigger truncate_plugin_packet_import543 after truncate on public.sli_agent_packet_inbox
    for each statement execute function public.sync_plugin_packet_import543();

create function public.latest_plugin_imports543(p_modules text[]) returns table(module_id text,imported_at timestamptz)
language sql stable security definer set search_path=pg_catalog,pg_temp as $$
    select requested.module_id,latest.imported_at
    from (select distinct unnest(p_modules) as module_id) requested
    cross join lateral (
        select i.imported_at from public.plugin_packet_imports543 i where i.module_id=requested.module_id
        order by i.imported_at desc limit 1
    ) latest
$$;
revoke all on function public.latest_plugin_imports543(text[]) from public;
grant execute on function public.latest_plugin_imports543(text[]) to adlog_user;

reset role;
create trigger mark_problem_queue_finding543 after insert or update on public.findings
    for each row execute function public.mark_problem_queue_finding543();
create trigger mark_problem_queue_entity_insert543 after insert on public.finding_entities
    referencing new table as incoming for each statement execute function public.mark_problem_queue_evidence543();
create trigger mark_problem_queue_entity_update543 after update on public.finding_entities
    referencing old table as previous new table as incoming for each statement execute function public.mark_problem_queue_evidence543();
create trigger mark_problem_queue_entity_delete543 after delete on public.finding_entities
    referencing old table as previous for each statement execute function public.mark_problem_queue_evidence543();
create trigger mark_problem_queue_entity_truncate543 after truncate on public.finding_entities
    for each statement execute function public.mark_problem_queue_evidence543();
insert into public.schema_migrations(version,name) values(543,'problem_queue_rows');
commit;
