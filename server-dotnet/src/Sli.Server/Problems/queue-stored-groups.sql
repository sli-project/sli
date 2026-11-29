with queue_candidates as materialized (
    select findings.id,findings.rule_code,findings.severity,findings.repeat_count,findings.evidence_count,
        findings.first_seen_utc,findings.last_seen_utc,
        (__STATUS__) as status,(__ACCEPTED__) as risk_accepted,__ASSIGNEE__ as assignee,
        __QUEUE_STATE__ as queue_state,cohort.key collate "C" as original_cohort,
        password.facts,password.aliases,witnesses.group_additions,witnesses.log_clears,witnesses.audit_changes,
        witnesses.domain_ids[1] as domain_id,
        case when cardinality(witnesses.domain_ids)=1 and password.facts->>'account_count'='1'
            and password.facts->>'address_count'='1' and password.facts->>'version' is not null
            and password.facts->>'attempts' is not null
            and not coalesce((password.facts->>'password_success')::boolean,false)
            and findings.first_seen_utc is not null and findings.last_seen_utc is not null
            and findings.rule_code='semantic.qw.password-brute-force'
            and nullif(password.facts->>'account','') is not null
            and pg_input_is_valid(coalesce(password.facts->>'source',password.facts#>>'{addresses,0}'),'inet')
            then host(coalesce(password.facts->>'source',password.facts#>>'{addresses,0}')::inet) end as source_address
    __POPULATION____COHORT__
    __WHERE__
), queue_source_intervals as (
    select id,domain_id,source_address,queue_state,coalesce(assignee,'') as owner,first_seen_utc,last_seen_utc,
        facts->>'account' as account,(facts->>'attempts')::bigint as attempts,
        max(last_seen_utc) over (partition by domain_id,source_address,queue_state,coalesce(assignee,'')
            order by first_seen_utc,id rows between unbounded preceding and 1 preceding) as previous_last
    from queue_candidates where source_address is not null
), queue_source_episodes as (
    select *,count(*) filter (where previous_last is null or first_seen_utc>=previous_last+make_interval(secs => __PASSWORD_QUIET_SECONDS__))
        over (partition by domain_id,source_address,queue_state,owner order by first_seen_utc,id) as episode
    from queue_source_intervals
), queue_source_accounts as (
    select domain_id,source_address,queue_state,owner,episode,
        min(account collate "C") as account,sum(attempts)::bigint as attempts,
        min(first_seen_utc) as first_seen_utc,max(last_seen_utc) as last_seen_utc
    from queue_source_episodes
    group by domain_id,source_address,queue_state,owner,episode,casefold(account collate pg_catalog.pg_unicode_fast)
), queue_source_groups as (
    select domain_id,source_address,queue_state,owner,episode,
        jsonb_build_object('version',1,'source_attack',true,'source',source_address,'addresses',jsonb_build_array(source_address),
            'address_count',1,'attempts',sum(attempts)::bigint,'account_count',count(*),
            'first',min(first_seen_utc),'last',max(last_seen_utc),
            'accounts',to_jsonb((array_agg(account order by account collate "C"))[1:20])) as facts
    from queue_source_accounts
    group by domain_id,source_address,queue_state,owner,episode having count(*)>1
), queue_source_members as (
    select episode.id,groups.facts,
        jsonb_build_array('password-source',encode(sha256(convert_to(
            (min(episode.id) over (partition by episode.domain_id,episode.source_address,episode.queue_state,episode.owner,episode.episode))::text,
            'UTF8')),'hex'))::text collate "C" as cohort
    from queue_source_episodes episode join queue_source_groups groups using(domain_id,source_address,queue_state,owner,episode)
), queue_group_stats as (
    select coalesce(source_group.cohort,findings.original_cohort) as problem_cohort,
        (array_agg(row(findings.id,findings.status,findings.risk_accepted,case when priority.severity=1 then 'critical' else findings.severity end,findings.assignee,findings.aliases)
            ::public.problem_queue_representative443 order by
            case findings.status when 'new' then 1 when 'repeated' then 2
                when 'confirmed' then 3 when 'active' then 4 when 'review' then 5
                when 'false_positive' then 6 when 'closed' then 7 else 8 end,
            priority.severity,findings.last_seen_utc desc,findings.id desc))[1] as representative,
        (array_agg(row(case when priority.severity=1 then 'critical' else findings.severity end,findings.facts)::public.problem_queue_password443
            order by priority.severity,findings.last_seen_utc desc,findings.id desc)
            filter (where findings.rule_code in ('semantic.qw.password-brute-force','semantic.qw.password-spray')))[1] as password_priority,
        bool_or(findings.facts->>'cohort_key' is not null) as password_cohort,
        max(source_group.facts::text)::jsonb as source_facts,
        sum(case findings.rule_code
            when 'semantic.qw.privileged-group-addition' then greatest(1,findings.group_additions)
            when 'semantic.qw.security-log-cleared' then greatest(1,findings.log_clears)
            when 'semantic.qw.audit-disabled' then greatest(1,findings.audit_changes)
            when 'semantic.qw.password-brute-force' then priority.password_attempts
            when 'semantic.qw.password-spray' then priority.password_attempts
            else 1+greatest(findings.repeat_count,0) end) as occurrence_count,
        min(findings.first_seen_utc) as first_seen_utc,
        max(findings.last_seen_utc) as last_seen_utc,
        max(findings.id) as queue_cursor_id
    from queue_candidates findings left join queue_source_members source_group on source_group.id=findings.id
    cross join lateral (
        select case when findings.rule_code in ('semantic.qw.account-decoy','semantic.qw.file-decoy')
                or findings.rule_code='semantic.qw.password-brute-force' and findings.facts->>'password_success'='true'
                then 1 else case findings.severity when 'critical' then 1 when 'high' then 2
            when 'medium' then 3 when 'low' then 4 else 5 end end as severity,
            coalesce((findings.facts->>'attempts')::bigint,greatest(findings.evidence_count,1)) as password_attempts
    ) priority
    group by 1,findings.queue_state,(findings.status='false_positive'),coalesce(findings.assignee,'')
), queue_groups as (
    select (representative).id,problem_cohort::jsonb,
        (representative).status,(representative).risk_accepted,(representative).assignee as queue_assignee,
        case when password_cohort or source_facts is not null then (password_priority).severity else (representative).severity end as severity,
        coalesce(source_facts,(password_priority).facts) as password_facts,(representative).password_aliases,
        occurrence_count,first_seen_utc,last_seen_utc,queue_cursor_id
    from queue_group_stats
)
