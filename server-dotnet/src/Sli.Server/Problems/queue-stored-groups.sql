with queue_candidates as materialized (
    -- Source episodes and the queue reuse the same admitted candidates.
    select findings.id,findings.rule_code,findings.severity,findings.repeat_count,findings.evidence_count,
        findings.first_seen_utc,findings.last_seen_utc,
        (__STATUS__) as status,(__ACCEPTED__) as risk_accepted,__ASSIGNEE__ as assignee,
        case (__STATUS__) when 'deferred' then 1 when 'active' then 2 when 'review' then 2
            when 'closed' then 3 when 'false_positive' then 3 else 4 end as queue_state,
        cohort.key collate "C" as ordinary_cohort,findings.object_key,
        case when findings.rule_code in ('semantic.qw.password-brute-force','semantic.qw.password-spray') then
            (select array[facts,aliases] from (__PASSWORD_EVIDENCE__) password)
        end as password_projection,
        witnesses.domain_ids,witnesses.group_additions,witnesses.log_clears,witnesses.audit_changes
    __POPULATION____COHORT__
    __WHERE__
), queue_projected_candidates as not materialized (
    select candidate.*,password_projection[1] as facts,password_projection[2] as aliases,
        case when password_projection[1]->>'cohort_key' is not null then
            jsonb_build_array('password',rule_code,password_projection[1]->>'cohort_key')::text collate "C"
            else ordinary_cohort end as original_cohort
    from queue_candidates candidate
), queue_account_minutes as (
    select id,case when cardinality(domain_ids)=1 and rule_code='semantic.qw.password-brute-force'
        and severity='medium' and facts->>'password_success' is distinct from 'true'
        and last_seen_utc is not null and account not in ('','-','—')
        then jsonb_build_array('password-account-minute',encode(sha256(convert_to(
            jsonb_build_array(domain_ids[1],casefold(account collate pg_catalog.pg_unicode_fast),
                extract(epoch from date_trunc('minute',last_seen_utc,'UTC')))::text,'UTF8')),'hex'))::text collate "C"
        end as cohort,queue_state,status,coalesce(assignee,'') as owner
    from queue_projected_candidates
    cross join lateral (select btrim(coalesce(facts->>'account',
        case when object_key::jsonb->>0='rule-object' then object_key::jsonb->>2 end)) as account) subject
), queue_account_repeats as (
    select id,cohort from (
        select id,cohort,count(*) over(partition by cohort,queue_state,status='false_positive',owner) as members
        from queue_account_minutes where cohort is not null
    ) same_minute where members>1
), queue_source_witnesses as (
    select id,domain_ids[1] as domain_id,queue_state,assignee,first_seen_utc,last_seen_utc,facts,
        case when cardinality(domain_ids)=1 and facts->>'account_count'='1'
            and facts->>'address_count'='1' and facts->>'version' is not null
            and facts->>'attempts' is not null
            and not coalesce((facts->>'password_success')::boolean,false)
            and first_seen_utc is not null and last_seen_utc is not null
            and nullif(facts->>'account','') is not null
            and pg_input_is_valid(coalesce(facts->>'source',facts#>>'{addresses,0}'),'inet')
            then host(coalesce(facts->>'source',facts#>>'{addresses,0}')::inet) end as source_address
    from queue_projected_candidates candidate where rule_code='semantic.qw.password-brute-force'
        and not exists(select 1 from queue_account_repeats repeated where repeated.id=candidate.id)
), queue_source_intervals as (
    select id,domain_id,source_address,queue_state,coalesce(assignee,'') as owner,first_seen_utc,last_seen_utc,
        facts->>'account' as account,(facts->>'attempts')::bigint as attempts,
        max(last_seen_utc) over (partition by domain_id,source_address,queue_state,coalesce(assignee,'')
            order by first_seen_utc,id rows between unbounded preceding and 1 preceding) as previous_last
    from queue_source_witnesses where source_address is not null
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
), queue_group_members as (
    select findings.*, coalesce(repeated.cohort,source_group.cohort,findings.original_cohort) as problem_cohort,
        coalesce(findings.assignee,'') as owner,
        case when findings.status='false_positive' then 5 else findings.queue_state end as view_key,
        source_group.facts as source_facts,
        repeated.cohort is not null and coalesce(findings.facts->>'source',findings.facts#>>'{addresses,0}',
            findings.aliases#>>'{addresses,0}','')<>'' as account_source,
        case findings.status when 'new' then 1 when 'repeated' then 2 when 'confirmed' then 3
            when 'active' then 4 when 'review' then 5 when 'false_positive' then 6 when 'closed' then 7 else 8 end as status_rank,
        case when findings.rule_code in ('semantic.qw.account-decoy','semantic.qw.file-decoy')
            or findings.rule_code='semantic.qw.password-brute-force' and findings.facts->>'password_success'='true'
            then 'critical' else findings.severity end as severity_label,
        case findings.rule_code
            when 'semantic.qw.privileged-group-addition' then greatest(1,findings.group_additions)
            when 'semantic.qw.security-log-cleared' then greatest(1,findings.log_clears)
            when 'semantic.qw.audit-disabled' then greatest(1,findings.audit_changes)
            when 'semantic.qw.password-brute-force' then coalesce((findings.facts->>'attempts')::bigint,greatest(findings.evidence_count,1))
            when 'semantic.qw.password-spray' then coalesce((findings.facts->>'attempts')::bigint,greatest(findings.evidence_count,1))
            else 1+greatest(findings.repeat_count,0) end as occurrences
    from queue_projected_candidates findings
    left join queue_source_members source_group on source_group.id=findings.id
    left join queue_account_repeats repeated on repeated.id=findings.id
), queue_ranked_members as (
    select *,case severity_label when 'critical' then 1 when 'high' then 2
        when 'medium' then 3 when 'low' then 4 else 5 end as severity_rank,
        coalesce(rule_code='semantic.qw.password-brute-force' and facts->>'password_success'='true',false) as successful_brute
    from queue_group_members
), queue_group_stats as (
    -- The full-partition window and representative selection use the same order.
    select distinct on (problem_cohort,view_key,owner) id,problem_cohort,status,risk_accepted,assignee,severity_label,
        aliases as password_aliases,facts as representative_facts,
        sum(occurrences) over cohort as occurrence_count,
        min(first_seen_utc) over cohort as first_seen_utc,
        max(last_seen_utc) over cohort as last_seen_utc,
        max(id) over cohort as queue_cursor_id,
        -- A matching password cohort key is present on every member of that cohort.
        (facts->>'cohort_key' is not null) as password_cohort,
        source_facts,
        case when successful_brute then facts end as successful_facts,
        -- Password facts have their own priority. Compare only password rows, with null dates first as in DESC order.
        max(array[row(-severity_rank,last_seen_utc,id,row(severity_label,facts)::public.problem_queue_password443)])
            filter (where rule_code in ('semantic.qw.password-brute-force','semantic.qw.password-spray')) over cohort as preferred_password
    from queue_ranked_members
    window cohort as (partition by problem_cohort,view_key,owner order by
        successful_brute desc,status_rank,severity_rank,account_source desc,last_seen_utc desc,id desc
        rows between unbounded preceding and unbounded following)
    order by problem_cohort,view_key,owner,successful_brute desc,
        status_rank,severity_rank,account_source desc,queue_ranked_members.last_seen_utc desc,id desc
), queue_groups as (
    select id,problem_cohort,status,risk_accepted,assignee as queue_assignee,
        case when password_cohort or source_facts is not null then
            (select (preferred).severity from unnest(preferred_password)
                choice(rank int,seen timestamptz,finding_id bigint,preferred public.problem_queue_password443))
            else severity_label end as severity,
        coalesce(source_facts,successful_facts,case when problem_cohort::jsonb->>0='password-account-minute' then representative_facts end,
            case when preferred_password is not null then
            (select (preferred).facts from unnest(preferred_password)
                choice(rank int,seen timestamptz,finding_id bigint,preferred public.problem_queue_password443)) end) as password_facts,
        password_aliases,
        occurrence_count,first_seen_utc,last_seen_utc,queue_cursor_id
    from queue_group_stats
)
