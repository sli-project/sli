with queue_candidates as materialized (
    -- Source episodes and the queue reuse the same admitted candidates.
    select findings.id,findings.rule_code,findings.severity,findings.repeat_count,findings.evidence_count,
        findings.first_seen_utc,findings.last_seen_utc,findings.created_at,
        (__STATUS__) as status,(__ACCEPTED__) as risk_accepted,__ASSIGNEE__ as assignee,
        case (__STATUS__) when 'deferred' then 1 when 'active' then 2 when 'review' then 2
            when 'closed' then 3 when 'false_positive' then 3 else 4 end as queue_state,
        __ORDINARY_COHORT__ collate "C" as ordinary_cohort,findings.object_key,
        __PASSWORD_PROJECTION__ as password_projection,
        __QUEUE_WITNESSES__
    __POPULATION____COHORT__
    __WHERE__
), queue_projected_candidates as not materialized (
    select candidate.*,password_projection[1] as facts,password_projection[2] as aliases,
        __ORIGINAL_COHORT__ as original_cohort,
        case when __STORED_QUEUE_ROWS__ and rule_code='semantic.qw.password-brute-force' and queue_state in (1,2,4)
            and password_projection[1]->>'password_success' is distinct from 'true'
            then substring(password_projection[2]->>'guess_address_key' from 9) end as guess_address
    from queue_candidates candidate
), queue_account_minutes as (
    select id,jsonb_build_array('password-account-minute',encode(sha256(convert_to(
            jsonb_build_array(domain_ids[1],casefold(account collate pg_catalog.pg_unicode_fast),
                extract(epoch from date_trunc('minute',last_seen_utc,'UTC')))::text,'UTF8')),'hex'))::text collate "C"
        as cohort,queue_state,status,coalesce(assignee,'') as owner
    from queue_projected_candidates
    cross join lateral (select btrim(coalesce(facts->>'account',
        case when object_key::jsonb->>0='rule-object' then object_key::jsonb->>2 end)) as account) subject
    where cardinality(domain_ids)=1 and rule_code='semantic.qw.password-brute-force'
        and severity='medium' and facts->>'password_success' is distinct from 'true'
        and not (queue_state in (1,2,4) and coalesce(aliases ? 'guess_address_key',false))
        and last_seen_utc is not null and account not in ('','-','—')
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
    from queue_projected_candidates candidate where rule_code='semantic.qw.password-brute-force' and cardinality(domain_ids)=1
        and not (queue_state in (1,2,4) and coalesce(aliases ? 'guess_address_key',false))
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
    select findings.*, case when guess_address is not null then
            jsonb_build_array('password-guess-address',
                encode(sha256(convert_to('address:'||guess_address,'UTF8')),'hex'))::text collate "C"
        when findings.queue_state in (1,2,4) and findings.aliases ? 'guess_address_key' and findings.facts->>'cohort_key' is null
            then jsonb_build_array('finding',findings.id)::text
        else coalesce(repeated.cohort,source_group.cohort,findings.original_cohort) end as problem_cohort,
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
        __QUEUE_OCCURRENCES__ as occurrences
    from queue_projected_candidates findings
    left join queue_source_members source_group on source_group.id=findings.id
    left join queue_account_repeats repeated on repeated.id=findings.id
), queue_ranked_members as (
    select *,case severity_label when 'critical' then 1 when 'high' then 2
        when 'medium' then 3 when 'low' then 4 else 5 end as severity_rank,
        coalesce(rule_code='semantic.qw.password-brute-force' and facts->>'password_success'='true',false) as successful_brute
    from queue_group_members
), queue_guess_facts as (
    -- Aggregate address members directly from admitted candidates so the ranked queue can stay inlined.
    select guess_address,queue_state as view_key,coalesce(assignee,'') as owner,
        jsonb_build_object('version',1,'guess_address_group',true,'source',guess_address,
            'addresses',jsonb_build_array(guess_address),'address_count',1,
            'account_count',count(*),'attempts',case when count(facts->>'attempts')=count(*) then sum((facts->>'attempts')::bigint) end,
            'first',min(first_seen_utc),'last',max(last_seen_utc),'password_success',false,
            'accounts',to_jsonb((array_agg(facts->>'account' order by facts->>'account' collate "C")
                filter(where facts->>'account' is not null))[1:20])) as facts
    from queue_projected_candidates where guess_address is not null
    group by guess_address,queue_state,coalesce(assignee,'') having count(*)>1
), queue_group_stats as (
    -- The full-partition window and representative selection use the same order.
    select distinct on (problem_cohort,view_key,owner) id,problem_cohort,view_key,owner,guess_address,status,risk_accepted,assignee,severity_label,
        aliases as password_aliases,facts as representative_facts,
        __ACTIVITY_STATS__
        count(*) over cohort as member_count,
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
        __ACTIVITY_GROUP__
        case when member_count>1 and (password_cohort or source_facts is not null or guess.facts is not null) then
            (select (preferred).severity from unnest(preferred_password)
                choice(rank int,seen timestamptz,finding_id bigint,preferred public.problem_queue_password443))
            else severity_label end as severity,
        coalesce(guess.facts,source_facts,successful_facts,
            case when member_count=1 or problem_cohort::jsonb->>0='password-account-minute' then representative_facts end,
            case when preferred_password is not null then
            (select (preferred).facts from unnest(preferred_password)
                choice(rank int,seen timestamptz,finding_id bigint,preferred public.problem_queue_password443)) end) as password_facts,
        password_aliases,
        case when guess.facts is not null then member_count else occurrence_count end as occurrence_count,
        first_seen_utc,last_seen_utc,queue_cursor_id
    from queue_group_stats stats
    left join queue_guess_facts guess using(guess_address,view_key,owner)
)
