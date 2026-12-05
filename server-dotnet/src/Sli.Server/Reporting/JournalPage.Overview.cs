using Sli.Server.Access;
using Sli.Server.Ad;
using Sli.Server.Problems;
using Sli.Server.Reporting.V2;
using static Sli.Server.Reporting.ReportJson;

namespace Sli.Server.Reporting;

internal sealed record JournalOverview(AccessDecision Access, bool ShowAttempts)
{
    internal IConfiguration? Configuration { get; init; }
}

internal static partial class JournalPage
{
    private static string LogonAttempt(string row) => $"""
        {row}.journal_category='authentication' and {row}.event_id<>4672 and {row}.journal_result in ('success','failure')
        """;

    private static async Task<(string Sql, string Visible)> OverviewSqlAsync(IReportSession db, ReportQuery sql, JournalOverview overview,
        bool identity, DateTimeOffset start, DateTimeOffset end, string from, string to, CancellationToken ct, string? result,
        string where, bool hourlySummaries, bool coldFacts, bool indexedChanges, string problemIds, string witnessRows, string witnessProjection, string[] sources,
        Func<string, string> scopedSource)
    {
        long[]? problemDomains;
        try { problemDomains = new ProblemAccess(overview.Access).Scope("security.queue").Domains(); }
        catch (ProblemException) { problemDomains = []; }

        var origins = await db.QueryAsync("""
            select id as server_id,domain_id,role from servers
            """, [], ct);
        var changeDomains = origins.Where(row => row.Text("role") == "domain_controller").Select(row => row.Number("domain_id")).Distinct()
            .Where(domain => AdReportEndpoints.Allowed(overview.Access, "security", domain)).ToArray();
        var visibleServers = !identity || problemDomains is { Length: 0 } ? [] : origins
            .Where(row => EventsJournalReader.CanReadExact(overview.Access, row.Number("domain_id"), row.Number("server_id"), "Security"))
            .Select(row => row.Number("server_id")).ToArray();
        var ownAuditGpos = changeDomains.Select(domain => (Domain: domain, Id: AdSecurity.OwnAuditGpo(overview.Configuration, domain)))
            .Where(gpo => gpo.Id.HasValue).ToArray();
        string ownGpo = ownAuditGpos.Length == 0 ? "true" : $"""
            not exists (select 1 from unnest({sql.Parameter(ownAuditGpos.Select(gpo => gpo.Domain).ToArray())}::bigint[],
                                           {sql.Parameter(ownAuditGpos.Select(gpo => gpo.Id!.Value.ToString()).ToArray())}::text[]) own(domain_id, id)
                        where own.domain_id=event.domain_id and own.id=lower(btrim(event.target,chr(123)||chr(125))))
            """;
        string interval = end - start <= TimeSpan.FromHours(48) ? "hour" : "day";
        string intervalStart = $"date_trunc('{interval}',{from}::timestamptz,'UTC')";
        string outcomeFilter = result is null ? "" : $"and journal_result={result}";
        string logonKinds = sql.Parameter(Views["authentication"].Where(code => code != 4672).ToArray());
        string changeKinds = sql.Parameter(AdSecurity.ChangeEventIds());
        string changeScope = sql.Parameter(changeDomains);
        string visibleServerScope = sql.Parameter(visibleServers);
        string outcome = JournalOutcome("event.channel", "event.provider_name", "event.event_id", "event.outcome");
        string changes = $"""
            event.domain_id=any({changeScope}) and event.event_id=any({changeKinds})
            and server.role='domain_controller'
            and event.channel='Security' and event.provider_name='Microsoft-Windows-Security-Auditing'
            and (event.event_id<>4719 or public.sli_audit_apply421(event.id,event.time_created_utc) is null)
            and (event.event_id not in ({string.Join(',', AdSecurity.DirectoryChangeEventIds)}) or ({ownGpo}))
            """;
        string ChangeFilter(string row) => $"""
            {row}.domain_id=any({changeScope}) and {row}.event_kind=any({changeKinds})
            and {row}.method->>'$channel'='Security' and {row}.method->>'$provider'='Microsoft-Windows-Security-Auditing'
            {(indexedChanges ? $"and public.journal_domain_change_kind550({row}.event_kind)" : "")}
            and
            """;
        string ChangeSource(string part)
        {
            if (indexedChanges && part.Contains("from event_hot h where ", StringComparison.Ordinal))
                return part.Replace("from event_hot h where ", $"""
                    from public.journal_domain_changes550 change
                    cross join lateral (
                        select h.* from public.event_hot h
                        where h.time_created_utc=change.time_created_utc and h.event_id=change.event_id
                          and h.time_created_utc>={from} and h.time_created_utc<{to}
                        offset 0
                    ) h
                    where change.domain_id=any({changeScope}) and change.time_created_utc>={from} and change.time_created_utc<{to} and
                    """ + " ", StringComparison.Ordinal);
            return part.Replace(" h where ", " h where " + ChangeFilter("h") + " ", StringComparison.Ordinal)
                .Replace(" d where ", " d where " + ChangeFilter("d") + " ", StringComparison.Ordinal);
        }
        string changeSources = string.Join("\nunion all\n", sources
            .Where(part => !part.Contains("from public.failed_logon_counts", StringComparison.Ordinal))
            .Select(part => "(" + ChangeSource(part) + ")"));
        string changeTotal = changeDomains.Length == 0 ? "journal_change_total as (select 0::bigint as count)" : $"""
            journal_change_inputs as not materialized ({changeSources}),
            journal_change_total as (
                select coalesce(sum(event.event_count),0)::bigint as count
                {scopedSource("journal_change_inputs")}
                {where}{(where.Length == 0 ? " where " : " and ")} ({changes})
                {(result is null ? "" : $"and ({outcome})={result}")}
            )
            """;
        string problemEvidence = visibleServers.Length == 0 ? "false" : $"""
            event.server_id=any({visibleServerScope})
            and event.event_id=any({logonKinds}) and event.first_seen_utc>={from}
            and event.channel='Security' and event.provider_name='Microsoft-Windows-Security-Auditing'
            and ({outcome}) in ('success','failure')
            and case when event.id is null then (event.fields->>'failed_logon_finding_id')::bigint=any({problemIds})
              else exists (
                select 1 from finding_event_copies337 copy
                where copy.event_id=event.id and copy.time_created_utc=event.time_created_utc
                  and copy.event_kind=any({logonKinds}) and copy.finding_id=any({problemIds})
                limit 1
            ) end
            """;
        string visible = $"not (({changes}) is true) and not (({problemEvidence}) is true)";
        string summaryWhere = where.Replace("event.method#>>'{$origin,plugin_id}'='sli.workstations'",
            "event.workstation", StringComparison.Ordinal);
        string warmHour = coldFacts ? """
            and not exists (
                select 1 from public.event_cold_facts cold
                where cold.time_created_utc>=bucket.hour
                  and cold.time_created_utc<bucket.hour+interval '1 hour'
                limit 1
            )
            """ : "";
        string hours = hourlySummaries ? $"""
            journal_hours as materialized (
                select bucket.hour,greatest(bucket.hour,{from}::timestamptz) as first_at,
                       least(bucket.hour+interval '1 hour',{to}::timestamptz) as end_at,
                       ready.hour is not null {warmHour} as ready
                from generate_series(date_trunc('hour',{from}::timestamptz,'UTC'),
                     {to}::timestamptz-interval '1 microsecond',interval '1 hour','UTC') bucket(hour)
                left join public.journal_hourly_ready550 ready on ready.hour=bucket.hour
                    and bucket.hour>={from} and bucket.hour+interval '1 hour'<={to}
                    and bucket.hour<date_trunc('hour',statement_timestamp(),'UTC')
            ),
            journal_hour_outcomes as (
                select h.hour,live.journal_result,live.event_count
                from journal_hours h
                cross join lateral (
                    select journal_result,sum(event_count) as event_count from journal_scope
                    where not h.ready and time_created_utc>=h.first_at and time_created_utc<h.end_at
                      and event_id=any({logonKinds}) and {NativeSecurity}
                      and journal_result in ('success','failure') and first_seen_utc>={from}
                    group by journal_result
                ) live
                union all
                select h.hour,event.outcome,event.attempts
                from journal_hours h
                join public.journal_hourly_outcomes550 event using(hour)
                join servers server on server.id=event.server_id and server.domain_id=event.domain_id
                cross join lateral (select 'Security'::text as value) channel
                {summaryWhere}{(summaryWhere.Length == 0 ? "where" : " and")} h.ready
            ),
            """ : "";
        string histogramSource = hourlySummaries ? "select hour as time_created_utc,journal_result,event_count from journal_hour_outcomes"
            : $"""
                select time_created_utc,journal_result,event_count from journal_scope
                where event_id=any({logonKinds}) and {NativeSecurity} and journal_result in ('success','failure')
                  and first_seen_utc>={from}
                """;
        string problemScope = problemDomains is null ? "null" : sql.Parameter(problemDomains);
        string openFindings = $"""
            left join lateral (
                select state,expires_at from semantic_suppressions
                where finding_id=findings.id and kind='risk_acceptance' order by id desc limit 1
            ) risk on true
            where ({ProblemRepository.EffectiveStatus}) in ('new','confirmed','repeated','active','review')
              and {EventsJournalReader.ProblemLinkVisibility(problemScope)}
            """;
        string linked = visibleServers.Length == 0 ? "false" : $"""
            {LogonAttempt("candidate")}
              and candidate.channel='Security' and candidate.provider_name='Microsoft-Windows-Security-Auditing'
              and candidate.first_seen_utc>={from} and candidate.server_id=any({visibleServerScope})
            """;
        return ($"""
            , {changeTotal},
            journal_open_findings as materialized (
                select findings.id,findings.rule_code,findings.title,findings.severity,findings.actor,findings.target,
                    case findings.severity when 'critical' then 0 when 'high' then 1 when 'medium' then 2 else 3 end as priority
                from findings_active findings
                {openFindings}
                and {(visibleServers.Length == 0 ? "false" : "true")}
            ),
            journal_exact_copies as not materialized (
                select copy.*
                from journal_open_findings finding
                join finding_event_copies337 copy on copy.finding_id=finding.id
                where copy.time_created_utc>={from} and copy.time_created_utc<{to}
                  and copy.event_kind=any({logonKinds})
            ),
            journal_problem_inputs as not materialized ({witnessRows}),
            journal_problem_candidates as not materialized (
                select * from ({witnessProjection}) candidate where {linked} {outcomeFilter}
            ),
            journal_problem_attempts as materialized (
                select distinct on (candidate.time_created_utc,coalesce(candidate.id,0),candidate.summary_key)
                    coalesce(candidate.id,0) as row_id,candidate.time_created_utc,candidate.summary_key,
                    finding.id as finding_id,candidate.event_count,candidate.first_seen_utc,candidate.last_seen_utc,
                    candidate.address_inputs
                    {(overview.ShowAttempts ? ",candidate.event_id,candidate.journal_result,candidate.journal_account,candidate.journal_computer" : "")}
                from journal_problem_candidates candidate join journal_open_findings finding on finding.id=candidate.finding_id
                order by candidate.time_created_utc,coalesce(candidate.id,0),candidate.summary_key,finding.priority,finding.id desc
            ),
            journal_problem_totals as (
                select finding_id,sum(event_count)::bigint as attempts,
                       min(first_seen_utc) as first_at,max(last_seen_utc) as last_at
                from journal_problem_attempts group by finding_id
            ),
            journal_problem_addresses as (
                -- Normalize each distinct address tuple once per problem.
                select finding_id,count(distinct {OverviewAddress}) as addresses
                from (select distinct finding_id,address_inputs from journal_problem_attempts) inputs
                group by finding_id
            ),
            journal_problem_rows as (
                select totals.*,addresses.addresses,
                    encode(sha256(convert_to('journal-problem:'||totals.finding_id::text,'UTF8')),'hex') as summary_key
                from journal_problem_totals totals join journal_problem_addresses addresses using(finding_id)
            ),
            {hours}
            journal_histogram as materialized (
                select date_trunc('{interval}',time_created_utc,'UTC') as at,
                    sum(event_count) filter (where journal_result='success')::bigint as success,
                    sum(event_count) filter (where journal_result='failure')::bigint as failure
                from ({histogramSource}) outcomes
                group by 1
            ),
            journal_overview_meta as (
                select (select count from journal_change_total) as journal_change_count,
                    (select jsonb_build_object('interval','{interval}','buckets',jsonb_agg(jsonb_build_object(
                            'at',bucket.at,'success',coalesce(histogram.success,0),'failure',coalesce(histogram.failure,0)) order by bucket.at))
                     from generate_series({intervalStart},{to}::timestamptz-interval '1 microsecond',interval '1 {interval}','UTC') bucket(at)
                     left join journal_histogram histogram using(at)
                     having count(histogram.at)>0) as histogram
            )
            """, visible);
    }

    private static readonly string OverviewAddress = AddressValue("address_inputs[1]", "address_inputs[2]", "address_inputs[3]", "address_inputs[4]");

    private static string OverviewPageSql(string after, string limit, string memberLookup) => $"""
        , event_page as materialized (
            select event.* from visible event {after}
            order by time_created_utc desc,coalesce(id,0) desc,summary_key desc limit {limit}
        ), timeline as (
            select time_created_utc,id,summary_key,false as problem from event_page
            union all
            select time_created_utc,null::bigint,summary_key,true from journal_overview_problems
        ), page_keys as materialized (
            select event.* from timeline event {after}
            order by time_created_utc desc,coalesce(id,0) desc,summary_key desc limit {limit}
        ), page as (
            select event_page.* from page_keys key join event_page on (event_page.time_created_utc,coalesce(event_page.id,0),event_page.summary_key)
                =(key.time_created_utc,coalesce(key.id,0),key.summary_key)
            where not key.problem
        )
        {memberLookup}
        """;

    private static string OverviewMetadataSql(string after, string limit, bool showAttempts)
    {
        string attempts = showAttempts ? $"""
            , 'attempts', (select coalesce(jsonb_agg(to_jsonb(preview) order by preview.time_created_utc desc,preview.id desc),'[]'::jsonb)
                from (select row_id as id,event_id,time_created_utc,journal_result,
                             journal_account,{OverviewAddress} as journal_address,journal_computer
                      from (select * from journal_problem_attempts
                            where finding_id=p.finding_id and row_id>0
                            order by time_created_utc desc,row_id desc limit 2) latest) preview)
            """ : "";
        return $"""
            select journal_overview_meta.*, array(select id from journal_open_findings) as problem_ids, (
                select coalesce(jsonb_agg(jsonb_build_object(
                    'time_created_utc',p.time_created_utc,'first_seen_utc',p.first_at,'last_seen_utc',p.time_created_utc,
                    'event_count',p.attempts,'summary_key',p.summary_key,'day',(p.time_created_utc at time zone 'UTC')::date,
                    'journal_problem',jsonb_build_object('id',p.finding_id,'severity',f.severity,'address_count',p.addresses,
                        'finding',jsonb_build_object('rule_code',f.rule_code,'title',f.title,'actor',f.actor,'target',f.target){attempts})
                    ) order by p.time_created_utc desc,p.summary_key desc),'[]'::jsonb)
                from (
                    select * from (select p.*,p.last_at as time_created_utc,null::bigint as id from journal_problem_rows p) event
                    {after}
                    order by event.time_created_utc desc,event.summary_key desc limit {limit}
                ) p join journal_open_findings f on f.id=p.finding_id
            ) as problem_items from journal_overview_meta
            """;
    }

    private static string OverviewResultSql(bool includeMembers) => $"""
        select meta.*, (select coalesce(jsonb_agg(items.payload order by items.time_created_utc desc,items.row_id desc,items.summary_key desc),'[]'::jsonb)
        from (
            select page.time_created_utc,coalesce(page.id,0) as row_id,page.summary_key,to_jsonb(page)
                {(includeMembers ? "||jsonb_build_object('_journal_members',page_members.members)" : "")} as payload
            from page {(includeMembers ? "left join page_members on page_members.anchor_id=page.id" : "")}
            union all
            select problem.time_created_utc,0,problem.summary_key,problem.payload
            from page_keys key join journal_overview_problems problem using(summary_key) where key.problem
        ) items) as items from meta
        """;
}
