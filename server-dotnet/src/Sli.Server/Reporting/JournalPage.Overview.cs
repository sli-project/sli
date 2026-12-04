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

    private static async Task<string> OverviewSqlAsync(IReportSession db, ReportQuery sql, JournalOverview overview,
        bool identity, DateTimeOffset start, DateTimeOffset end, string from, string to, CancellationToken ct, string? result,
        string where, bool hourlySummaries, string witnessRows, string witnessProjection)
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
                        where own.domain_id=candidate.domain_id and own.id=lower(btrim(candidate.target,chr(123)||chr(125))))
            """;
        string interval = end - start <= TimeSpan.FromHours(48) ? "hour" : "day";
        string intervalStart = $"date_trunc('{interval}',{from}::timestamptz,'UTC')";
        string outcomeFilter = result is null ? "" : $"and journal_result={result}";
        string logonKinds = sql.Parameter(Views["authentication"].Where(code => code != 4672).ToArray());
        string summaryWhere = where.Replace("event.method#>>'{$origin,plugin_id}'='sli.workstations'",
            "event.workstation", StringComparison.Ordinal);
        string hours = hourlySummaries ? $"""
            journal_hours as materialized (
                select bucket.hour,greatest(bucket.hour,{from}::timestamptz) as first_at,
                       least(bucket.hour+interval '1 hour',{to}::timestamptz) as end_at,
                       ready.hour is not null and not exists (
                           select 1 from public.event_cold_facts cold
                           where cold.time_created_utc>=bucket.hour
                             and cold.time_created_utc<bucket.hour+interval '1 hour'
                           limit 1
                       ) as ready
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
              and candidate.first_seen_utc>={from} and candidate.server_id=any({sql.Parameter(visibleServers)})
            """;
        return $"""
            , journal_changes as materialized (
                select change.*
                from unnest({sql.Parameter(changeDomains)}::bigint[]) allowed(domain_id)
                cross join lateral (
                    select time_created_utc,coalesce(id,0) as row_id,summary_key,event_count
                    from journal_scope candidate
                    where candidate.domain_id=allowed.domain_id and event_id=any({sql.Parameter(AdSecurity.ChangeEventIds())})
                      and journal_server_role='domain_controller' and {NativeSecurity}
                      {outcomeFilter}
                      and (event_id<>4719 or public.sli_audit_apply421(id,time_created_utc) is null)
                      and (event_id not in ({string.Join(',', AdSecurity.DirectoryChangeEventIds)}) or ({ownGpo}))
                    offset 0
                ) change
            ),
            journal_open_findings as materialized (
                select findings.id,findings.rule_code,findings.title,findings.severity,findings.actor,findings.target,
                    case findings.severity when 'critical' then 0 when 'high' then 1 when 'medium' then 2 else 3 end as priority
                from findings_active findings
                {openFindings}
                and {(visibleServers.Length == 0 ? "false" : "true")}
            ),
            journal_exact_links as materialized (
                select distinct copy.event_id,copy.time_created_utc,copy.finding_id
                from journal_open_findings finding
                join finding_event_copies337 copy on copy.finding_id=finding.id
                where copy.time_created_utc>={from} and copy.time_created_utc<{to}
                  and copy.event_kind=any({logonKinds})
            ),
            journal_exact_keys as materialized (
                select distinct event_id,time_created_utc from journal_exact_links
            ),
            journal_problem_inputs as not materialized ({witnessRows}),
            journal_problem_candidates as materialized (
                select * from ({witnessProjection}) candidate where {linked} {outcomeFilter}
            ),
            journal_link_sources as (
                select id,time_created_utc,summary_key,event_count,first_seen_utc,last_seen_utc,journal_address,
                    case when id is null then (journal_failed_logon_finding#>>array[]::text[])::bigint end as stored_finding
                from journal_problem_candidates
            ),
            journal_links as materialized (
                select candidate.*,copy.finding_id
                from journal_link_sources candidate
                join journal_exact_links copy on (copy.event_id,copy.time_created_utc)=(candidate.id,candidate.time_created_utc)
                union all
                select candidate.*,candidate.stored_finding from journal_link_sources candidate where candidate.stored_finding is not null
            ),
            journal_problem_attempts as materialized (
                select distinct on (candidate.time_created_utc,coalesce(candidate.id,0),candidate.summary_key)
                    coalesce(candidate.id,0) as row_id,candidate.time_created_utc,candidate.summary_key,
                    finding.id as finding_id,candidate.event_count,candidate.first_seen_utc,candidate.last_seen_utc,
                    candidate.journal_address
                from journal_links candidate join journal_open_findings finding on finding.id=candidate.finding_id
                order by candidate.time_created_utc,coalesce(candidate.id,0),candidate.summary_key,finding.priority,finding.id desc
            ),
            journal_problem_rows as materialized (
                select finding_id,sum(event_count)::bigint as attempts,count(distinct journal_address) as addresses,
                    min(first_seen_utc) as first_at,max(last_seen_utc) as last_at,
                    encode(sha256(convert_to('journal-problem:'||finding_id::text,'UTF8')),'hex') as summary_key
                from journal_problem_attempts group by finding_id
            ),
            journal_overview_events as materialized (
                -- These keys are non-null in every journal source. A single
                -- membership set avoids rescanning exclusions for each row.
                select * from candidates candidate
                where (candidate.time_created_utc,coalesce(candidate.id,0),candidate.summary_key) not in (
                    select time_created_utc,row_id,summary_key from journal_problem_attempts
                    union all
                    select time_created_utc,row_id,summary_key from journal_changes
                )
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
                select (select coalesce(sum(event_count),0)::bigint from journal_changes) as journal_change_count,
                    (select jsonb_build_object('interval','{interval}','buckets',jsonb_agg(jsonb_build_object(
                            'at',bucket.at,'success',coalesce(histogram.success,0),'failure',coalesce(histogram.failure,0)) order by bucket.at))
                     from generate_series({intervalStart},{to}::timestamptz-interval '1 microsecond',interval '1 {interval}','UTC') bucket(at)
                     left join journal_histogram histogram using(at)
                     having count(histogram.at)>0) as histogram
            )
            """;
    }

    private static string OverviewPageSql(string after, string limit, string memberLookup) => $"""
        , event_page as materialized (
            select event.* from visible event {after}
            order by time_created_utc desc,coalesce(id,0) desc,summary_key desc limit {limit}
        ), timeline as (
            select time_created_utc,id,summary_key,false as problem from event_page
            union all
            select last_at,null::bigint,summary_key,true from journal_problem_rows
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

    private static string OverviewResultSql(bool includeMembers, bool showAttempts)
    {
        string attempts = showAttempts ? """
            , 'attempts', (select coalesce(jsonb_agg(to_jsonb(preview) order by preview.time_created_utc desc,preview.id desc),'[]'::jsonb)
                from (select candidate.id,candidate.event_id,candidate.time_created_utc,candidate.journal_result,
                             candidate.journal_account,candidate.journal_address,candidate.journal_computer
                      from journal_problem_attempts a join journal_problem_candidates candidate
                          on (candidate.time_created_utc,candidate.id)=(a.time_created_utc,a.row_id)
                      where a.finding_id=p.finding_id and a.row_id>0
                      order by a.time_created_utc desc,a.row_id desc limit 2) preview)
            """ : "";
        return $"""
            select meta.*, (select coalesce(jsonb_agg(items.payload order by items.time_created_utc desc,items.row_id desc,items.summary_key desc),'[]'::jsonb)
            from (
                select page.time_created_utc,coalesce(page.id,0) as row_id,page.summary_key,to_jsonb(page)
                    {(includeMembers ? "||jsonb_build_object('_journal_members',page_members.members)" : "")} as payload
                from page {(includeMembers ? "left join page_members on page_members.anchor_id=page.id" : "")}
                union all
                select p.last_at,0,p.summary_key,jsonb_build_object(
                    'time_created_utc',p.last_at,'first_seen_utc',p.first_at,'last_seen_utc',p.last_at,
                    'event_count',p.attempts,'summary_key',p.summary_key,'day',(p.last_at at time zone 'UTC')::date,
                    'journal_problem',jsonb_build_object('id',p.finding_id,'severity',f.severity,'address_count',p.addresses,
                        'finding',jsonb_build_object('rule_code',f.rule_code,'title',f.title,'actor',f.actor,'target',f.target){attempts}))
                from page_keys key join journal_problem_rows p using(summary_key)
                join journal_open_findings f on f.id=p.finding_id where key.problem
            ) items) as items from meta
            """;
    }
}
