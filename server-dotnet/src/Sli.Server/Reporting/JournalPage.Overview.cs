using System.Globalization;
using System.Text.Json.Nodes;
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
    private static IEnumerable<(DateTimeOffset From, DateTimeOffset To)> OverviewColdRanges(
        JsonArray days, DateTimeOffset start, DateTimeOffset end)
    {
        DateTimeOffset? firstDay = null;
        DateTimeOffset nextDay = default;
        foreach (var value in days)
        {
            var day = DateTimeOffset.Parse(value!.GetValue<string>(), CultureInfo.InvariantCulture).ToUniversalTime();
            if (firstDay is { } first && day != nextDay)
            {
                yield return (first < start ? start : first, nextDay);
                firstDay = null;
            }
            firstDay ??= day;
            nextDay = day.AddDays(1);
        }
        if (firstDay is { } last)
            yield return (last < start ? start : last, nextDay > end ? end : nextDay);
    }

    private static async Task<(string Sql, string Visible)> OverviewSqlAsync(IReportSession db, ReportQuery sql, JournalOverview overview,
        bool identity, DateTimeOffset start, DateTimeOffset end, string from, string to, CancellationToken ct, string? result,
        string where, bool indexedChanges,
        string problemIds, string witnessRows, string witnessProjection, string[] sources,
        Func<string, string> scopedSource, bool coverHotLogons, string scope, string? domain, string? archivedDomains,
        string boundary)
    {
        long[]? problemDomains;
        try { problemDomains = new ProblemAccess(overview.Access).Scope("security.queue").Domains(); }
        catch (ProblemException) { problemDomains = []; }

        var origins = await db.QueryAsync("""
            select id as server_id,domain_id,role from servers
            """, [], ct);
        var changeOrigins = origins.Where(row => row.Text("role") == "domain_controller"
            && AdReportEndpoints.Allowed(overview.Access, "security", row.Number("domain_id"))
            && SecurityChainScope.CanRead(overview.Access, row.Number("domain_id"), row.Number("server_id"), "Security")).ToArray();
        var changeDomains = changeOrigins.Select(row => row.Number("domain_id")).Distinct().ToArray();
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
        string changeServers = sql.Parameter(changeOrigins.Select(row => row.Number("server_id")).Distinct().ToArray());
        string visibleServerScope = sql.Parameter(visibleServers);
        string outcome = JournalOutcome("event.channel", "event.provider_name", "event.event_id", "event.outcome");
        string changes = $"""
            event.domain_id=any({changeScope}) and event.server_id=any({changeServers}) and event.event_id=any({changeKinds})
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
                -- Probe the event index once, even with hundreds of open findings.
                select 1 from (
                    select copy.finding_id from finding_event_copies337 copy
                    where copy.event_id=event.id and copy.time_created_utc=event.time_created_utc
                      and copy.event_kind=any({logonKinds})
                    offset 0
                ) witness where witness.finding_id=any({problemIds})
            ) end
            """;
        string visible = $"not (({changes}) is true) and not (({problemEvidence}) is true)";
        string hotLogons = "";
        string[] chartSources = sources;
        if (coverHotLogons && result is null)
        {
            // Counted attempts and cold facts stay in journal_scope. Only
            // native hot rows are represented by the exact hourly outcomes.
            chartSources = sources.Where(part => !part.Contains("from event_hot h where ", StringComparison.Ordinal)).ToArray();
            string dailyLogons = "";
            if (chartSources.Any(part => part.Contains("from event_cold_daily d", StringComparison.Ordinal)))
            {
                // Aggregate retained days by the same grant key as the hourly
                // counters. Do not sort or join individual daily payloads.
                chartSources = chartSources.Where(part => !part.Contains("from event_cold_daily d", StringComparison.Ordinal)).ToArray();
                dailyLogons = $"""
                    union all
                    select d.day::timestamp at time zone 'UTC',d.domain_id,(d.method->>'$server_id')::bigint,
                           {JournalOutcome("d.method->>'$channel'", "d.method->>'$provider'", "d.event_kind", "d.outcome")},
                           d.method->'$origin'->>'plugin_id'='sli.workstations',sum(d.event_count)::bigint
                    from event_cold_daily d
                    where d.day>=({from} at time zone 'UTC')::date and d.day<({boundary} at time zone 'UTC')::date
                      and d.day<=(({to}-interval '1 microsecond') at time zone 'UTC')::date
                      and d.first_seen_utc>={from} and d.event_kind=any({logonKinds})
                    group by 1,2,3,4,5
                    """;
            }
            string domainFilter = domain is null ? "" : $"and event.domain_id={domain}";
            if (archivedDomains is not null)
                domainFilter = $"and (event.domain_id={domain} or (server.role='workstation' and event.workstation and event.domain_id=any({archivedDomains})))";
            string tail = TailRows($"""
                select date_trunc('hour',h.time_created_utc,'UTC') as hour,h.domain_id,
                       (h.method->>'$server_id')::bigint as server_id,
                       {StoredOutcome} as outcome, h.method->'$origin'->>'plugin_id'='sli.workstations' as workstation
                from event_hot h where h.time_created_utc>={boundary} and h.time_created_utc>={from}
                  and h.time_created_utc<{to} and h.event_kind=any({logonKinds})
                """);
            hotLogons = $"""
                union all
                select event.hour,event.outcome,event.attempts
                from (
                    with {HourRanges(from, to, $"and slot.hour>={boundary}")}
                    exact_tail as ({tail})
                    select hour,domain_id,server_id,outcome,workstation,count(*) as attempts
                    from exact_tail group by 1,2,3,4,5
                    union all
                    select hour,domain_id,server_id,result,workstation,events
                    from public.journal_codes629 join journal_hours using(hour,bucket)
                    where native and event_kind=any({logonKinds})
                    {dailyLogons}
                ) event
                join servers server on server.id=event.server_id and server.domain_id=event.domain_id
                cross join lateral (select 'Security'::text as value) channel
                {scope}{(scope.Length == 0 ? " where " : " and ")} event.outcome in ('success','failure') {domainFilter}
                """;
        }
        else if (coverHotLogons)
        {
            string domainScope = domain is null
                ? $"=any({sql.Parameter(origins.Select(row => row.Number("domain_id")).Distinct().ToArray())})"
                : $"={domain}";
            string otherLogonCodes = sql.Parameter(Views["authentication"].Where(code => code is not 4624 and not 4625 and not 4672).ToArray());
            const string Hot = "from event_hot h where ";
            chartSources = sources.SelectMany(part =>
            {
                if (!part.Contains(Hot, StringComparison.Ordinal)) return (string[])[part];
                string rest = part.Replace(Hot, $"{Hot}h.domain_id{domainScope} and h.event_kind=any({otherLogonCodes}) and ",
                    StringComparison.Ordinal);
                return archivedDomains is null ? [rest] : [rest, part.Replace(Hot,
                    $"{Hot}h.domain_id=any({archivedDomains}) and h.event_kind=any({logonKinds}) and ",
                    StringComparison.Ordinal)];
            }).ToArray();
            // Both native event kinds have a fixed outcome. Aggregate by the
            // complete grant key before joining servers and sorting buckets.
            // Keep counted attempts and archived workstation rows in journal_scope.
            hotLogons = $"""
                union all
                select event.time_created_utc,event.journal_result,event.event_count
                from (
                    select date_bin(interval '1 {interval}',h.time_created_utc,timestamptz 'epoch') as time_created_utc,
                           h.domain_id,h.ad_user_logon_recorder435 as server_id,count(*) as event_count,'success'::text as journal_result
                    from event_hot h where h.ad_user_logon_recorder435 is not null
                      and h.domain_id{domainScope}
                      and h.time_created_utc>={boundary} and h.time_created_utc>={from} and h.time_created_utc<{to}
                    group by 1,2,3
                    union all
                    select date_bin(interval '1 {interval}',h.time_created_utc,timestamptz 'epoch'),
                           h.domain_id,(h.method->>'$server_id')::bigint,count(*),'failure'::text
                    from event_hot h where h.event_kind=4625 and h.domain_id{domainScope}
                      and h.method->>'$channel'='Security' and h.method->>'$provider'='Microsoft-Windows-Security-Auditing'
                      and h.time_created_utc>={boundary} and h.time_created_utc>={from} and h.time_created_utc<{to}
                    group by 1,2,3
                ) event
                join servers server on server.id=event.server_id and server.domain_id=event.domain_id
                cross join lateral (select 'Security'::text as value) channel
                {scope}
                """;
        }
        string histogramSources = chartSources.Length == 0 ? $"select * from ({sources[0]}) empty where false" : string.Join("\nunion all\n", chartSources.Select(part => $"({part})"));
        string problemScope = problemDomains is null ? "null" : sql.Parameter(problemDomains);
        string openFindings = $"""
            left join lateral (
                select state,expires_at from semantic_suppressions
                where finding_id=findings.id and kind='risk_acceptance' order by id desc limit 1
            ) risk on true
            where ({ProblemRepository.EffectiveStatus}) in ('new','confirmed','repeated','active','review')
              and {EventsJournalReader.ProblemLinkVisibility(problemScope)}
            """;
        // Use the histogram's native logon set for both exact and counted witnesses.
        string linked = visibleServers.Length == 0 ? "false" : $"""
            candidate.event_id=any({logonKinds}) and candidate.journal_result in ('success','failure')
              and candidate.channel='Security' and candidate.provider_name='Microsoft-Windows-Security-Auditing'
              and candidate.first_seen_utc>={from} and candidate.server_id=any({visibleServerScope})
            """;
        return ($"""
            with short_events as not materialized ({histogramSources}),
            journal_scope as not materialized (
                select event.time_created_utc,event.event_id,event.channel,event.provider_name,event.event_count,
                       event.first_seen_utc,{outcome} as journal_result
                {scopedSource("short_events")}
                {where}
            ),
            {changeTotal},
            journal_open_findings as materialized (
                select findings.id,findings.rule_code,findings.title,findings.severity,findings.actor,findings.target,
                    case findings.severity when 'critical' then 0 when 'high' then 1 when 'medium' then 2 else 3 end as priority
                -- Check publication and domain visibility only for potential open findings.
                -- An expired acceptance can reopen even a stored closed row.
                from (
                    select id from findings_active where status in ('new','confirmed','repeated','active','review')
                    union
                    select finding_id from semantic_suppressions
                    where kind='risk_acceptance' and state='active' and expires_at<=statement_timestamp()
                ) candidates
                cross join lateral (
                    select id,rule_code,title,severity,actor,target,status,repeat_count
                    from findings_active where id=candidates.id offset 0
                ) findings
                {openFindings}
                and {(visibleServers.Length == 0 ? "false" : "true")}
            ),
            journal_exact_copies as not materialized (
                select copy.*,finding.priority
                from journal_open_findings finding
                join finding_event_copies337 copy on copy.finding_id=finding.id
                where copy.time_created_utc>={from} and copy.time_created_utc<{to}
                  and copy.event_kind=any({logonKinds})
            ),
            journal_problem_inputs as not materialized ({witnessRows}),
            journal_problem_candidates as not materialized (
                select * from ({witnessProjection}) candidate where {linked} {outcomeFilter}
            ),
            journal_problem_attempts as {(overview.ShowAttempts ? "materialized " : "")}(
                select distinct on (candidate.time_created_utc,coalesce(candidate.id,0),candidate.summary_key)
                    coalesce(candidate.id,0) as row_id,candidate.time_created_utc,candidate.summary_key,
                    candidate.finding_id,candidate.event_count,candidate.first_seen_utc,candidate.last_seen_utc,
                    candidate.address_inputs
                    {(overview.ShowAttempts ? ",candidate.event_id,candidate.journal_result,candidate.journal_account,candidate.journal_computer" : "")}
                from journal_problem_candidates candidate
                order by candidate.time_created_utc,coalesce(candidate.id,0),candidate.summary_key,candidate.priority,candidate.finding_id desc
            ),
            journal_problem_addresses as (
                select finding_id,address_inputs,sum(event_count) as attempts,
                       min(first_seen_utc) as first_at,max(last_seen_utc) as last_at
                from journal_problem_attempts group by finding_id,address_inputs
            ),
            journal_problem_rows as (
                select finding_id,sum(attempts)::bigint as attempts,min(first_at) as first_at,max(last_at) as last_at,
                    count(distinct {OverviewAddress}) as addresses,
                    encode(sha256(convert_to('journal-problem:'||finding_id::text,'UTF8')),'hex') as summary_key
                from journal_problem_addresses group by finding_id
            ),
            -- A ready hour can have newly committed events awaiting refresh.
            journal_histogram as materialized (
                select date_trunc('{interval}',time_created_utc,'UTC') as at,
                    sum(event_count) filter (where journal_result='success')::bigint as success,
                    sum(event_count) filter (where journal_result='failure')::bigint as failure
                from (
                    select time_created_utc,journal_result,event_count from journal_scope
                    where event_id=any({logonKinds}) and {NativeSecurity} and journal_result in ('success','failure')
                      and first_seen_utc>={from}
                    {hotLogons}
                ) outcomes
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

    private const string OverviewFloor = """
        (step.floor_row is null or (event.time_created_utc,coalesce(event.id,0),event.summary_key)>=
            ((step.floor_row->>'time_created_utc')::timestamptz,coalesce((step.floor_row->>'id')::bigint,0),step.floor_row->>'summary_key'))
        """;

    // Pairing changes the number of visible rows. Reuse the ordered source rows
    // while choosing the prefix and then trim any groups crossing its cursor.
    private static string OverviewPagingSql(string inputs, string page, string take) => $"""
        {inputs},
        journal_overview_steps(fetch_count, floor_row, cursor_row, items, done) as (
            select {take}::integer, null::jsonb, null::jsonb, '[]'::jsonb, false
            union all
            -- Allow for a sparser tail behind the initial ungrouped items.
            -- Grow at least twice, or take 1.5 times the observed estimate.
            select case when page.refill then
                       least(2147483647, greatest(2::bigint*step.fetch_count,
                           (step.fetch_count::bigint*{take}*3+2*page.item_count-1)/nullif(2*page.item_count,0)))::integer
                       else step.fetch_count end,
                   case when page.trim then page.anchor else step.floor_row end,
                   case when page.item_count>={take} then page.anchor else step.cursor_row end,
                   page.items,
                   not (page.trim or page.refill)
            from journal_overview_steps step
            cross join lateral ({page}) page
            where not step.done
        )
        select items,cursor_row from journal_overview_steps where done
        """;

    private static string OverviewPageSql(string after, string limit, string memberLookup) => $"""
        , event_page as materialized (
            select event.* from visible event {after}
            order by time_created_utc desc,coalesce(id,0) desc,summary_key desc limit {limit}
        ), timeline as (
            select time_created_utc,id,summary_key,false as problem from event_page
            union all
            -- Older problems cannot fill gaps left by pairs and repeats while
            -- the next unread event might still precede them in the timeline.
            select p.time_created_utc,null::bigint,p.summary_key,true from journal_overview_problems p
            where (select count(*) from journal_overview_window)<step.fetch_count
               or (p.time_created_utc,0::bigint,p.summary_key)>=(
                   select time_created_utc,coalesce(id,0),summary_key from journal_overview_window
                   order by time_created_utc,coalesce(id,0),summary_key limit 1)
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

    private static string OverviewMetadataSql(string after, string limit, bool showAttempts, bool batchPage, bool deferOverview)
    {
        // The single metadata row applies transaction-local settings for the
        // next page plan without issuing separate SET commands per request.
        string batchSettings = batchPage
            ? "set_config('enable_nestloop','off',true) as enable_nestloop, set_config('work_mem','16MB',true) as work_mem,"
            : "";
        string attempts = showAttempts ? $"""
            , 'attempts', (select coalesce(jsonb_agg(to_jsonb(preview) order by preview.time_created_utc desc,preview.id desc),'[]'::jsonb)
                from (select row_id as id,event_id,time_created_utc,journal_result,
                             journal_account,{OverviewAddress} as journal_address,journal_computer
                      from (select * from journal_problem_attempts
                            where finding_id=p.finding_id and row_id>0
                            order by time_created_utc desc,row_id desc limit 2) latest) preview)
            """ : "";
        return $"""
            select set_config('join_collapse_limit','1',true) as join_collapse_limit,
                {batchSettings}
                {(deferOverview ? "" : "journal_overview_meta.*,")} array(select id from journal_open_findings) as problem_ids, (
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
            ) as problem_items {(deferOverview ? "" : "from journal_overview_meta")}
            """;
    }

    private static string OverviewResultSql(bool includeMembers, string take) => $"""
        select meta.*,progress.*,case when progress.trim or progress.refill then null else (select coalesce(jsonb_agg(items.payload order by items.time_created_utc desc,items.row_id desc,items.summary_key desc),'[]'::jsonb)
        from (
            select page.time_created_utc,coalesce(page.id,0) as row_id,page.summary_key,to_jsonb(page)
                {(includeMembers ? "||jsonb_build_object('_journal_members',page_members.members)" : "")} as payload
            from page {(includeMembers ? "left join page_members on page_members.anchor_id=page.id and page_members.anchor_time=page.time_created_utc" : "")}
            union all
            select problem.time_created_utc,0,problem.summary_key,problem.payload
            from page_keys key join journal_overview_problems problem using(summary_key) where key.problem
        ) items) end as items
        from meta
        cross join lateral (
            select meta.item_count>={take} and meta.crosses_page as trim,
                   meta.item_count<{take} and step.cursor_row is null and meta.fetched=step.fetch_count
                       and step.fetch_count<2147483647 as refill
        ) progress
        """;
}
