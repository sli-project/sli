using System.Globalization;
using System.Net;
using System.Text.Json.Nodes;
using Sli.Server.Access;
using Sli.Server.Agents.Ingress;
using Sli.Server.Entities;
using Sli.Server.Problems;
using Sli.Server.Reporting.V2;
using Sli.Server.Storage.EventReports;
using Sli.Server.Workstations;
using static Sli.Server.Reporting.ReportJson;

namespace Sli.Server.Reporting;

internal enum JournalPart { Full, Rows, Summary, Overview, OverviewSummary }
internal sealed record JournalFinding(long Id, string[] Origins, DateTimeOffset From, DateTimeOffset To);

internal sealed record JournalOptions(bool Collapse, long? Expand, long? Before, string View, string Result, string Pivot, long? Domain)
{
    internal long? ServerId { get; init; }
    internal string? SourceInstanceId { get; init; }
    internal string? SourcePlugin { get; init; }
    internal string? StationProgram { get; init; }
    internal string[]? StationPageChannels { get; init; }
    internal StationFailureRows? WorkstationFailures { get; init; }
    internal bool PageOnly { get; init; }
    internal bool JitDisabled { get; init; }
    internal JournalPart Part { get; init; }
    internal bool IncludePeriodMetadata { get; init; }
    internal bool SourceExport { get; init; }
    internal string? SourceIp { get; init; }
    internal string? Computer { get; init; }
    internal string FailureReason { get; init; } = "";
    internal long? EventCode { get; init; }
    internal AccessDecision? HideOpenEvidenceFor { get; init; }
    internal JournalOverview? Overview { get; init; }
    internal JournalFinding? Finding { get; init; }
}

internal static partial class JournalPage
{
    private const string ExcludeProcessCreation = """
        (h.event_kind=4688 and h.method->>'$channel'='Security'
         and h.method->>'$provider'='Microsoft-Windows-Security-Auditing') is not true
        """;
    private const string NativeSecurity = "channel='Security' and provider_name='Microsoft-Windows-Security-Auditing'";
    private const int SummaryMatchLimit = 20000;
    // The reader's scope is written against these two aliases.
    private const string RecorderJoin = """
        join servers server on server.id=event.server_id and server.domain_id=event.domain_id
        cross join lateral (select event.channel as value) channel
        """;

    // The range parameters of both sources are set by the caller.
    private sealed record SearchMatches(int LowIndex, int HighIndex, string HotFilter, string ColdFilter,
        string? WordBounds, string Retained)
    {
        private string Hot => "from event_hot h" + HotFilter;
        private string Cold => "from event_cold_facts h" + ColdFilter;

        internal string Count(int limit) =>
            $"select count(*) as matches from (select 1 {Hot} union all select 1 {Cold} limit {limit}) matched";

        // Limit physical rows before testing the word. A dense tail supplies
        // a safe cut even if more matches exist in the other source.
        internal string WordProbe(int take)
        {
            string Recent(string table, string filter, string extra = "") =>
                $"from (select * from {table} h where {WordBounds}{extra} order by h.time_created_utc desc limit {2 * take}) h{filter}";
            // A plain ORDER BY time LIMIT can walk the entire time index
            // through a quiet flood. Sort the day's hits instead.
            string Slice(string hot, string cold) => $"""
                select min(time_created_utc) as time_created_utc,count(*) as found from (
                    select time_created_utc from (
                        select h.time_created_utc {hot}
                        union all
                        select h.time_created_utc {cold}
                    ) candidates order by time_created_utc + interval '0' desc limit {take}
                ) matched
                """;
            // Only run the full slice when the sample falls short. The
            // fallback includes the sampled rows, so use its count alone.
            string tail = Slice(Recent("event_hot", HotFilter, $" and h.time_created_utc>={Retained}"),
                Recent("event_cold_facts", ColdFilter));
            return $"""
                with tail as materialized ({tail})
                select * from tail where found={take}
                union all
                select * from ({Slice(Hot, Cold)}) hits where (select found from tail)<{take}
                """;
        }

        // The time of the newest match after skipping the given number of them.
        internal string Newest(int skip) => $"""
            select time_created_utc from (
                (select h.time_created_utc {Hot} order by h.time_created_utc desc limit {skip + 1})
                union all
                (select h.time_created_utc {Cold} order by h.time_created_utc desc limit {skip + 1})
            ) matched order by time_created_utc desc offset {skip} limit 1
            """;
    }

    // An exact code of a system event (7045, 7040) must find it. Computer and service logons
    // keep their own view, so an authentication code still counts them separately.
    private static bool ShowsService(JournalOptions options) =>
        options.SourceIp is not null || options.EventCode is { } code && !Views["authentication"].Contains(code);
    private static readonly long[] GroupChanges = [4727, 4728, 4729, 4730, 4731, 4732, 4733, 4734, 4735, 4737, 4754, 4755, 4756, 4757, 4758, 4764, 4704, 4705];
    private static readonly long[] Audit = [1100, 1102, 4616, 4719, 4902, 4904, 4905, 4906, 4907, 4912];

    internal static IReadOnlyDictionary<string, long[]> Views { get; } = new Dictionary<string, long[]>
    {
        ["authentication"] = ReportQuery.EventViews["authentication"].Union([4672L]).ToArray(),
        ["accounts"] = ReportQuery.EventViews["accounts"].Except(GroupChanges).ToArray(),
        ["groups"] = GroupChanges,
        ["audit"] = Audit,
    };

    internal static async Task<JsonObject> ReadAsync(IReportSession db, ReportQuery sql, string scope, JsonObject definition,
        string[] fields, IReadOnlyDictionary<string, string> query, JournalOptions options, int limit, DateTimeOffset boundary, CancellationToken ct)
    {
        const string Dataset = "events.v2";
        bool identity = fields.Contains("id");
        bool security = fields.Contains("event_id") && fields.Contains("time_created_utc");
        bool technical = fields.Contains("channel");
        bool accounts = security && fields.Contains("subject_user_name") && fields.Contains("target_user_name");
        bool workstation = technical && options.SourcePlugin == "sli.workstations";
        bool stationActivity = workstation && options.ServerId is not null;
        bool stationDetails = stationActivity && security;
        bool canGroup = (identity || stationActivity) && accounts && technical;
        if (options.Finding is not null && !canGroup) throw new ReportException("report_field_access_denied", 403);
        bool groupRepeats = canGroup && options.Before is null
            && (options.Collapse || options.Expand.HasValue && !options.IncludePeriodMetadata);
        bool pairActions = groupRepeats || canGroup && options.Before is null && options.IncludePeriodMetadata;
        var filters = new Dictionary<string, string>();
        string search = query.GetValueOrDefault("q", "").Trim();
        // A validation code names the validation itself, even when a failed
        // logon would otherwise absorb it as a companion.
        long? searchCode = options.Pivot.Length == 0 && long.TryParse(search, NumberStyles.None,
            CultureInfo.InvariantCulture, out long code) ? code : null;
        if (searchCode == 4776 && options.EventCode is null or 4776)
        {
            options = options with { EventCode = searchCode };
            search = "";
        }
        var start = DateTimeOffset.Parse(query["time_from"], CultureInfo.InvariantCulture).ToUniversalTime();
        var end = DateTimeOffset.Parse(query["time_to"], CultureInfo.InvariantCulture).ToUniversalTime();
        bool validationCode = options.EventCode == 4776 && search.Length == 0;
        bool filtered = options.SourceIp is not null || options.Computer is not null;
        ReportQuery? original = null;
        if (filtered && options.Part == JournalPart.Rows && options.PageOnly && !query.ContainsKey("cursor"))
        {
            original = new ReportQuery();
            original.Values.AddRange(sql.Values);
            original.Predicates.AddRange(sql.Predicates);
        }
        // A filtered overview needs both a cursor page and period totals. Keep
        // the original scope parameters for both reads in the same session.
        if (options.Part == JournalPart.Overview && options.Overview is null && validationCode && pairActions
            && options.View == "all" && options.Finding is null && options.HideOpenEvidenceFor is null
            && start >= boundary && end - start <= TimeSpan.FromDays(1))
        {
            var pageSql = new ReportQuery();
            pageSql.Values.AddRange(sql.Values);
            pageSql.Predicates.AddRange(sql.Predicates);
            var page = await ReadAsync(db, pageSql, scope, definition, fields, query,
                options with { Part = JournalPart.Rows, PageOnly = true }, limit, boundary, ct);
            var totals = await ReadAsync(db, sql, scope, definition, fields, query,
                options with { Part = JournalPart.Summary, PageOnly = false }, limit, boundary, ct);
            page.Remove("journal_summary_pending");
            foreach (string key in new[] { "filtered_count", "journal_event_count", "journal_counts", "journal_facets" })
                if (totals[key] is { } value) page[key] = value.DeepClone();
            return page;
        }
        sql.Definition(Dataset, definition, 90);
        if (options.FailureReason.Length > 0)
        {
            static string Reason(string field) => $"""
                case lower(btrim(coalesce(event.outcome->>'{field}',event.fields->>'{field}')))
                    when '0xc000006a' then 'wrong_password'
                    when '0xc0000064' then 'unknown_account'
                    when '0xc0000234' then 'locked'
                    when '0xc0000071' then 'expired_password'
                    when '0xc000006f' then 'hours'
                end
                """;
            sql.Predicates.Add(security && technical ? $"""
                event.channel='Security' and event.provider_name='Microsoft-Windows-Security-Auditing'
                and event.event_id in (4625,4776)
                and coalesce({Reason("SubStatus")},{Reason("Status")})={sql.Parameter(options.FailureReason)}
                """ : "false");
        }
        bool hasDefinitionFilters = sql.Predicates.Count != 0;
        string server = query.GetValueOrDefault("server", "");
        if (technical && server.Length > 0) filters["server"] = server;
        if (security && query.TryGetValue("view", out var oldView) && oldView is "attention" or "tasks" && options.View == oldView) filters["view"] = oldView;
        sql.Interactive(Dataset, filters, 90);
        if (!technical && server.Length > 0 || !security && options.View != "all" ||
            !(security && technical) && options.Result != "" ||
            (!canGroup && options.Expand.HasValue) || (!(identity && security && technical) && options.Before.HasValue))
            sql.Predicates.Add("false");
        string? overviewDomain = null;
        string? archivedWorkstationDomains = null;
        if (options.Domain is { } domain)
        {
            if (options.ServerId is not null || options.Finding is not null) sql.Add("event.domain_id=", domain);
            else
            {
                overviewDomain = sql.Parameter(domain);
                archivedWorkstationDomains = $"(select id from domains where is_archived and fqdn={sql.Parameter(WorkstationJournalAdmission.InstallerDomain)})";
                sql.Predicates.Add($$"""
                    event.domain_id={{overviewDomain}}
                    or (server.role='workstation' and event.method#>>'{$origin,plugin_id}'='sli.workstations'
                        and event.domain_id in {{archivedWorkstationDomains}})
                    """);
            }
        }
        if (options.ServerId is { } station) sql.Add("event.server_id=", station);
        if (options.EventCode is { } eventCode)
            sql.Predicates.Add(security ? "event.event_id=" + sql.Parameter(eventCode) : "false");
        string workstationName = accounts ? "coalesce(source_fields.workstation,case when address.value is null then left(nullif(nullif(nullif(btrim(event.source),''),'-'),'—'),256) end)" : "null::text";
        if (options.Computer is { } computer)
        {
            string pattern = sql.Parameter(EscapeLike(computer));
            var names = new List<string>();
            if (technical) names.Add(Like("origin.computer", pattern, false));
            if (accounts) names.Add(Like(workstationName, pattern, false));
            sql.Predicates.Add(names.Count == 0 ? "false" : string.Join(" or ", names));
        }
        if (options.SourceIp is { } sourceIp)
            sql.Predicates.Add(accounts ? "address.value=" + sql.Parameter(sourceIp) : "false");
        if (options.SourceInstanceId is { } sourceInstance)
        {
            // A filter only narrows the already authorized grant. Keep it
            // before groups, totals and cursors, including retained daily rows.
            if (!technical) sql.Predicates.Add("false");
            sql.Predicates.Add("event.method#>>'{$origin,source_instance_id}'=" + sql.Parameter(sourceInstance));
        }
        if (options.SourcePlugin is { } sourcePlugin)
        {
            if (!technical) sql.Predicates.Add("false");
            sql.Predicates.Add("event.method#>>'{$origin,plugin_id}'=" + sql.Parameter(sourcePlugin));
        }
        if (options.StationProgram is { Length: > 0 } program)
            sql.Predicates.Add(workstation && security && options.ServerId is not null
                ? "event.event_id=4688 and event.channel='Security' and event.provider_name='Microsoft-Windows-Security-Auditing' and "
                  + StationProgramMatch("event", program, sql.Parameter(program) + "::text")
                : "false");
        if (options.WorkstationFailures is { } failures)
            sql.Predicates.Add(workstation && security && options.ServerId is not null
                ? "event.event_id=4625 and event.channel='Security' and event.provider_name='Microsoft-Windows-Security-Auditing'"
                  + $" and (event.id=any({sql.Parameter(failures.EventIds)}) or event.summary_key=any({sql.Parameter(failures.SummaryKeys)}))"
                : "false");
        long[]? searchKinds = security && (validationCode ? options.EventCode : searchCode) is { } eventId ? eventId switch
        {
            4624 or 4672 => [4624, 4672],
            4625 => [4625, 4776],
            _ => [eventId],
        } : null;
        bool indexedSearch = search.Length > 0 && searchCode is null && accounts && technical && !workstation
            && options.Finding is null && options.Pivot is "" or "account" or "address" or "computer";
        // Entity keys preserve the source spelling. Only canonical IPv4 and
        // its mapped form have a bounded set of stored spellings to probe.
        string? exactIp = indexedSearch && options.Pivot == ""
            && IPAddress.TryParse(search, out var parsed) && parsed.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
            && parsed.ToString() == search && !IPAddress.IsLoopback(parsed) ? search : null;
        string storedSearch = "", countedSearch = "", coldSearch = "", countedMatch = "";
        string searchMatch = "true";
        if (search.Length > 0)
        {
            string term = Fold(sql.Parameter(search));
            var matches = new List<string>();
            if (options.Pivot == "account" && accounts)
                matches.Add($"{term} in ({Fold("subjects.account")},{Fold("subjects.initiator")},{Fold("local_account.display_name")})");
            else if (options.Pivot == "computer" && technical)
                matches.Add(Fold("origin.computer") + "=" + term);
            else if (options.Pivot == "address" && accounts)
                matches.Add("address.value=" + term);
            else if (options.Pivot == "")
            {
                if (searchCode.HasValue)
                    matches.Add(security ? "event.event_id=" + sql.Parameter(searchCode.Value) : "false");
                if (!searchCode.HasValue && technical) foreach (string column in new[] { "server.hostname", "event.computer" })
                    matches.Add($"strpos({Fold(column)},{term})>0");
                if (!searchCode.HasValue && accounts) foreach (string column in new[] { "event.actor", "event.target", "subjects.account", "subjects.initiator", "local_account.display_name", "address.value", "source_fields.workstation" })
                    matches.Add($"strpos({Fold(column)},{term})>0");
                if (!searchCode.HasValue && accounts)
                    matches.Add($"exists(select 1 from jsonb_array_elements(coalesce(event.fields->'failed_logon_samples','[]')) sample where strpos({Fold("sample->>'name'")},{term})>0)");
            }
            searchMatch = matches.Count > 0 ? string.Join(" or ", matches) : "false";
            if (indexedSearch)
            {
                string pattern = sql.Parameter(EscapeLike(search));
                string? ip = IPAddress.TryParse(search, out _) ? sql.Parameter(search) : null;
                storedSearch = StoredSearch("h", pattern, ip) + " or h.journal_search is null";
                // The archive has no source index: reach a source through its
                // entity key, which exists for every address except loopback
                // and zoned ones. Reject other sources before computing keys.
                coldSearch = ip is null || !IPAddress.TryParse(search, out var address) || IPAddress.IsLoopback(address)
                    || !search.All(c => char.IsAsciiHexDigit(c) || c is '.' or ':') ? storedSearch
                    : $"{Like("h.journal_search", pattern)} or h.journal_search is null"
                        + $" or ((h.source={ip}) is true and {ColdAddressMatch("h", sql.Parameter(AddressKeys(search)), false)})";
                countedMatch = StoredSearch("c", pattern, ip);
                countedSearch = CountedSearch(pattern, ip);
                if (options.Pivot == "")
                {
                    string match = StoredSearch("event", pattern, ip);
                    searchMatch = $"case when event.journal_search is null then ({searchMatch}) "
                        + $"else ({match}) or (event.fields ? 'failed_logon_samples' and {Like("server.hostname", pattern, folded: false)}) end";
                }
            }
            if (!pairActions) sql.Predicates.Add(searchMatch);
        }

        bool stationPage = stationActivity && options.StationPageChannels is not null;
        var overview = security && technical ? options.Overview : null;
        bool deferOverview = overview is not null && options.Part == JournalPart.Overview && end - start > TimeSpan.FromDays(2);
        // A candidate may overmatch. Only the scoped, resolved predicates above decide membership.
        long[] recorderIdsForFilter = [];
        if (technical && options.Computer is { } fragment && options.Finding is null)
        {
            var recorders = await db.QueryAsync($"""
                select id from servers where {Like("hostname", "@p0", false)}
                    and (@p1::bigint is null or id=@p1::bigint)
                    and (@p2::bigint is null or domain_id=@p2::bigint or domain_id in
                        (select id from domains where is_archived and fqdn=@p3))
                """, [EscapeLike(fragment), options.ServerId, options.Domain, WorkstationJournalAdmission.InstallerDomain], ct);
            recorderIdsForFilter = recorders.Select(row => row.Number("id")).ToArray();
        }
        // An unindexed JSON alternative inside a bitmap OR can turn even an
        // absent address into a full scan. Probe the domain/kind/time indexes
        // once before including the native network-event fallback.
        bool networkEvents = false;
        long[]? networkDomains = null;
        long[]? networkServers = null;
        if (accounts && options.SourceIp is not null && options.Finding is null)
        {
            bool restricted = scope.Length > 0 || options.Domain is not null || options.ServerId is not null || server.Length > 0;
            if (!restricted)
            {
                networkEvents = (await db.QueryAsync("""
                    select exists(select 1 from domains d where
                        exists(select 1 from event_hot h where h.domain_id=d.id and h.event_kind=5156
                            and h.time_created_utc>=@p0 and h.time_created_utc<@p1)
                        or exists(select 1 from event_cold_facts h where h.domain_id=d.id and h.event_kind=5156
                            and h.time_created_utc>=@p0 and h.time_created_utc<@p1)) as network_events
                    """, [start, end], ct)).Single().Flag("network_events");
            }
            else if (technical || server.Length == 0)
            {
                var probeValues = new List<object?>(sql.Values);
                string ProbeParameter(object? value)
                {
                    string key = "@p" + probeValues.Count;
                    probeValues.Add(value);
                    return key;
                }
                var filterPredicates = new List<string>();
                if (server.Length > 0) filterPredicates.Add($"lower(server.hostname)=lower({ProbeParameter(server)})");
                if (options.Domain is { } filterDomain)
                {
                    if (overviewDomain is not null && archivedWorkstationDomains is not null)
                        filterPredicates.Add($"event.domain_id={overviewDomain} or (server.role='workstation' and event.domain_id in {archivedWorkstationDomains})");
                    else
                        filterPredicates.Add($"event.domain_id={ProbeParameter(filterDomain)}");
                }
                if (options.ServerId is { } filterServer) filterPredicates.Add($"event.server_id={ProbeParameter(filterServer)}");
                string allowedWhere = scope + (filterPredicates.Count == 0 ? "" :
                    (scope.Length > 0 ? " and " : " where ") + string.Join(" and ", filterPredicates.Select(p => "(" + p + ")")));
                string probeStart = ProbeParameter(start);
                string probeEnd = ProbeParameter(end);
                var probe = (await db.QueryAsync($"""
                    with allowed_servers as materialized (
                        select server.domain_id,server.id as server_id
                        from servers server
                        cross join lateral (select server.id as server_id,server.domain_id,'Security'::text as channel) event
                        cross join lateral (select event.channel as value) channel
                        {allowedWhere}
                    ),
                    allowed_domains as materialized (
                        select a.domain_id,
                               array_agg(a.server_id order by a.server_id) as server_ids,
                               count(*)=(select count(*) from servers all_s where all_s.domain_id=a.domain_id) as full_domain
                        from allowed_servers a
                        group by a.domain_id
                    )
                    select
                        coalesce((select jsonb_agg(domain_id order by domain_id) from allowed_domains),'[]'::jsonb) as domains,
                        coalesce((select jsonb_agg(server_id order by server_id) from allowed_servers),'[]'::jsonb) as servers,
                        coalesce((select bool_and(full_domain) from allowed_domains),true) as full_domains,
                        exists(select 1 from allowed_domains d where
                            exists(select 1 from event_hot h where h.domain_id=d.domain_id and h.event_kind=5156
                                and h.time_created_utc>={probeStart} and h.time_created_utc<{probeEnd}
                                and (d.full_domain or (h.method->>'$server_id')::bigint=any(d.server_ids)))
                            or exists(select 1 from event_cold_facts h where h.domain_id=d.domain_id and h.event_kind=5156
                                and h.time_created_utc>={probeStart} and h.time_created_utc<{probeEnd}
                                and (d.full_domain or (h.method->>'$server_id')::bigint=any(d.server_ids)))) as network_events
                    """, probeValues, ct)).Single();
                networkEvents = probe.Flag("network_events");
                if (networkEvents)
                {
                    networkDomains = probe.Array("domains").Select(n => n!.GetValue<long>()).ToArray();
                    if (!probe.Flag("full_domains"))
                        networkServers = probe.Array("servers").Select(n => n!.GetValue<long>()).ToArray();
                }
            }
        }
        var candidates = FilterCandidates(options, technical, accounts, recorderIdsForFilter, networkEvents, networkDomains, networkServers, sql.Parameter);
        bool plainFeed = options.View == "all" && options.Expand is null && options.Before is null && !workstation && !options.SourceExport
            && options.SourceInstanceId is null && options.ServerId is null && options.SourceIp is null
            && options.Computer is null && options.EventCode is null && !hasDefinitionFilters && filters.Count == 0
            && options.SourcePlugin is null && options.Finding is null && options.Result.Length == 0 && options.Pivot.Length == 0;
        bool searchFeed = plainFeed && options.HideOpenEvidenceFor is null && options.Overview is null
            && (indexedSearch || searchKinds is not null && search.Length > 0)
            && (exactIp is not null && options.PageOnly || start < boundary || end - start > TimeSpan.FromDays(1));
        bool filterWindows = filtered && options.PageOnly && search.Length == 0 && !workstation
            && options.Before is null && options.Expand is null && options.Finding is null && options.Overview is null;
        // Native process creation is always a service action. Do not hydrate
        // a busy workstation's entire process feed to find the first visible row.
        bool skipServiceProcesses = filterWindows && security && technical && options.View == "all"
            && options.HideOpenEvidenceFor is null && !ShowsService(options);
        bool longSearch = filterWindows || searchFeed && options.PageOnly;
        SearchMatches? searched = null;
        if (longSearch || searchFeed && options.Part == JournalPart.Summary)
        {
            // The matched events the page statement hydrates: every retained
            // hot match and every archived fact without a hot copy.
            int lowIndex = sql.Values.Count;
            string low = sql.Parameter(start), high = sql.Parameter(end), retained = sql.Parameter(boundary);
            string hot = filterWindows ? candidates.Hot : indexedSearch ? storedSearch : $"h.event_kind=any({sql.Parameter(searchKinds)})";
            string cold = filterWindows ? candidates.Cold : indexedSearch ? coldSearch : hot;
            string selected = overviewDomain is null ? "" : $$"""
                (h.domain_id={{overviewDomain}} or (h.method#>>'{$origin,plugin_id}'='sli.workstations'
                    and h.domain_id in {{archivedWorkstationDomains}})) and
                """;
            if (skipServiceProcesses) selected += ExcludeProcessCreation + " and ";
            string period = $"h.time_created_utc>={low} and h.time_created_utc<{high} and {selected}";
            // Counts and probes see only what the page statement may show: an
            // event outside the scope must not change what this reader gets.
            string admitted = scope.Length == 0 ? " where " : $"""

                cross join lateral (select (h.method->>'$server_id')::bigint as server_id,h.domain_id,
                    h.method->>'$channel' as channel) event
                {RecorderJoin}
                {scope} and 
                """;
            string hotFilter = $"{admitted}{period} h.time_created_utc>={retained} and ({hot})";
            string coldFilter = $"""
                {admitted}{period} ({cold}) and (h.time_created_utc<{retained} or not exists(
                    select 1 from event_hot hot where (hot.time_created_utc,hot.event_id)=(h.time_created_utc,h.event_id)
                        and hot.time_created_utc>={retained} and hot.time_created_utc>={low} and hot.time_created_utc<{high}))
                """;
            bool word = filterWindows ? options.SourceIp is null : longSearch && indexedSearch && !IPAddress.TryParse(search, out _);
            string bounds = $"h.time_created_utc>={low} and h.time_created_utc<{high}";
            searched = new(lowIndex, lowIndex + 1, hotFilter, coldFilter, word ? bounds : null, retained);
        }
        // Exact totals pair every match of the period. A very common word
        // answers without them, and the tabs show no number.
        if (searched is not null && !longSearch
            && (await db.QueryAsync(searched.Count(SummaryMatchLimit + 1), sql.Values, ct)).Single().Number("matches") > SummaryMatchLimit)
            return new JsonObject
            {
                ["items"] = new JsonArray(),
                ["state"] = "empty",
                ["has_more"] = false,
                ["limits"] = new JsonObject { ["rows"] = limit },
            };
        bool pageOnly = longSearch || options.Overview is null && options.PageOnly && options.Before is null
            && (stationPage || options.Finding is not null || start >= boundary ||
                plainFeed && options.HideOpenEvidenceFor is null && (search.Length == 0 || exactIp is not null));
        bool servicePage = pageOnly && options.View == "service";
        bool summaryOnly = options.Part == JournalPart.Summary;
        long[]? pageLogonKinds = pageOnly && security && technical && options.Expand is null ? options.View switch
        {
            "authentication" => Views["authentication"],
            "failures" => Views["authentication"].Union([4740L]).ToArray(),
            "tasks" when stationPage => ReportQuery.EventViews["tasks"],
            _ when stationPage && Views.TryGetValue(options.View, out var kinds) => kinds,
            _ => null,
        } : null;
        var hideAccess = identity && security && technical ? options.HideOpenEvidenceFor : null;
        int scanStartIndex = sql.Values.Count;
        string from = sql.Parameter(start);
        string to = sql.Parameter(end);
        string? findingSource = options.Finding is { } finding
            ? FindingSource(sql.Parameter(finding.Id), sql.Parameter(finding.Origins))
            : null;
        bool authSummary = !filtered && summaryOnly && pairActions && options.View == "authentication"
            && security && technical && options.Finding is null && !workstation
            && !hasDefinitionFilters && !options.SourceExport && options.SourceInstanceId is null
            && options.Expand is null && options.Before is null && options.SourceIp is null && search.Length == 0;
        string? authKinds = authSummary ? sql.Parameter(Views["authentication"]) : null;
        // Both sides of every logon pairing are in the authentication category.
        string focus = servicePage ? ServiceFocus(sql.Parameter(Views["authentication"]), workstation) + " and "
            : pageLogonKinds is not null ? $"h.event_kind=any({sql.Parameter(pageLogonKinds)}) and "
            : authKinds is not null ? $"h.event_kind=any({authKinds}) and " : "";
        bool unfilteredPage = (pageOnly || overview is not null) && security && technical && plainFeed && search.Length == 0;
        // Keep the full input for evidence checks and the service facet in totals.
        bool excludeProcesses = unfilteredPage && hideAccess is null;
        if (excludeProcesses || skipServiceProcesses) focus += ExcludeProcessCreation + " and ";
        string countedFocus = "";
        bool textSummary = !filtered && summaryOnly && pairActions && indexedSearch && options.View == "all";
        bool addressSummary = textSummary && exactIp is not null && plainFeed && options.HideOpenEvidenceFor is null;
        bool compact = !filtered && summaryOnly && !addressSummary && ((textSummary && options.Pivot == "" || searchCode is 4624 or 4672)
                && groupRepeats && options.View == "all" || authSummary)
            && hideAccess is null && options.Finding is null
            && !workstation && !hasDefinitionFilters && !options.SourceExport && options.SourceInstanceId is null
            && start >= boundary && end - start <= TimeSpan.FromDays(1);
        string domainFocus = "";
        if ((searchKinds is not null || compact || pageLogonKinds is not null || authSummary) && (start >= boundary || authSummary || longSearch))
        {
            if (searchKinds is not null && (start >= boundary || longSearch))
            {
                string kinds = sql.Parameter(searchKinds);
                focus += $"h.event_kind=any({kinds}) and ";
                countedFocus = $" and c.event_kind=any({kinds})";
            }
            if (overviewDomain is not null && archivedWorkstationDomains is not null)
            {
                // Bound the index scan without replacing the later source and ACL predicates.
                domainFocus = $"h.domain_id=any(array_prepend({overviewDomain}::bigint,array{archivedWorkstationDomains})) and ";
                focus += domainFocus;
                countedFocus += $" and c.domain_id={overviewDomain}";
            }
        }
        if (security && options.EventCode is { } exactCode) focus += "h.event_kind=" + sql.Parameter(exactCode) + " and ";
        string pageResult = options.View == "failures" ? "failure" : options.Result;
        if (pageLogonKinds is not null && pageResult.Length > 0)
            focus += StoredOutcome + "=" + sql.Parameter(pageResult) + " and ";
        string dateRange = $"d.day>=({from} at time zone 'UTC')::date and d.day<=(({to}-interval '1 microsecond') at time zone 'UTC')::date and ";
        if (longSearch && indexedSearch)
        {
            // Resolve mutable names once per request. A qualified name has
            // immutable components on either side of the domain separator.
            string component = search.Split('\\').MaxBy(part => part.Length)!;
            var names = (await db.QueryAsync($"""
                select (select jsonb_agg(id) from servers where {Like("hostname", "@p0", false)}) as recorders,
                       (select jsonb_agg(id) from domains where {Like("netbios_name", "@p1", false)}
                           or {Like("fqdn", "@p1", false)}) as prefixes
                """, [EscapeLike(search), EscapeLike(component)], ct)).Single();
            long[] recorders = names.Array("recorders").Select(n => n!.GetValue<long>()).ToArray();
            long[] prefixes = names.Array("prefixes").Select(n => n!.GetValue<long>()).ToArray();
            string? recorderIds = recorders.Length == 0 ? null : sql.Parameter(recorders);
            if (start < boundary)
            {
                // Daily groups cannot pair. Do not hydrate the previous day
                // just because a midnight edge has a four-second margin.
                if (pairActions)
                    dateRange += $"({from}={sql.Parameter(start)} or d.day>=(({from}+interval '4 seconds') at time zone 'UTC')::date) and ";
                const string dimensions = "public.journal_daily_search712(d.actor,d.target,d.source,d.computer,d.method)";
                string candidate = Like(dimensions, sql.Parameter(EscapeLike(component)));
                if (recorderIds is not null)
                    candidate += $" or (d.method->>'$server_id')::bigint=any({recorderIds})";
                if (prefixes.Length > 0)
                    candidate += $" or (d.event_kind in (4625,4776,4739) and d.domain_id=any({sql.Parameter(prefixes)}))";
                dateRange += $"({candidate}) and ";
            }
            countedSearch = countedMatch
                + (recorderIds is null ? "" : $" or c.server_id=any({recorderIds})");
        }
        else if (longSearch && searchKinds is not null && start < boundary)
            dateRange += $"d.event_kind=any({sql.Parameter(searchKinds)}) and ";
        else if (pageOnly && !stationPage && start < boundary && exactIp is not null)
            dateRange += ColdAddressMatch("d", sql.Parameter(AddressKeys(exactIp)), daily: true) + " and ";
        string dailyDomainFocus = authSummary && overviewDomain is not null && archivedWorkstationDomains is not null
            ? $"d.domain_id=any(array_prepend({overviewDomain}::bigint,array{archivedWorkstationDomains})) and " : "";
        string dailyFocus = stationPage ? StationSourceFilter(options, "d", sql.Parameter, daily: true, pageLogonKinds) + " and "
            : authKinds is not null ? $"{dailyDomainFocus}d.event_kind=any({authKinds}) and " : "";
        if (stationPage) focus += StationSourceFilter(options, "h", sql.Parameter, daily: false) + " and ";
        string coldFocus = focus;
        if (filtered && findingSource is null)
        {
            coldFocus += $"({candidates.Cold}) and ";
            focus += $"({candidates.Hot}) and ";
            dailyFocus += $"({candidates.Daily}) and ";
        }
        if (filtered) countedFocus += $" and ({candidates.Counted})";
        string pairWindows = "";
        if (compact)
        {
            // Every possible logon pair has a 4672, 4624, 4625 or 4776 within two seconds.
            // Include neighboring buckets so ranking never loses a competitor.
            string OtherSide(string table) => $"""
                select case h.event_kind when 4672 then 4624 when 4624 then 4672 when 4625 then 4776 else 4625 end as kind,
                       date_bin(interval '2 seconds',h.time_created_utc,timestamptz 'epoch') as stamp
                from {table} h where h.time_created_utc>={from} and h.time_created_utc<{to}
                    and {domainFocus}h.event_kind in ({(authSummary ? "4672,4624,4625,4776" : textSummary ? "4672,4625" : "4672")})
                """;
            pairWindows = $"""
                short_events_pair_windows as materialized (
                    select distinct kind,other.stamp+step*interval '2 seconds' as stamp
                    from ({OtherSide("event_hot")} union {OtherSide("event_cold_facts")}) other
                    cross join generate_series(-1,1) step
                ),
                """;
        }
        string hotSearch = "";
        bool searchPage = longSearch && indexedSearch;
        if (indexedSearch && !addressSummary && !searchPage)
        {
            string neighbors = "";
            if (pairActions)
            {
                neighbors = " or h.event_kind in (4624,4625,4672,4776)";
                if (compact)
                    neighbors = """
                         or h.event_kind in (4625,4672)
                         or (h.event_kind,date_bin(interval '2 seconds',h.time_created_utc,timestamptz 'epoch'))
                              in (select kind,stamp from short_events_pair_windows)
                        """;
                else if (start >= boundary)
                {
                    // A witness can pair within two seconds, and its partner
                    // can have a competitor two seconds farther. The adjacent
                    // five-second buckets hold that complete ranking context.
                    const string bucket = "floor(extract(epoch from h.time_created_utc)/5)::bigint";
                    string Witnesses(string table) => $"""
                        select {bucket} as bucket from {table} h
                        where h.time_created_utc>={from} and h.time_created_utc<{to} and ({storedSearch})
                        """;
                    neighbors += $"""
                         and {bucket} in (
                            select witness.bucket+step from (
                                {Witnesses("event_hot")} union {Witnesses("event_cold_facts")}
                            ) witness cross join generate_series(-1,1) step)
                        """;
                }
            }
            hotSearch = $"(({storedSearch}){neighbors}) and ";
        }
        string sourceBoundary = findingSource is null ? sql.Parameter(boundary) : "";
        string[] sources = findingSource is not null ? [$"""
            select distinct on (h.time_created_utc,h.event_id)
                   h.event_id as id,h.time_created_utc,h.event_kind as event_id,h.domain_id,
                   h.actor,h.target,h.source,h.computer,h.method,h.outcome,h.fields,
                   (h.method->>'$server_id')::bigint as server_id,
                   h.method->>'$channel' as channel,h.method->>'$provider' as provider_name,
                   null::date as day,1::bigint as event_count,h.time_created_utc as first_seen_utc,
                   h.time_created_utc as last_seen_utc,''::text as summary_key
            from {findingSource} and {focus}h.time_created_utc>={from} and h.time_created_utc<{to}
            order by h.time_created_utc,h.event_id,h.evidence_role
            """] : EntityShortSql.Sources(sourceBoundary, daily: start < boundary, journalSearch: indexedSearch)
            .Select(part => part
                .Replace("from event_hot h where ", $"from event_hot h where h.time_created_utc>={from} and h.time_created_utc<{to} and {focus}{hotSearch}", StringComparison.Ordinal)
                .Replace("from event_cold_facts h where ", $"from event_cold_facts h where h.time_created_utc>={from} and h.time_created_utc<{to} and {coldFocus}", StringComparison.Ordinal)
                .Replace("from event_cold_daily d where ", "from event_cold_daily d where " + dateRange + dailyFocus, StringComparison.Ordinal))
            .ToArray();
        bool countedFailures = security && technical && !workstation && options.Before is null && options.Expand is null
            && (searchKinds is null || searchKinds.Any(kind => kind is 4625 or 4771 or 4776))
            && options.SourceInstanceId is null && options.View is "all" or "authentication" or "failures";
        if (countedFailures)
        {
            string onlyFinding = options.Finding is { } linked
                ? $"and c.finding_id={sql.Parameter(linked.Id)} and (c.server_id::text||':Security')=any({sql.Parameter(linked.Origins)})" : "";
            sources = [..sources, EntityShortSql.FailedLogonCounts(from, to, onlyFinding + countedFocus, indexedSearch)];
        }
        // The hot copy has the same storage key as its cold fact. Bound the
        // probe to this window so PostgreSQL prunes the hot partitions.
        string coldDuplicate = "";
        if ((pageOnly || searchKinds is not null || indexedSearch || compact || authSummary) && findingSource is null)
        {
            string duplicate = $"""
                not exists(select 1 from event_hot hot
                    where (hot.time_created_utc,hot.event_id)=(h.time_created_utc,h.event_id)
                      and hot.time_created_utc>={sourceBoundary} and hot.time_created_utc>={from} and hot.time_created_utc<{to})
                """;
            // A plain anti-join lets the planner compare the two sets once for
            // an all-hot period. In mixed windows a cold-only day always survives.
            if (!summaryOnly || searchKinds is null && !compact && !authSummary || start < boundary)
                duplicate = $"(h.time_created_utc<{sourceBoundary} or {duplicate})";
            coldDuplicate = duplicate;
            sources = sources.Select(part => part.Replace(EntityShortSql.ColdFactVisibility(sourceBoundary),
                duplicate, StringComparison.Ordinal)).ToArray();
        }
        string source = string.Join("\nunion all\n", sources.Select(part => $"({part})"));
        if (addressSummary || searchPage)
        {
            // Keep only hits and disjoint four-second pairing neighborhoods.
            // The outer page filter still ranks pairs and applies the cursor.
            string coldHit = searchPage ? coldSearch : ColdAddressMatch("h", sql.Parameter(AddressKeys(exactIp!)), false);
            string hits = source
                .Replace("from event_hot h where ", $"from event_hot h where ({storedSearch}) and ", StringComparison.Ordinal)
                .Replace("from event_cold_facts h where ", $"from event_cold_facts h where ({coldHit}) and ", StringComparison.Ordinal)
                .Replace("where c.hour>=", $"where ({countedSearch}) and c.hour>=", StringComparison.Ordinal);
            if (addressSummary)
                hits = hits.Replace("from event_cold_daily d where ",
                    $"from event_cold_daily d where {ColdAddressMatch("d", sql.Parameter(AddressKeys(exactIp!)), true)} and ", StringComparison.Ordinal);
            pairWindows = $"""
                address_hits as materialized ({hits}),
                address_ranges as (
                    select unnest(range_agg(tstzrange(time_created_utc-interval '4 seconds',
                        time_created_utc+interval '4 seconds','[]'))) as span
                    from address_hits where id is not null and event_id in (4624,4625,4672,4776)
                ),
                """;
            var neighbors = sources.Where(part => part.Contains(" h where ", StringComparison.Ordinal)).Select(part =>
            {
                string matched = part.Contains("from event_hot h where ", StringComparison.Ordinal)
                    ? storedSearch : searchPage ? coldHit : $"h.source=any({sql.Parameter(AddressSources(exactIp!))})";
                return $"""
                    select neighbor.* from address_ranges r cross join lateral (
                        {part} and h.time_created_utc>=lower(r.span) and h.time_created_utc<=upper(r.span)
                          and h.event_kind in (4624,4625,4672,4776) and ({matched}) is not true
                        offset 0
                    ) neighbor
                    """;
            });
            source = pairActions ? "select * from address_hits union all " + string.Join("\nunion all\n", neighbors) : hits;
            if (!pairActions) pairWindows = "";
        }
        bool validation = !filtered && pairActions && validationCode &&
            options.View == "all" && options.Finding is null && !workstation && hideAccess is null &&
            !hasDefinitionFilters && options.Expand is null && !options.SourceExport &&
            start >= boundary;
        bool validationSummary = validation && summaryOnly && end - start <= TimeSpan.FromDays(1);
        bool validationPage = validation && pageOnly;
        bool hourlyScope = filters.Count == 0 && options.SourceInstanceId is null && options.SourcePlugin is null
            && options.SourceIp is null && options.Computer is null && options.ServerId is null && options.Before is null;
        bool hourlyValidation = validationSummary && hourlyScope;
        // Codes with pair or repeat witnesses need their neighbors. For other
        // numeric searches one exact source event is one visible action.
        bool hourlySingle = hourlyScope && summaryOnly && pairActions && !hasDefinitionFilters && !options.SourceExport
            && options.View == "all" && options.Finding is null && hideAccess is null && options.Expand is null
            && options.EventCode is null && start >= boundary && end - start <= TimeSpan.FromDays(1)
            && searchCode is > 0 and <= int.MaxValue and not (4624 or 4625 or 4672 or 4688 or 4776 or 7035 or 7036 or 7040 or 7045);
        string? singleKind = hourlySingle ? sql.Parameter(searchCode) : null;
        if (hourlySingle)
        {
            pairWindows = HourRanges(from, to, $"""
                and not exists (select from public.journal_codes629 code
                    where code.hour=slot.hour and code.bucket=slot.bucket and code.event_kind={singleKind}
                      and (not code.native or not code.usable))
                """);
            sources[0] = TailRows(sources[0]);
            source = string.Join("\nunion all\n", sources.Select(part => $"({part})"));
        }
        if (hourlyValidation)
        {
            // A cold-only witness could share a repeat key with a hot row.
            // Leave that entire bucket to the original grouping query.
            pairWindows = HourRanges(from, to, $"""
                and not exists (
                    select from public.journal_codes629 code
                    left join servers recorder on recorder.id=code.server_id and recorder.domain_id=code.domain_id
                    left join domains d on d.id=code.domain_id
                    where code.hour=slot.hour and code.bucket=slot.bucket and code.event_kind=4776 and (
                        not code.usable or recorder.role is distinct from 'domain_controller'
                        or code.domain_label is distinct from coalesce(nullif(d.netbios_name,''),d.fqdn)))
                and not exists (
                    select from retained_validation retained
                    where retained.time_created_utc>=slot.bucket and retained.time_created_utc<slot.bucket+interval '10 minutes')
                """);
            pairWindows = $"retained_validation as materialized ({sources[1]}), " + pairWindows;
            sources[1] = "select * from retained_validation";
            sources[0] = TailRows(sources[0]);
        }
        // Resolve identical inputs once. Restore all identities and timestamps
        // together before pairing, grouping or linking any witnesses. The
        // four aggregates consume the same input order, as in groupWitnesses.
        bool batchPage = validationPage || excludeProcesses && pairActions;
        static string BatchInputs(string inputs) => $"""
                select array_agg(id) as ids,
                       array_agg(time_created_utc) as stamps,
                       array_agg(first_seen_utc) as first_seen,
                       array_agg(last_seen_utc) as last_seen,
                       event_id,domain_id,actor,target,source,computer,method,outcome,fields,server_id,channel,provider_name,
                       day,event_count,summary_key
                from ({inputs}) raw
                group by event_id,domain_id,actor,target,source,computer,method,outcome,fields,server_id,channel,provider_name,
                         day,event_count,summary_key
                """;
        if (batchPage && overview is null) source = BatchInputs(source);
        if (validationSummary || compact)
        {
            // A rolling day can touch 145 UTC ten-minute buckets. Combine only
            // identical resolution inputs. Keep grant dimensions, all possible
            // pairs, retained facts and counted attempts at their original scope.
            bool needBuckets = validationSummary || groupRepeats;
            string bucket = $"""
                (date_part('epoch',date_bin(interval '10 minutes',time_created_utc,timestamptz 'epoch')
                    - date_bin(interval '10 minutes',{from}::timestamptz,timestamptz 'epoch'))/600)::int
                """;
            string mask = $"set_bit(0::bit(145),{bucket},1)";
            string individual = compact ? $"""
                ,{(authSummary ? "" : "event_id not in (4624,4776) or ")}
                    {(textSummary ? "journal_search is null or fields ? 'failed_logon_samples' or " : "")}
                    (event_id,date_bin(interval '2 seconds',time_created_utc,timestamptz 'epoch'))
                        in (select kind,stamp from short_events_pair_windows) as keep_event
                """ : "";
            // Only singletons have an (id, timestamp) that can join a pair.
            source = $"""
                select min(id) as id,case when count(*)=1 then min(time_created_utc) end as time_created_utc,event_id,domain_id,
                       actor,{(compact ? "target" : "null::text as target")},source,computer,any_value(method) as method,outcome,
                       any_value(fields) as fields,server_id,channel,provider_name,null::date as day,count(*) as event_count,
                       min(time_created_utc) as first_seen_utc,max(time_created_utc) as last_seen_utc,
                       ''::text as summary_key{(textSummary ? ",journal_search" : "")}{(needBuckets ? $",bit_or({mask}) as buckets" : "")}
                from (select hot.*{individual} from ({sources[0]}) hot) inputs
                group by event_id,domain_id,actor,source,computer,server_id,channel,provider_name,
                         method->'$principals',method->'$origin'->>'plugin_id',outcome,fields->>'Workstation'
                         {(compact ? """
                         ,target,method->>'LogonType',fields->>'LogonType',fields->>'Status',fields->>'SubStatus',
                         case when keep_event then id end,case when keep_event then time_created_utc end
                         """ : "")}
                         {(textSummary ? ",journal_search" : "")}
                union all
                select retained.*{(needBuckets ? $",{mask} as buckets" : "")}
                from ({string.Join("\nunion all\n", sources.Skip(1).Select(part => $"({part})"))}) retained
                """;
            await db.QueryAsync("set local max_parallel_workers_per_gather=4", [], ct);
        }
        else if (authSummary)
            await db.QueryAsync("set local max_parallel_workers_per_gather=4", [], ct);
        string where = scope + (sql.Predicates.Count == 0 ? "" :
            (scope.Length > 0 ? " and " : " where ") + string.Join(" and ", sql.Predicates.Select(p => "(" + p + ")")));
        static string ScopedSource(string name = "short_events") => $"""
            from (select e.*,e.actor as subject_user_name,e.target as target_user_name,e.source as ip_address,
                         e.source as workstation_name,e.fields->>'TargetLogonId' as logon_id from {name} e) event
            {RecorderJoin}
            """;

        // Prefer indexed time windows and avoid compiling the per-row expressions.
        if (!options.JitDisabled)
            await db.QueryAsync("set local jit=off", [], ct);
        if (!filtered && summaryOnly && options.Finding is not null && options.View == "failures" && search.Length == 0)
        {
            // These totals count source events. Cursor paging does not need
            // the number of repeat groups or a period-wide pairing pass.
            var totals = (await db.QueryAsync($"""
                with short_events as ({source}),
                scoped as (
                    select event.event_id,event.event_count,{JournalOutcome("event.channel", "event.provider_name", "event.event_id", "event.outcome")} as result
                    {ScopedSource()}
                    {where}
                )
                select coalesce(sum(event_count),0) as all_count,
                       coalesce(sum(event_count) filter (where (event_id=any({sql.Parameter(Views["authentication"])}) or event_id=4740)
                                        and result='failure'),0) as failure_count
                from scoped
                {(options.Result.Length > 0 ? "where result=" + sql.Parameter(options.Result) : "")}
                """, sql.Values, ct)).Single();
            return new JsonObject
            {
                ["items"] = new JsonArray(),
                ["state"] = "empty",
                ["limits"] = new JsonObject { ["rows"] = limit },
                ["journal_event_count"] = totals["failure_count"]?.DeepClone(),
                ["journal_counts"] = new JsonObject
                {
                    ["all"] = totals["all_count"]?.DeepClone(),
                    ["failures"] = totals["failure_count"]?.DeepClone(),
                },
            };
        }

        string category = "null::text";
        if (security)
            category = "case " + string.Join(" ", Views.Select(view => $"when event_id=any({sql.Parameter(view.Value)}) then '{view.Key}'")) + " end";
        string outcome = security && technical ? JournalOutcome("channel", "provider_name", "event_id", "outcome") : "null::text";
        string fixedService = $"""
            coalesce(({NativeSecurity} and event_id=4688)
                or {ServiceControl("channel", "provider_name", "event_id")}
                or lower(channel) like '%taskscheduler%',false)
            """;
        string? resultParameter = options.Result.Length > 0 ? sql.Parameter(options.Result) : null;
        string resultFilter = resultParameter is null ? "" : $"where journal_result={resultParameter}";
        string service = security && technical ? $"""
            coalesce(({NativeSecurity} and event_id=any({sql.Parameter(Views["authentication"])})
                and (right(journal_account,1)='$' or journal_account_sid in ('S-1-5-18','S-1-5-19','S-1-5-20')
                     or journal_account_sid like 'S-1-5-83-%' or starts_with(lower(journal_account),'nt virtual machine'||chr(92))
                     or lower(journal_account) in ('nt authority'||chr(92)||'system','nt authority'||chr(92)||'система')
                     or (event_id in (4624,4625) and journal_logon_type='5')))
                {(workstation ? "" : $"or ({NativeSecurity} and event_id=4688)")}
                or {ServiceControl("channel", "provider_name", "event_id", workstation)}
                or lower(channel) like '%taskscheduler%',false)
            """ : "false";
        string workstationFields = workstation && security ? $$"""
            case when event.channel='Security' and event.provider_name='Microsoft-Windows-Security-Auditing' then
                case event.event_id when 4688 then jsonb_strip_nulls(jsonb_build_object(
                    'image_path',left(nullif(btrim(event.fields->>'NewProcessName'),'-'),256),
                    'parent_image_path',left(nullif(btrim(event.fields->>'ParentProcessName'),'-'),256),
                    'command_line',left(nullif(btrim(event.fields->>'CommandLine'),'-'),1024)))
                when 4778 then jsonb_build_object('session_kind',event.fields->>'SessionKind')
                when 4779 then jsonb_build_object('session_kind',event.fields->>'SessionKind')
                when 6416 then jsonb_strip_nulls(jsonb_build_object(
                    'device_name',left(event.fields->>'DeviceDescription',512),
                    'device_class',left(coalesce(event.fields->>'ClassName',event.fields->>'ClassId'),512))) end
            when event.event_id in (1116,1117,1118,1119,5001,5007,5010,5012,5013,8002,8003,8004,8005,8006,8007,8021,8022,8023,8024,8025,8028,8029,3076,3077,3089)
                then jsonb_strip_nulls(jsonb_build_object('source_file',left(event.fields->>'SourceFile',512),
                    'threat',left(event.fields->>'ThreatName',256),'account',{{(accounts ? "left(event.actor,256)" : "null::text")}}))
            end
            """ : "null::jsonb";
        string stationCode = accounts ? "native.native_code" : """
            case when event.channel='Security' and event.provider_name='Microsoft-Windows-Security-Auditing' then event.event_id end
            """;
        string stationFields = stationDetails ? $$"""
            ,{{(accounts ? """
                left(case when native.native_code in (4624,4625,4634,4647,4648,4672)
                    then coalesce(principals.target_name,principals.target_sid,
                        case when principals.target ~* '^S-1-[0-9]+(-[0-9]+)+$'
                            or strpos(principals.target,chr(92))>0 or strpos(principals.target,'@')>0 then principals.target end,
                        case when principals.subject_name is null and principals.subject_sid is null
                            and principals.actor ~* '^S-1-[0-9]+(-[0-9]+)+$' then principals.actor end)
                    else coalesce(principals.subject_name,principals.subject_sid,principals.actor)
                end,256)
                """ : "null::text")}} as station_account,
            {{(accounts ? """
                left(coalesce(source_fields.workstation,
                    nullif(nullif(nullif(btrim(event.fields->>'WorkstationName'),''),'-'),'—')),256)
                """ : "null::text")}} as station_workstation,
            {{(accounts ? "coalesce(address.recorded,address.value)" : "null::text")}} as station_address,
            {{(accounts ? "left(coalesce(nullif(server.hostname,''),origin.computer),256)" : "null::text")}} as station_recorder,
            case when {{stationCode}} in (4624,4625,4634,4647,4648,4672)
                then left(coalesce(nullif(btrim(event.fields->>'LogonType'),''),event.outcome->>'LogonType',event.method->>'LogonType'),8) end as station_logon_type,
            case when {{stationCode}}=4625
                then left(coalesce(nullif(btrim(event.fields->>'Status'),''),event.outcome->>'Status'),16) end as station_status,
            case when {{stationCode}}=4625
                then left(coalesce(nullif(btrim(event.fields->>'SubStatus'),''),event.outcome->>'SubStatus'),16) end as station_substatus
            """ : "";
        // Keep recorded execution details in the group key without returning them to the card.
        string earlierProcessContext = accounts && options.Before.HasValue ? """
            case when event.event_id=4688 and event.channel='Security' and event.provider_name='Microsoft-Windows-Security-Auditing'
                 then jsonb_build_array(origin.computer,event.actor,
                     coalesce(event.method#>>'{$principals,SubjectUserSid}',event.fields->>'SubjectUserSid'),
                     coalesce(event.fields->>'CommandLine',event.method->>'CommandLine'),
                     case when coalesce(event.fields->>'ParentProcessName',event.method->>'ParentProcessName') is null
                          then coalesce(event.fields->>'CreatorProcessId',event.fields->>'ProcessId') end)
            end
            """ : "null::jsonb";
        // The station source already applies the binding, channel and time
        // window. Plan that read before joining the journal projections.
        // Fixed service events cannot appear in the overview or pair with its logons.
        string eventWhere = overview is null ? where : where + (where.Length == 0 ? " where " : " and ") + $"not ({fixedService})";
        string ScopedRows(string name, string rowFilter, bool resolveLocalAccount = true) => validationSummary ? $"""
                select event.id,event.event_id,event.domain_id,event.channel,event.provider_name,event.event_count,event.buckets,
                       origin.computer as journal_computer,coalesce(local_account.display_name,subjects.account) as journal_account,
                       subjects.account_sid as journal_account_sid,{workstationName} as journal_workstation,
                       {category} as journal_category,{outcome} as journal_result,null::text as journal_logon_type
                {ScopedSource(name)}
                cross join lateral (select coalesce(nullif(event.computer,''),server.hostname) as computer) origin
                {SubjectJoin(accounts, workstation, true)}
                {ConnectionJoin(accounts, stationDetails, resolveLocalAccount, true)}
                {rowFilter}
            """ : $"""
                select {(batchPage ? "" : "event.id,event.time_created_utc,")}event.event_id,event.domain_id,event.server_id,
                       {(compact && groupRepeats ? "event.buckets," : "")}
                       event.actor,event.target,nullif(nullif(nullif(btrim(event.source),''),'-'),'—') as source,event.channel,event.provider_name,
                       event.day,event.event_count,{(batchPage ? "" : "event.first_seen_utc,event.last_seen_utc,")}event.summary_key,
                       case when event.channel='Security' and event.provider_name='Microsoft-Windows-Security-Auditing'
                                 and event.event_id in (4870,4886,4887,4898) then
                           jsonb_strip_nulls(jsonb_build_object(
                               'template',left(event.fields->>'TemplateName',256),
                               'serial',left(event.fields->>'CertificateSerialNumber',256),
                               'reason',left(event.fields->>'RevocationReason',256)))
                       end as journal_certificate,
                       event.fields ? 'failed_logon_samples' as journal_failed_logon_count,
                       event.fields->'failed_logon_samples' as journal_failed_logon_samples,
                       event.fields->'failed_logon_finding_id' as journal_failed_logon_finding,
                       origin.computer as journal_computer,server.role as journal_server_role,
                       event.method->'$origin'->>'plugin_id' as journal_module_id,
                       {Ad.DomainChangeNames.Projection},
                       case when {ServiceControl("event.channel", "event.provider_name", "event.event_id")}
                           then left(nullif(btrim(coalesce(event.fields->>'ServiceName',event.fields->>'param1')),'-'),256)
                       end as journal_service_name,
                       case when {ServiceControl("event.channel", "event.provider_name", "event.event_id")} then
                           jsonb_strip_nulls(jsonb_build_object(
                               'state',coalesce(event.fields->>'State',event.fields->>'OldStartType',event.fields->>'param2'),
                               'start_type',coalesce(event.fields->>'NewStartType',event.fields->>'StartType',event.fields->>'param3'),
                               'image',event.fields->>'ImagePath',
                               'account',event.fields->>'AccountName'))::text
                       end as journal_service_change,
                       coalesce(local_account.display_name,subjects.account) as journal_account,
                       subjects.account as journal_reported_account,subjects.initiator as journal_initiator,
                       {Fold("local_account.name")} as local_account_key,subjects.account_sid as journal_account_sid,
                       nullif(nullif(btrim(coalesce(event.fields->>'NewProcessName',event.method->>'NewProcessName')),''),'-') as journal_process,
                       nullif(nullif(btrim(coalesce(event.fields->>'ParentProcessName',event.method->>'ParentProcessName')),''),'-') as journal_parent_process,
                       nullif(nullif(lower(btrim(coalesce(event.outcome->>'Status',event.fields->>'Status'))),''),'-') as journal_status,
                       nullif(nullif(lower(btrim(coalesce(event.outcome->>'SubStatus',event.fields->>'SubStatus'))),''),'-') as journal_substatus,
                       address.value as journal_address,
                       {workstationName} as journal_workstation,
                       coalesce(event.outcome->>'LogonType',event.method->>'LogonType',event.fields->>'LogonType') as journal_logon_type,
                       lower(coalesce(event.method->>'AuthenticationPackageName',event.fields->>'AuthenticationPackageName')) as auth_package,
                       nullif(ltrim(lower(substring(case event.event_id
                           when 4624 then event.fields->>'TargetLogonId'
                           when 4672 then event.fields->>'SubjectLogonId'
                           end from '^0[xX]([0-9a-fA-F]+)$')),'0'),'') as logon_session,
                       {category} as journal_category,{outcome} as journal_result,{workstationFields} as workstation_event,
                       {earlierProcessContext} as journal_process_context,
                       ({(pairActions ? searchMatch : "true")}) is true as journal_search_match
                       {stationFields}
                {ScopedSource(name)}
                cross join lateral (select coalesce(nullif(event.computer,''),server.hostname) as computer) origin
                {SubjectJoin(accounts, workstation)}
                {ConnectionJoin(accounts, stationDetails, resolveLocalAccount)}
                {rowFilter}
            """;
        // A numeric summary still needs both witnesses, their service classification,
        // the exact ACL, and (when collapsed) the repeat key. Don't materialize the
        // display payload or evaluate unrelated field projections for a whole day.
        bool numericSummary = validationSummary || authSummary || !filtered && summaryOnly && pairActions && searchCode is 4624 or 4672 or 4771 &&
            options.View == "all" && options.Finding is null && !stationActivity &&
            options.Expand is null && !options.SourceExport;
        bool keySummary = numericSummary || textSummary;
        // Text can match either member of a 4625/4776 pair.
        string projection = textSummary ? """
            id,time_created_utc,event_id,domain_id,server_id,channel,provider_name,event_count,
            journal_category,journal_result,journal_search_match,logon_session,journal_address,
            journal_workstation,journal_server_role,auth_package,local_account_key,
            journal_account,journal_account_sid,journal_computer,journal_logon_type,
            journal_status,journal_substatus,journal_service_name,journal_service_change,
            journal_process,journal_parent_process
            """ : numericSummary ? $"""
            id,time_created_utc,event_id,domain_id,server_id,channel,({NativeSecurity}) as native_security,event_count,
            journal_category,journal_result,journal_search_match,logon_session,journal_address
            """ : "*";
        if (authSummary)
            projection += ",journal_workstation,journal_server_role,auth_package,local_account_key";
        if (validationSummary)
            projection = $"""
                id,event_id,domain_id,({NativeSecurity}) as native_security,event_count,journal_category,journal_result,
                journal_account,journal_account_sid,journal_workstation,journal_computer,buckets
                """;
        else if (numericSummary && groupRepeats)
            projection += """
                ,journal_account,journal_account_sid,journal_computer,journal_logon_type,
                journal_status,journal_substatus
                """;
        if (compact && groupRepeats) projection += ",buckets";
        string ResolveRows(string inputs, string filter) => batchPage ? $"""
            select member.*,resolved.*
            from {inputs} batch
            cross join lateral (
                {ScopedRows("(select batch.*)", filter)}
                offset 0
            ) resolved
            cross join lateral unnest(batch.ids,batch.stamps,batch.first_seen,batch.last_seen)
                member(id,time_created_utc,first_seen_utc,last_seen_utc)
            """ : ScopedRows(inputs, filter, resolveLocalAccount: validationSummary || authSummary || !numericSummary || start < boundary);
        string scopedRows = ResolveRows("short_events", eventWhere);
        string hourlyCandidates = hourlyValidation ? $"""
                union all
                select null::bigint,4776,event.domain_id,true,event.events,'authentication',event.result,
                       null::text,null::text,null::text,event.computer,null::bit(145),event.service,
                       event.{(groupRepeats ? "groups_visible" : "events")}
                from public.journal_codes629 event join journal_hours using(hour,bucket)
                join servers server on server.id=event.server_id and server.domain_id=event.domain_id
                cross join lateral (select 'Security'::text as value) channel
                {scope}{(scope.Length == 0 ? " where " : " and ")} event.event_kind=4776
                {(overviewDomain is null ? "" : $"and event.domain_id={overviewDomain}")}
                {(resultParameter is null ? "" : $"and event.result={resultParameter}")}
            """ : "";
        string statement = $"""
            with {pairWindows}short_events as {(stationPage ? "materialized " : "")}({source}),
            scoped as (
                {scopedRows}
                {(keySummary ? "offset 0" : "")}
            ),
            candidates as materialized (
                select {projection},{service} as journal_service{(hourlyValidation ? ",null::bigint as rolled_groups" : "")} from scoped
                {resultFilter}
                {hourlyCandidates}
            )
            """;
        const string Failure = "(journal_category='authentication' or event_id=4740) and journal_result='failure'";
        string population = "candidates";
        string after = "";
        string overviewInputs = "";
        JsonObject? overviewMetadata = null;
        if (overview is not null)
        {
            sql.Predicates.Clear();
            int index = sql.Values.Count;
            if (query.TryGetValue("cursor", out var overviewCursor))
                sql.Interactive(Dataset, new Dictionary<string, string> { ["cursor"] = overviewCursor }, 90);
            string? seekTime = sql.Values.Count > index ? $"@p{index}" : null;
            after = sql.Predicates.Count == 0 ? "" : "where " + sql.Predicates.Single();
            // Probe each UTC day with plain bound parameters so the planner prunes
            // event_hot partitions up front instead of expanding all of them.
            var dayProbes = new List<string>();
            for (var day = new DateTimeOffset(start.UtcDateTime.Date, TimeSpan.Zero); day < end; day = day.AddDays(1))
            {
                string dayStart = sql.Parameter(day), dayEnd = sql.Parameter(day.AddDays(1));
                dayProbes.Add($"""
                    select {dayStart}::timestamptz as day_at
                    where {dayStart}<{sourceBoundary} or not exists (
                        select 1 from event_hot hot
                        where hot.time_created_utc>={dayStart} and hot.time_created_utc<{dayEnd}
                        offset 0)
                    """);
            }
            string coldDayProbes = dayProbes.Count == 0 ? "select null::timestamptz where false" : string.Join(" union all ", dayProbes);
            var overviewStorage = (await db.QueryAsync($"""
                select to_regclass('public.journal_domain_changes550') is not null as changes,
                       {(archivedWorkstationDomains is null ? "array[]::bigint[]" : "array" + archivedWorkstationDomains)} as archived_domains,
                       array(select day_at from ({coldDayProbes}) days(day_at) order by day_at) as cold_days,
                       {(countedFailures ? $"""
                           exists(select 1 from public.failed_logon_counts
                                  where hour>=date_trunc('hour',{from}::timestamptz,'UTC') and hour<{to}
                                    and last_at>={from} and last_at<{to})
                           """ : "false")} as counted
                """, sql.Values, ct)).Single();
            bool counted = overviewStorage.Flag("counted");
            var archivedDomains = overviewStorage.Array("archived_domains").Select(id => id!.GetValue<long>())
                .Where(id => id != options.Domain).ToArray();
            string? overviewArchive = archivedDomains.Length == 0 ? null : sql.Parameter(archivedDomains);
            var coldRanges = OverviewColdRanges(overviewStorage.Array("cold_days"), start, end)
                .Select(range => (From: sql.Parameter(range.From), To: sql.Parameter(range.To))).ToArray();
            // Hot and cold carry the same fact rows while a UTC day is hot.
            // Put the surviving ranges directly on the cold partition key.
            string ColdRange(string row, (string From, string To) range) =>
                $"{row}.time_created_utc>={range.From} and {row}.time_created_utc<{range.To}";
            string[] overviewSources =
            [
                .. sources.Where(part => !part.Contains("from event_cold_facts h", StringComparison.Ordinal)
                    && (counted || !part.Contains("from public.failed_logon_counts c", StringComparison.Ordinal))),
                .. coldRanges.Select(range => EventReadService.ShortSource(sourceBoundary, daily: false)
                    .Replace($"from event_hot h where h.time_created_utc>={sourceBoundary}",
                        $"from event_cold_facts h where {ColdRange("h", range)} and {focus}true", StringComparison.Ordinal)),
            ];
            // The evidence writer copies canonical payloads. Probe the source
            // keys to retain the journal's exact-row boundary without fetching
            // those payloads from the event partitions again.
            string Retained(string table, string range) => $"""
                exists (select 1 from {table} stored
                    where (stored.time_created_utc,stored.event_id)=(h.time_created_utc,h.event_id)
                      and {range})
                """;
            string retained = string.Join(" or ",
                new[] { Retained("event_hot", $"stored.time_created_utc>={sourceBoundary} and {ColdRange("stored", (from, to))}") }
                    .Concat(coldRanges.Select(range =>
                        $"({ColdRange("h", range)} and {Retained("event_cold_facts", ColdRange("stored", range))})")));
            string witnessRows = EventReadService.ShortIndividualSource("journal_exact_copies h", retained,
                includeRecordId: false, leadingColumns: "h.finding_id,h.priority,");
            if (counted)
                witnessRows += "\nunion all\n" + sources[^1]
                    .Replace("select null::bigint as id,", "select c.finding_id,(finding.priorities->>c.finding_id::text)::integer as priority,null::bigint as id,", StringComparison.Ordinal)
                    .Replace("from public.failed_logon_counts c", """
                        from (select jsonb_object_agg(id,priority) as priorities from journal_open_findings) finding
                        join public.failed_logon_counts c on finding.priorities ? c.finding_id::text
                        """, StringComparison.Ordinal);
            bool coverHotLogons = !hasDefinitionFilters && filters.Count == 0 && options.EventCode is null &&
                options.Computer is null && options.SourceIp is null && options.SourcePlugin is null && options.ServerId is null;
            bool groupWitnesses = coverHotLogons && !counted && !overview.ShowAttempts && search.Length == 0;
            // Hash the small set of recorder buckets even when counted attempts
            // require individual witnesses. Sorting every failed logon can spill.
            if (coverHotLogons) await db.QueryAsync("set local enable_sort=off", [], ct);
            if (groupWitnesses)
            {
                // Resolve repeated recorder, outcome and address inputs once. Both
                // arrays consume the same rows in the same aggregate, then unnest
                // together so overlapping findings still compete for each event.
                witnessRows = $"""
                    select h.finding_id,h.priority,h.domain_id,h.event_kind as event_id,h.source,h.method,h.outcome,
                           (h.method->>'$server_id')::bigint as server_id,h.method->>'$channel' as channel,
                           h.method->>'$provider' as provider_name,jsonb_build_object('Workstation',h.fields->>'Workstation',
                           'SourceAddress',case when h.event_kind=5156 then h.fields->>'SourceAddress' end) as fields,
                           array_agg(h.event_id) as ids,array_agg(h.time_created_utc) as stamps
                    from journal_exact_copies h where {retained}
                    group by h.finding_id,h.priority,h.domain_id,h.event_kind,h.source,h.method,h.outcome,h.fields->>'Workstation',
                         case when h.event_kind=5156 then h.fields->>'SourceAddress' end
                    """;
            }
            // JournalOutcome only classifies native Security events. The logon
            // kinds exclude process creation, so no service filter is needed here.
            string witnessIdentity = groupWitnesses ? "event.ids,event.stamps" :
                "event.id,event.time_created_utc,event.summary_key,event.event_count,event.first_seen_utc,event.last_seen_utc";
            string witnessSource = groupWitnesses ? $"from journal_problem_inputs event\n{RecorderJoin}" :
                ScopedSource("journal_problem_inputs") + "\ncross join lateral (select coalesce(nullif(event.computer,''),server.hostname) as computer) origin";
            string witnessProjection = $"""
                select event.finding_id,event.priority,event.event_id,{witnessIdentity},event.server_id,event.channel,event.provider_name,
                    {outcome} as journal_result,
                    {(accounts ? $"array[inputs.ip,inputs.client,inputs.network,{StoredAddressFallback}]" : "null::text[]")} as address_inputs
                    {(overview.ShowAttempts ? ", coalesce(local_account.display_name,subjects.account) as journal_account, "
                        + "coalesce(nullif(event.computer,''),server.hostname) as journal_computer" : "")}
                {witnessSource}
                {(overview.ShowAttempts ? SubjectJoin(accounts, workstation) + "\n" + LocalAccountJoin(accounts)
                    : "cross join lateral (select event.event_id as native_code) native")}
                {(accounts ? AddressInputs : "")}
                {where}
                """;
            if (groupWitnesses)
                witnessProjection = $"""
                    select grouped.*,k.id,k.at as time_created_utc,k.at as first_seen_utc,k.at as last_seen_utc,
                           ''::text as summary_key,1::bigint as event_count
                    from ({witnessProjection} offset 0) grouped
                    cross join lateral unnest(grouped.ids,grouped.stamps) k(id,at)
                    """;
            int problemIdsIndex = sql.Values.Count;
            string problemIds = sql.Parameter(Array.Empty<long>());
            var (overviewSql, visible) = await OverviewSqlAsync(db, sql, overview, identity, start, end, from, to, ct, resultParameter, where,
                overviewStorage.Flag("changes"), problemIds, witnessRows, witnessProjection, overviewSources, ScopedSource,
                coverHotLogons, scope, overviewDomain, overviewArchive, sourceBoundary);
            if (options.Part == JournalPart.OverviewSummary)
            {
                var totals = (await db.QueryAsync(overviewSql + "select * from journal_overview_meta", sql.Values, ct)).Single();
                totals["items"] = new JsonArray();
                totals["state"] = "empty";
                totals["limits"] = new JsonObject { ["rows"] = limit };
                return totals;
            }
            string problemLimit = sql.Parameter(limit + 1);
            overviewMetadata = (await db.QueryAsync(overviewSql + OverviewMetadataSql(after, problemLimit, overview.ShowAttempts, batchPage, deferOverview),
                sql.Values, ct)).Single();
            sql.Values[problemIdsIndex] = overviewMetadata.Array("problem_ids").Select(id => id!.GetValue<long>()).ToArray();
            string problemPage = sql.Parameter(overviewMetadata.Array("problem_items").ToJsonString());
            string eligibility = resultParameter is null ? visible
                : $"{visible} and ({JournalOutcome("event.channel", "event.provider_name", "event.event_id", "event.outcome")})={resultParameter}";
            // PostgreSQL fills each ordered CTE on demand. A larger prefix
            // replays the buffered tuples and continues the same source scan.
            var slices = overviewSources.Select((part, i) =>
            {
                bool exact = part.Contains(" h where ", StringComparison.Ordinal);
                string order = $"event_source.time_created_utc desc,event_source.{(exact ? "id" : "summary_key")} desc";
                string cursorWhere = seekTime is null ? "" : exact
                    ? $"where event_source.time_created_utc<={seekTime} and (event_source.time_created_utc,event_source.id)<({seekTime},@p{index + 1})"
                    : after.Replace("event.", "event_source.", StringComparison.Ordinal) + $" and event_source.time_created_utc<={seekTime}";
                return $"""
                    journal_feed_{i} as materialized (
                    select event_source.* from ({part}) event_source
                    cross join lateral (
                        select 1
                        {ScopedSource("(select event_source.*)")}
                        {eventWhere} and {eligibility}
                        offset 0
                    ) candidate
                    {cursorWhere}
                    order by {order})
                    """;
            });
            // A cold range cannot contribute if the last hot row in this
            // prefix is already newer. Check again on every recursive refill.
            var prefixes = overviewSources.Select((part, i) =>
            {
                int range = i - (overviewSources.Length - coldRanges.Length);
                string? until = range >= 0 ? coldRanges[range].To
                    : part.Contains("from event_cold_daily d", StringComparison.Ordinal) ? sourceBoundary : null;
                string count = until is null ? "step.fetch_count" : $"""
                    case when (select time_created_utc>={until} from journal_feed_0
                               offset step.fetch_count-1 limit 1) then 0 else step.fetch_count end
                    """;
                return $"(select * from journal_feed_{i} limit {count})";
            });
            string candidateRows = batchPage ? "(" + BatchInputs("select * from journal_overview_candidates") + ")"
                : "journal_overview_candidates";
            overviewInputs = $"""
                with recursive journal_overview_problems as (
                    select (payload->>'time_created_utc')::timestamptz as time_created_utc,
                        payload->>'summary_key' as summary_key,payload
                    from jsonb_array_elements({problemPage}::jsonb) rows(payload)
                ),
                {string.Join(",\n", slices)}
                """;
            statement = $"""
                with journal_overview_candidates as materialized (
                    select * from ({string.Join("\nunion all\n", prefixes)}) event
                    order by time_created_utc desc,coalesce(id,0) desc,summary_key desc limit step.fetch_count
                ), journal_overview_resolved as (
                    select *,{service} as journal_service
                    from ({ResolveRows(candidateRows, "")}) scoped
                ), journal_overview_window as materialized (
                    select * from journal_overview_resolved event
                    where {OverviewFloor}
                    order by time_created_utc desc,coalesce(id,0) desc,summary_key desc limit step.fetch_count
                )
                """;
            population = "journal_overview_window";
        }
        // Exact totals and column variation require a separate full-period read.
        bool metadata = options.Overview is null && !pageOnly && options.Expand is null && options.Before is null;
        bool includeTotals = metadata && security;
        if (pairActions) statement += searchKinds?.Length == 1 ? NoPairs : PairMatches(servicePage, population, numericSummary, numericSummary && !authSummary);
        HashSet<(long Server, string Channel)>? allowedOrigins = null;
        HashSet<string>? originChannels = null;
        Dictionary<long, int>? nonOpenFindings = null;
        bool hideChecked = false;
        bool anyOpenFindings = false;
        string? hideOpenIds = null, hideScopeIds = null, hideScopeChannels = null;
        if (hideAccess is not null)
        {
            long[]? domains;
            try { domains = new ProblemAccess(hideAccess).Scope("security.queue").Domains(); }
            catch (ProblemException) { domains = []; }
            hideChecked = true;
            if (domains is null || domains.Length > 0)
            {
                string domainFilter = domains is null ? "null" : "@p0";
                var lookup = (await db.QueryAsync($"""
                    select
                        (select coalesce(jsonb_agg(jsonb_build_object(
                            'server_id',server.id,'domain_id',server.domain_id,'channel',channel.value)),'[]'::jsonb)
                         from servers server cross join storage_v2_channel channel) as origins,
                        (select coalesce(jsonb_agg(jsonb_build_object(
                            'id',findings.id,
                            'priority',case findings.severity when 'critical' then 0 when 'high' then 1 when 'medium' then 2 else 3 end,
                            'open',({ProblemRepository.EffectiveStatus}) in ('new','confirmed','repeated','active','review'))),'[]'::jsonb)
                         from findings_active findings
                         left join lateral (
                             select state,expires_at from semantic_suppressions
                             where finding_id=findings.id and kind='risk_acceptance' order by id desc limit 1
                         ) risk on true
                         where {EventsJournalReader.ProblemLinkVisibility(domainFilter)}) as findings
                    """, domains is null ? [] : [domains], ct)).Single();
                var origins = lookup.Array("origins").OfType<JsonObject>().ToArray();
                originChannels = origins.Select(row => row.Text("channel")).ToHashSet(StringComparer.Ordinal);
                var allowed = origins.Where(row => EventsJournalReader.CanReadExact(hideAccess,
                    row.Number("domain_id"), row.Number("server_id"), row.Text("channel")))
                    .Select(row => (Server: row.Number("server_id"), Channel: row.Text("channel"))).ToArray();
                allowedOrigins = allowed.ToHashSet();
                var visibleFindings = lookup.Array("findings").OfType<JsonObject>().ToArray();
                long[] openFindingIds = visibleFindings.Where(row => row.Flag("open"))
                    .Select(row => row.Number("id")).ToArray();
                anyOpenFindings = openFindingIds.Length > 0;
                nonOpenFindings = visibleFindings.Where(row => !row.Flag("open"))
                    .ToDictionary(row => row.Number("id"), row => (int)row.Number("priority"));
                if (allowed.Length > 0 && openFindingIds.Length > 0)
                {
                    hideOpenIds = sql.Parameter(openFindingIds);
                    hideScopeIds = sql.Parameter(allowed.Select(origin => origin.Server).ToArray());
                    hideScopeChannels = sql.Parameter(allowed.Select(origin => origin.Channel).ToArray());
                    statement += $"""
                        , open_problem_evidence as materialized (
                            select distinct event.id,event.time_created_utc
                            from candidates event
                            join unnest({hideScopeIds}::bigint[],{hideScopeChannels}::text[]) allowed(server_id,channel)
                                on (allowed.server_id,allowed.channel)=(event.server_id,event.channel)
                            where exists (
                                select 1 from finding_event_copies337 copy
                                where copy.finding_id=any({hideOpenIds}::bigint[])
                                  and copy.time_created_utc>={from} and copy.time_created_utc<{to}
                                  and copy.time_created_utc=event.time_created_utc
                                  and copy.event_id=event.id
                            )
                            {(servicePage ? pairActions
                                ? "and (event.journal_service or (event.id,event.time_created_utc) in (select companion_id,companion_time from pairs where primary_service))"
                                : "and event.journal_service" : "")}
                        ),
                        hidden_events as materialized (
                            select distinct id,time_created_utc from (
                                select id,time_created_utc from open_problem_evidence
                                {(pairActions ? """
                                union all
                                select pairs.companion_id,pairs.companion_time
                                from pairs join open_problem_evidence evidence on evidence.id=pairs.primary_id
                                    and evidence.time_created_utc=pairs.primary_time
                                union all
                                select pairs.primary_id,pairs.primary_time
                                from pairs join open_problem_evidence evidence on evidence.id=pairs.companion_id
                                    and evidence.time_created_utc=pairs.companion_time
                                """ : "")}
                            ) hidden
                        ),
                        admitted as {(includeTotals && !numericSummary ? "materialized " : "not materialized ")}(
                            select * from candidates event
                            where not exists(select 1 from hidden_events hidden where hidden.id=event.id and hidden.time_created_utc=event.time_created_utc)
                        )
                        """;
                    population = "admitted";
                }
            }
            else
            {
                allowedOrigins = [];
                originChannels = [];
                nonOpenFindings = [];
            }
        }
        string serviceColumn = pairActions && !validationSummary ? "action_service" : "journal_service";
        string categoryWhere = options.View switch
        {
            "all" when options.Before is null && options.Finding is null && !ShowsService(options) && search.Length == 0 => $"where not {serviceColumn}",
            "authentication" => $"where journal_category='authentication' and not {serviceColumn}",
            "failures" => "where " + Failure,
            "service" => $"where {serviceColumn}",
            _ when Views.ContainsKey(options.View) => "where journal_category=" + sql.Parameter(options.View),
            _ => "",
        };
        if (validationSummary)
        {
            // Different inputs can resolve to the same account and workstation.
            // Union their buckets only for rows eligible for repeat collapse.
            string key = groupRepeats ? $"case {ValidationRepeat(hasNativeSecurity: true, omitBucket: true)} end" : "null::text[]";
            statement += $"""
                , visible as (
                    select {VisibleBucketCount("coalesce(rolled_groups,1)")} as visible_rows
                    from (select id,event_count,buckets,{(hourlyValidation ? "rolled_groups" : "null::bigint as rolled_groups")},{key} as repeat_key from candidates {categoryWhere}) keyed
                    group by repeat_key
                )
                """;
        }
        else if (options.Before is { } before)
        {
            // Compare stored account identities inside the anchor's domain.
            string accountMatch = accounts ? $"""
                {Fold("peer.journal_account")}={Fold("anchor.journal_account")}
                or peer.journal_account_sid=anchor.journal_account_sid
                """ : "false";
            string computerMatch = technical ? "nullif(lower(peer.journal_computer),'')=nullif(lower(anchor.journal_computer),'')" : "false";
            string addressMatch = accounts ? "peer.journal_address=anchor.journal_address" : "false";
            statement += $"""
                , anchor as materialized (select * from {population} where id={sql.Parameter(before)}),
                earlier as (
                    select peer.*,({accountMatch}) is true as journal_account_match,
                           count(*) over repeats as group_count,
                           min(peer.first_seen_utc) over repeats as group_start,
                           max(peer.last_seen_utc) over repeats as group_end,
                           row_number() over repeats as previous_rank
                    from {population} peer cross join anchor
                    where peer.domain_id=anchor.domain_id
                      and peer.time_created_utc<anchor.time_created_utc
                      and ({computerMatch} or {accountMatch} or {addressMatch})
                    window repeats as (partition by peer.server_id,peer.channel,peer.provider_name,peer.event_id,
                               lower(peer.journal_account),peer.journal_account_sid,lower(peer.journal_initiator),
                               case when peer.journal_process_context is not null then nullif(peer.target,'S-1-0-0') else peer.target end,
                               peer.journal_process_context,peer.journal_address,
                               peer.journal_workstation,peer.journal_process,peer.journal_parent_process,peer.journal_status,peer.journal_substatus,
                               peer.journal_logon_type,peer.journal_result,peer.summary_key,floor(extract(epoch from peer.time_created_utc)/600)
                               order by peer.time_created_utc desc,peer.id desc rows between unbounded preceding and unbounded following)
                ),
                visible as (select *,false as journal_expandable from earlier where previous_rank=1)
                """;
        }
        else if (pairActions)
        {
            // A 4624 can only be the primary witness. For its exact summary the
            // visible actions are already known after admission. Only the source
            // totals also need the companion rows and their service classification.
            bool primarySummary = numericSummary && searchCode == 4624;
            string pairedSearch = primarySummary ? "where candidate.journal_search_match or pairs.search_match"
                : search.Length > 0 ? """
                where candidate.journal_search_match or pairs.search_match
                   or exists(select 1 from pairs primary_pair where primary_pair.primary_id=candidate.id
                             and primary_pair.primary_time=candidate.time_created_utc and primary_pair.search_match)
                """ : "";
            string selected = primarySummary
                ? $"select *,false as is_companion from {population} where journal_search_match"
                : $"select * from classified {categoryWhere}";
            statement += $"""
                , classified as not materialized (
                    select candidate.*,coalesce(pairs.primary_service,candidate.journal_service) as action_service,
                           pairs.companion_id is not null as is_companion
                    from {population} candidate left join pairs on pairs.companion_id=candidate.id
                        and pairs.companion_time=candidate.time_created_utc
                    {pairedSearch}
                ),
                selected as ({selected})
                """;
            if (!keySummary || groupRepeats)
                statement += PairedActions(stationActivity, groupRepeats,
                    options.View == "service" || options.Finding is not null && options.View == "all", numericSummary, textSummary, compact,
                    includeValidation: authSummary);
            population = "classified";
            if (keySummary)
                // A null key is one independent action, not one shared group.
                statement += groupRepeats ? $"""
                    , visible as (
                        select {(compact ? VisibleBucketCount("1") : "case when repeat_key is null then count(*) else 1 end")} as visible_rows
                        from actions group by repeat_key
                    )
                    """ : ", visible as (select coalesce(sum(case when id is null then 1 else event_count end),0)::bigint as visible_rows from selected where not is_companion)";
            else if (options.Expand is { } expand)
                statement += $"""
                    , anchor as materialized (
                        select id,repeat_key from actions where id={sql.Parameter(expand)} limit 1
                    ),
                    expanded_ids as materialized (
                        select unnest(array[member.id,member.companion_id]) as id
                        from actions member
                        where member.repeat_key=(select repeat_key from anchor)
                           or (member.repeat_key is null and member.id=(select id from anchor))
                    )
                    , visible as (
                        select member.*,false as journal_expandable
                        from selected member
                        where member.id in (select id from expanded_ids)
                    )
                    """;
            else if (options.SourceExport)
                statement += ", visible as (select *,false as journal_expandable from selected)";
            else if (!groupRepeats)
                statement += """
                    , visible as (
                        select *,companion_id is not null as journal_expandable,
                            case when companion_id is null then 1 else 2 end as source_count,
                            journal_initiator as group_initiator,journal_computer as group_computer
                        from actions
                    )
                    """;
            else
                statement += """
                    , repeat_groups as (
                        select repeat_key,min(least(time_created_utc,companion_time)) as group_start,
                               max(greatest(time_created_utc,companion_time)) as group_end,
                               count(*) as group_count,max(time_created_utc) as group_anchor_time,
                               count(*) + count(companion_id) as source_count,
                               count(journal_initiator)=count(*) and min(lower(journal_initiator))=max(lower(journal_initiator)) as same_initiator,
                               min(lower(journal_computer))=max(lower(journal_computer)) as same_computer,
                               min(coalesce(journal_status,''))=max(coalesce(journal_status,''))
                                 and min(coalesce(journal_substatus,''))=max(coalesce(journal_substatus,'')) as same_status,
                               case when min(action_workstation)=max(action_workstation)
                                    then min(action_workstation) end as group_workstation
                        from actions where repeat_key is not null group by repeat_key
                    ),
                    -- Resolve timestamp ties only among the newest actions.
                    -- Never sort the full payload of every repeat in a burst.
                    visible as (
                        (select distinct on (a.repeat_key) a.*,g.group_start,g.group_end,g.group_count,g.source_count,
                                case when g.same_initiator then a.journal_initiator end as group_initiator,
                                case when g.same_computer then a.journal_computer end as group_computer,
                                not g.same_computer as group_multiple_computers,g.group_workstation,
                                g.same_status,g.source_count>1 as journal_expandable
                         from repeat_groups g join actions a on a.repeat_key=g.repeat_key and a.time_created_utc=g.group_anchor_time
                         order by a.repeat_key,a.id desc)
                        union all
                        select *,null,null,1,case when companion_id is null then 1 else 2 end,
                               journal_initiator,journal_computer,false,action_workstation,true,companion_id is not null
                        from actions where repeat_key is null
                    )
                    """;
        }
        else
            statement += $", visible as (select *,false as journal_expandable from {population} {categoryWhere})";

        sql.Predicates.Clear();
        int cursorIndex = sql.Values.Count;
        if (overview is null && query.TryGetValue("cursor", out var cursor))
            sql.Interactive(Dataset, new Dictionary<string, string> { ["cursor"] = cursor }, 90);
        var cursorTime = sql.Values.Count > cursorIndex ? (DateTimeOffset?)sql.Values[cursorIndex] : null;
        int windowIndex = sql.Values.Count;
        if (pageOnly && options.Expand is null)
        {
            sql.Add("event.time_created_utc>=", start);
            sql.Add("event.time_created_utc<", end);
        }
        if (overview is null)
            after = sql.Predicates.Count > 0 ? "where " + string.Join(" and ", sql.Predicates) : "";
        string counts = "null::jsonb";
        string eventCount = "null::numeric";
        if (includeTotals && authSummary)
        {
            if (options.EventCode is { } filterCode && Views["authentication"].Contains(filterCode))
            {
                statement += """
                    , non_auth_totals as (
                        select 0::numeric as all_count,0::numeric as accounts_count,0::numeric as groups_count,
                               0::numeric as audit_count,0::numeric as failures_count,0::numeric as service_count
                    )
                    """;
            }
            else
            {
                string exactFilter = options.EventCode is { } ec ? $"h.event_kind={sql.Parameter(ec)} and " : "";
                string nonAuthCondition = $"{exactFilter}not (h.event_kind=any({authKinds!})) and ";
                string nonAuthDailyCondition = $"{dailyDomainFocus}not (d.event_kind=any({authKinds!})) and ";
                var nonAuthSources = EntityShortSql.Sources(sourceBoundary, daily: start < boundary, journalSearch: false)
                    .Select(part => part
                        .Replace("from event_hot h where ", $"from event_hot h where h.time_created_utc>={from} and h.time_created_utc<{to} and {domainFocus}{nonAuthCondition}", StringComparison.Ordinal)
                        .Replace("from event_cold_facts h where ", $"from event_cold_facts h where h.time_created_utc>={from} and h.time_created_utc<{to} and {domainFocus}{nonAuthCondition}", StringComparison.Ordinal)
                        .Replace("from event_cold_daily d where ", $"from event_cold_daily d where {dateRange}{nonAuthDailyCondition}", StringComparison.Ordinal)
                        .Replace(EntityShortSql.ColdFactVisibility(sourceBoundary), coldDuplicate, StringComparison.Ordinal))
                    .ToArray();
                var nonAuthFilters = new List<string>();
                if (resultParameter is not null) nonAuthFilters.Add($"journal_result={resultParameter}");
                if (hideOpenIds is not null)
                    nonAuthFilters.Add($"""
                        not (id is not null
                             and exists(select 1 from unnest({hideScopeIds}::bigint[],{hideScopeChannels}::text[]) allowed(server_id,channel)
                                        where (allowed.server_id,allowed.channel)=(non_auth_scoped.server_id,non_auth_scoped.channel))
                             and exists(select 1 from finding_event_copies337 copy
                                        where copy.finding_id=any({hideOpenIds}::bigint[])
                                          and copy.time_created_utc>={from} and copy.time_created_utc<{to}
                                          and copy.time_created_utc=non_auth_scoped.time_created_utc
                                          and copy.event_id=non_auth_scoped.id))
                        """);
                string nonAuthWhere = nonAuthFilters.Count > 0 ? "where " + string.Join(" and ", nonAuthFilters) : "";
                statement += $"""
                    , non_auth_events as (
                        {string.Join("\nunion all\n", nonAuthSources.Select(part => $"({part})"))}
                    ),
                    non_auth_scoped as (
                        select event.id,event.time_created_utc,event.event_id,event.server_id,event.channel,event.provider_name,
                               event.event_count,{JournalOutcome("event.channel", "event.provider_name", "event.event_id", "event.outcome")} as journal_result
                        {ScopedSource("non_auth_events")}
                        {(options.Computer is not null ? "cross join lateral (select coalesce(nullif(event.computer,''),server.hostname) as computer) origin" : "")}
                        {eventWhere}
                    ),
                    non_auth_totals as (
                        select coalesce(sum(event_count) filter (where not ({fixedService})),0) as all_count,
                               coalesce(sum(event_count) filter (where event_id=any({sql.Parameter(Views["accounts"])})),0) as accounts_count,
                               coalesce(sum(event_count) filter (where event_id=any({sql.Parameter(Views["groups"])})),0) as groups_count,
                               coalesce(sum(event_count) filter (where event_id=any({sql.Parameter(Views["audit"])})),0) as audit_count,
                               coalesce(sum(event_count) filter (where event_id=4740 and journal_result='failure'),0) as failures_count,
                               coalesce(sum(event_count) filter (where ({fixedService})),0) as service_count
                        from non_auth_scoped
                        {nonAuthWhere}
                    )
                    """;
            }
            statement += $"""
                , totals as (
                    select auth.total_count+non_auth.all_count+non_auth.service_count as total_count,
                           auth.all_count+non_auth.all_count as all_count,
                           auth.authentication_count,
                           non_auth.accounts_count,
                           non_auth.groups_count,
                           non_auth.audit_count,
                           auth.failures_count+non_auth.failures_count as failures_count,
                           auth.service_count+non_auth.service_count as service_count
                    from (
                        select coalesce(sum(event_count),0) as total_count,
                               coalesce(sum(event_count) filter (where not {serviceColumn}),0) as all_count,
                               coalesce(sum(event_count) filter (where journal_category='authentication' and not {serviceColumn}),0) as authentication_count,
                               coalesce(sum(event_count) filter (where {Failure}),0) as failures_count,
                               coalesce(sum(event_count) filter (where {serviceColumn}),0) as service_count
                        from {population}
                    ) auth
                    cross join non_auth_totals non_auth
                )
                """;
            eventCount = "totals.authentication_count";
            counts = "jsonb_build_object(" + string.Join(",", new[] { "authentication", "accounts", "groups", "audit", "all", "failures", "service" }.Select(key => $"'{key}',totals.{key}_count")) + ")";
        }
        else if (includeTotals)
        {
            if (hourlySingle)
            {
                statement += $"""
                    , single_counts as (
                        select event.event_kind as event_id,event.events as event_count,event.result as journal_result,
                               event.service as action_service
                        from public.journal_codes629 event join journal_hours using(hour,bucket)
                        join servers server on server.id=event.server_id and server.domain_id=event.domain_id
                        cross join lateral (select 'Security'::text as value) channel
                        {scope}{(scope.Length == 0 ? " where " : " and ")} event.event_kind={singleKind}
                        {(overviewDomain is null ? "" : $"and (event.domain_id={overviewDomain} or (server.role='workstation' and event.workstation and event.domain_id in {archivedWorkstationDomains}))")}
                        {(resultParameter is null ? "" : $"and event.result={resultParameter}")}
                    ), period_counts as (
                        select event_id,event_count,journal_result,action_service,journal_category from classified
                        union all
                        select *,{category} as journal_category from single_counts
                    )
                    """;
                population = "period_counts";
            }
            // Counts cover the admitted candidates before grouping or applying the page cursor.
            string all = options.Finding is null && !ShowsService(options) && search.Length == 0 ? $"not {serviceColumn}" : "true";
            var predicates = Views.Keys.ToDictionary(key => key, key => $"journal_category='{key}'");
            predicates["all"] = all;
            predicates["authentication"] += $" and not {serviceColumn}";
            predicates["failures"] = Failure;
            predicates["service"] = serviceColumn;
            string sums = string.Join(",", predicates.Select(entry =>
                $"coalesce(sum(event_count) filter (where {entry.Value}),0) as {entry.Key}_count"));
            statement += $", totals as (select coalesce(sum(event_count),0) as total_count,{sums} from {population})";
            eventCount = predicates.ContainsKey(options.View) ? $"totals.{options.View}_count" : "totals.total_count";
            counts = "jsonb_build_object(" + string.Join(",", predicates.Keys.Select(key => $"'{key}',totals.{key}_count")) + ")";
        }
        else if (metadata)
            eventCount = $"(select coalesce(sum(event_count),0) from candidates {categoryWhere})";
        string priority = options.Before.HasValue ? "journal_account_match desc," : "";
        bool pairedRows = pairActions && options.Expand is null && !options.SourceExport;
        bool noVisibleFindingLinks = hideChecked && (nonOpenFindings is null || nonOpenFindings.Count == 0);
        bool includeMembers = pairedRows && options.Finding is null && (stationActivity || !noVisibleFindingLinks);
        string memberLookup = includeMembers ? $"""
            , page_actions as (
                {(groupRepeats ? """
                select anchor.id as anchor_id,anchor.time_created_utc as anchor_time,
                       action.id,action.time_created_utc,action.companion_id,action.companion_time,action.server_id
                from page anchor join actions action on action.repeat_key=anchor.repeat_key
                where anchor.journal_expandable
                union all
                """ : "")}
                select id as anchor_id,time_created_utc as anchor_time,id,time_created_utc,companion_id,companion_time,server_id from page
                where repeat_key is null and companion_id is not null
            ),
            page_members as materialized (
                select anchor_id,anchor_time,jsonb_agg(jsonb_build_array(member.id,server_id) order by member.id,server_id) as members
                from page_actions cross join lateral unnest(array[id,companion_id]) member(id)
                where member.id is not null
                group by anchor_id,anchor_time
            )
            """ : "";
        string shape = overview is not null ? "(select count(*) from journal_overview_window) as fetched"
            : options.Overview is not null || pageOnly && options.Expand is null ? "null::bigint as filtered_count"
            : hourlySingle ? $"""
                ((select {(keySummary ? "coalesce(sum(visible_rows),0)" : "count(*)")} from visible)
                    + (select coalesce(sum(event_count),0) from single_counts))::bigint as filtered_count
                """
            : validationSummary || keySummary ? "coalesce(sum(visible_rows),0)::bigint as filtered_count from visible"
            : "count(*) as filtered_count from visible";
        int limitIndex = sql.Values.Count;
        string? overviewPageLimit = null;
        if (overview is not null)
        {
            string pageLimit = sql.Parameter(limit + 1);
            overviewPageLimit = pageLimit;
            after += (after.Length == 0 ? "where " : " and ") + OverviewFloor;
            statement += OverviewPageSql(after, pageLimit, memberLookup);
            shape += $"""
                ,(select count(*) from page_keys) as item_count,
                (select to_jsonb(k) from page_keys k order by time_created_utc desc,coalesce(id,0) desc,summary_key desc
                 offset ({pageLimit}-2) limit 1) as anchor
                """;
            if (includeMembers)
                shape += $"""
                    ,
                    exists (
                        select 1
                        from (select * from page_keys order by time_created_utc desc,coalesce(id,0) desc,summary_key desc
                              offset ({pageLimit}-2) limit 1) boundary
                        join page anchor on (anchor.time_created_utc,anchor.id,anchor.summary_key)
                            >=(boundary.time_created_utc,coalesce(boundary.id,0),boundary.summary_key)
                        join page_actions action on action.anchor_id=anchor.id and action.anchor_time=anchor.time_created_utc
                        where (action.time_created_utc,action.id)<(boundary.time_created_utc,coalesce(boundary.id,0))
                           or (action.companion_time,action.companion_id)<(boundary.time_created_utc,coalesce(boundary.id,0))
                    ) as crosses_page
                    """;
            else shape += ",false as crosses_page";
        }
        else if (!summaryOnly)
            statement += $"""
            , page as (
                select event.* from visible event {after}
                order by {priority}event.time_created_utc desc,coalesce(event.id,0) desc,event.summary_key desc limit {sql.Parameter(limit + 1)}
            )
            {memberLookup}
            """;
        string computers = validationSummary ? $"""
            ,(select jsonb_agg(jsonb_build_array(journal_computer,n)) from (
                select journal_computer,sum(event_count) as n from candidates {categoryWhere}
                group by journal_computer
            ) hosts) as computers
            """ : "";
        statement += $"""
            , shape as (
                select {shape}
            ),
            meta as (
                select shape.*,
                       {eventCount} as journal_event_count,
                       {counts} as journal_counts{computers}
                from shape {(includeTotals ? "cross join totals" : "")}
            )
            """;
        statement += "\n" + (overview is not null ? OverviewResultSql(includeMembers, overviewPageLimit!) : summaryOnly ? "select meta.* from meta" : $"""
            select meta.*,(
                select coalesce(jsonb_agg(
                    (to_jsonb(page)-array['repeat_key','journal_account_sid','journal_account_match','journal_service','action_service','is_companion','journal_search_match','journal_process','journal_parent_process','journal_process_context','journal_service_change','companion_time','previous_rank','action_key','bucket','service_boundary'])
                    {(includeMembers ? "||jsonb_build_object('_journal_members',page_members.members)" : "")}
                    {(identity && options.Finding is not null ? """
                    ||jsonb_build_object('event_link_available',
                        exists(select 1 from public.event_hot h where h.event_id=page.id and h.time_created_utc=page.time_created_utc)
                        or exists(select 1 from public.event_cold_facts f where f.event_id=page.id and f.time_created_utc=page.time_created_utc))
                    """ : "")}
                    order by {priority}page.time_created_utc desc,coalesce(page.id,0) desc,page.summary_key desc
                ),'[]'::jsonb) from page {(includeMembers ? "left join page_members on page_members.anchor_id=page.id and page_members.anchor_time=page.time_created_utc" : "")}
            ) as items from meta
            """);
        JsonObject meta = new();
        JsonObject[] rows;
        JsonObject? overviewNext = null;
        if (pageOnly)
        {
            // PostgreSQL can estimate one pair key for thousands of logons.
            // Avoid rescanning pair_keys and choices for every witness even
            // when the page must retain process events for evidence checks.
            bool hotIpRows = pairActions && exactIp is not null && plainFeed && options.Collapse && options.Part == JournalPart.Rows
                && start >= boundary && end - start <= TimeSpan.FromDays(1);
            if (pairActions && (unfilteredPage || hotIpRows
                || hideOpenIds is not null && !stationPage && options.View is "authentication" or "failures"))
                await db.QueryAsync("set local enable_nestloop=off" + (excludeProcesses ? "; set local work_mem='16MB'" : ""), [], ct);
            rows = await ReadWindowsAsync(db, statement, sql.Values, start, end, boundary, cursorTime, options, stationPage, pairActions,
                pageLogonKinds, scanStartIndex, windowIndex, limitIndex, limit + 1, searchKinds, countedFailures,
                indexedSearch ? search : "", exactIp, hotIpRows, excludeProcesses, longSearch ? searched : null,
                technical, accounts, recorderIdsForFilter, networkEvents, networkDomains, networkServers, ct);
        }
        else if (overview is not null)
        {
            string pageStatement = OverviewPagingSql(overviewInputs, statement, overviewPageLimit!);
            meta = (await db.QueryAsync(pageStatement, sql.Values, ct)).Single();
            rows = meta.Array("items").OfType<JsonObject>().ToArray();
            if (meta["cursor_row"] is JsonObject anchor)
                overviewNext = EventReadService.ShortCursor(anchor);
        }
        else
        {
            // The channel and provider are extracted from JSON. Their combined
            // selectivity can leave a one-row estimate for thousands of session
            // witnesses, causing repeated full scans of the materialized pairs.
            // Restrict the planner change to this transaction's paired summary.
            if (filtered && pairActions && summaryOnly || textSummary || authSummary || numericSummary && searchCode is 4624 or 4672)
                await db.QueryAsync("set local enable_nestloop=off", [], ct);
            // Hash repeat inputs instead of sorting a day's JSON payloads on disk.
            // A validation day can also have thousands of distinct principals.
            // Keep the partial hashes in memory and join the domain once.
            if (validationSummary)
                await db.QueryAsync("set local work_mem='16MB'; set local enable_sort=off; set local enable_incremental_sort=off" + (hourlyValidation ? "" : "; set local enable_nestloop=off"), [], ct);
            else if (compact)
                await db.QueryAsync("set local enable_sort=off; set local enable_incremental_sort=off; set local join_collapse_limit=1", [], ct);
            meta = (await db.QueryAsync(statement, sql.Values, ct)).Single();
            rows = meta.Array("items").OfType<JsonObject>().ToArray();
        }
        bool more = (overviewNext is not null || rows.Length > limit) && security && !options.Before.HasValue &&
            (identity || rows[limit - 1]["day"] is not null);
        var pageRows = rows.Take(limit).ToArray();
        Dictionary<JsonObject, long>? resolvedLinks = null;
        bool linksResolved = false;
        if (hideChecked && identity && security && technical)
        {
            bool noVisibleFindings = !anyOpenFindings && (nonOpenFindings is null || nonOpenFindings.Count == 0);
            bool allRowsCovered = noVisibleFindings || pageRows.All(storedRow =>
                storedRow["journal_problem"] is not null || storedRow.Flag("journal_failed_logon_count")
                || storedRow["id"] is null
                || originChannels!.Contains(storedRow.Text("channel"))
                || !EventsJournalReader.CanReadExact(hideAccess!, storedRow.Number("domain_id"), storedRow.Number("server_id"), storedRow.Text("channel")));
            if (allRowsCovered)
            {
                linksResolved = true;
                if (nonOpenFindings is { Count: > 0 })
                {
                    var rowEvidence = new Dictionary<JsonObject, HashSet<long>>(ReferenceEqualityComparer.Instance);
                    foreach (var storedRow in pageRows)
                    {
                        if (storedRow["journal_problem"] is not null || storedRow.Flag("journal_failed_logon_count")
                            || storedRow["id"] is null) continue;
                        long id = storedRow.Number("id");
                        long serverId = storedRow.Number("server_id");
                        string channel = storedRow.Text("channel");
                        var ids = new HashSet<long>();
                        if (id > 0 && allowedOrigins!.Contains((serverId, channel))) ids.Add(id);
                        if (storedRow["_journal_members"] is JsonArray members)
                            foreach (var member in members.OfType<JsonArray>())
                                if (member.Count == 2 && member[0] is not null && member[1] is not null)
                                {
                                    long memberId = member[0]!.GetValue<long>();
                                    long memberServer = member[1]!.GetValue<long>();
                                    if (memberId > 0 && allowedOrigins!.Contains((memberServer, channel))) ids.Add(memberId);
                                }
                        if (ids.Count > 0) rowEvidence.Add(storedRow, ids);
                    }
                    if (rowEvidence.Count > 0)
                    {
                        long[] eventIds = rowEvidence.Values.SelectMany(group => group).Distinct().ToArray();
                        long[] candidateFindingIds = nonOpenFindings.Keys.ToArray();
                        var copyLinks = await db.QueryAsync("""
                            select distinct event_id,finding_id
                            from finding_event_copies337
                            where event_id=any(@p0) and finding_id=any(@p1)
                            """, [eventIds, candidateFindingIds], ct);
                        var bestByEvent = new Dictionary<long, (long Id, int Priority)>();
                        foreach (var link in copyLinks)
                        {
                            long linkedEventId = link.Number("event_id");
                            long findingId = link.Number("finding_id");
                            if (!nonOpenFindings.TryGetValue(findingId, out int findingPriority)) continue;
                            if (!bestByEvent.TryGetValue(linkedEventId, out var current)
                                || findingPriority < current.Priority
                                || (findingPriority == current.Priority && findingId > current.Id))
                                bestByEvent[linkedEventId] = (findingId, findingPriority);
                        }
                        if (bestByEvent.Count > 0)
                        {
                            resolvedLinks = new Dictionary<JsonObject, long>(ReferenceEqualityComparer.Instance);
                            foreach (var (storedRow, group) in rowEvidence)
                            {
                                var winner = group.Where(bestByEvent.ContainsKey).Select(id => bestByEvent[id])
                                    .DefaultIfEmpty().MinBy(link => (link.Priority, -link.Id));
                                if (winner.Id > 0) resolvedLinks.Add(storedRow, winner.Id);
                            }
                        }
                    }
                }
            }
        }
        var items = Nodes(pageRows.Select(storedRow =>
        {
            if (storedRow["journal_problem"] is not null) return storedRow.Copy();
            var sourceRow = storedRow.Copy();
            bool grouped = storedRow.Flag("journal_expandable");
            if (grouped || options.Before.HasValue && storedRow.Number("group_count") > 1)
            {
                foreach (var (field, aggregate) in new[] { ("first_seen_utc","group_start"), ("last_seen_utc","group_end"), ("event_count","group_count") })
                    if (storedRow[aggregate] is { } value) sourceRow[field] = value.DeepClone();
                if (grouped)
                {
                    sourceRow["journal_initiator"] = storedRow["group_initiator"]?.DeepClone();
                    sourceRow["journal_computer"] = storedRow["group_computer"]?.DeepClone();
                }
                if (storedRow.ContainsKey("group_workstation")) sourceRow["action_workstation"] = storedRow["group_workstation"]?.DeepClone();
            }
            var row = EventReadService.ShortRow(sourceRow);
            var item = new JsonObject();
            foreach (string field in fields) item[field] = row[field]?.DeepClone();
            if (storedRow["event_link_available"] is { } eventLink)
                item["event_link_available"] = eventLink.DeepClone();
            if (security)
                foreach (string field in new[] { "day", "summary_key", "event_count", "first_seen_utc", "last_seen_utc", "journal_result" })
                    item[field] = row[field]?.DeepClone();
            if (security && technical && storedRow["same_status"]?.GetValue<bool>() != false
                && storedRow["event_id"]?.ToString() is ("4625" or "4776")
                && storedRow.Text("channel") == "Security" && storedRow.Text("provider_name") == "Microsoft-Windows-Security-Auditing")
            {
                foreach (string key in new[] { "journal_status", "journal_substatus" })
                    if (storedRow.Text(key) is { Length: <= 10 } status) item[key] = status;
            }
            if (storedRow.Flag("journal_failed_logon_count"))
            {
                item["journal_failed_logon_count"] = true;
                if (accounts) item["journal_failed_logon_samples"] = storedRow["journal_failed_logon_samples"]?.DeepClone();
                if (identity && security && technical) item["_journal_failed_logon_finding"] = storedRow["journal_failed_logon_finding"]?.DeepClone();
            }
            if (technical)
            {
                item["journal_computer"] = JsonValue.Create(EventDetailProjection.DisplayName(row.Text("journal_computer")));
                item["journal_service_name"] = JsonValue.Create(EventDetailProjection.DisplayName(row.Text("journal_service_name")));
            }
            if (technical && storedRow.Flag("group_multiple_computers")) item["journal_multiple_computers"] = true;
            if (storedRow["workstation_event"] is JsonObject workstationEvent)
            {
                var workstationDetails = workstationEvent.Copy();
                // Account resolution needs the original value even when display formatting hides the SID.
                workstationDetails["stored_account"] = storedRow["journal_account"]?.DeepClone();
                item["_workstation_event"] = workstationDetails;
            }
            if (stationDetails)
            {
                var stationEvent = new JsonObject();
                foreach (string field in new[] { "account", "workstation", "address", "recorder", "logon_type", "status", "substatus" })
                    if (storedRow["station_" + field] is { } value) stationEvent[field] = value.DeepClone();
                item["_station_event"] = stationEvent;
            }
            if (identity && security && technical)
            {
                item["_journal_origin"] = new JsonObject
                {
                    ["domain_id"] = storedRow["domain_id"]?.DeepClone(),
                    ["server_id"] = storedRow["server_id"]?.DeepClone(),
                    ["provider_name"] = storedRow["provider_name"]?.DeepClone(),
                    ["module_id"] = storedRow["journal_module_id"]?.DeepClone(),
                    ["server_role"] = storedRow["journal_server_role"]?.DeepClone(),
                };
                if (accounts && Ad.AdSecurity.IsDirectoryChange(storedRow.Number("event_id")))
                {
                    item["_journal_origin"]!["directory_object"] = storedRow["directory_object"]?.DeepClone();
                    item["_journal_origin"]!["directory_target"] = storedRow["target"]?.DeepClone();
                    item["_journal_origin"]!["template_cn"] = storedRow["template_cn"]?.DeepClone();
                    item["_journal_origin"]!["policy_guid"] = storedRow["policy_guid"]?.DeepClone();
                }
                if (storedRow["_journal_members"] is JsonArray members)
                    item["_journal_members"] = members.DeepClone();
                item["journal_action"] = storedRow["journal_action"]?.DeepClone();
                item["journal_source_count"] = storedRow["source_count"]?.DeepClone();
                if (resolvedLinks is not null && resolvedLinks.TryGetValue(storedRow, out long resolvedFindingId))
                    item["_journal_finding_id"] = resolvedFindingId;
            }
            if (accounts)
            {
                if (technical && storedRow["journal_certificate"] is JsonObject certificate)
                    item["journal_certificate"] = certificate.DeepClone();
                bool serviceChange = storedRow.Text("channel") == "System"
                    && storedRow.Text("provider_name") == "Service Control Manager"
                    && storedRow.Number("event_id") is 7035 or 7036 or 7040 or 7045;
                if (!serviceChange)
                {
                    string? account = storedRow.Text("journal_account");
                    bool userAudit = storedRow.Number("event_id") == 4912 && storedRow.Text("channel") == "Security"
                        && storedRow.Text("provider_name") == "Microsoft-Windows-Security-Auditing";
                    item["journal_account"] = EventDetailProjection.DisplayName(account)
                        ?? (userAudit && account is not null ? ProblemRepository.Sid(account) : null);
                    if (!grouped) item["journal_reported_account"] = JsonValue.Create(EventDetailProjection.DisplayName(storedRow.Text("journal_reported_account")));
                }
                string? initiator = row.Text("journal_initiator");
                item["journal_initiator"] = EventDetailProjection.DisplayName(initiator)
                    ?? (initiator is not null ? ProblemRepository.Sid(initiator) : null);
                item["journal_address"] = row[pairedRows ? "action_address" : "journal_address"]?.DeepClone();
                item["journal_workstation"] = JsonValue.Create(EventDetailProjection.DisplayName(row.Text(pairedRows ? "action_workstation" : "journal_workstation")));
                item["logon_type"] = storedRow["journal_logon_type"]?.DeepClone();
                foreach (string field in new[] { "actor", "target", "ip_address" })
                    item[field] = row[field]?.DeepClone();
            }
            item["journal_expandable"] = grouped;
            return item;
        }));
        var response = new JsonObject
        {
            ["items"] = items, ["state"] = items.Count > 0 ? "available" : "empty",
            ["has_more"] = more, ["next_cursor"] = more ? ReportQuery.Cursor(overviewNext ?? EventReadService.ShortCursor(rows[limit - 1])) : null,
            ["limits"] = new JsonObject { ["rows"] = limit },
            ["journal_event_count"] = metadata ? meta["journal_event_count"]?.DeepClone() : null,
            ["journal_counts"] = metadata && security ? meta["journal_counts"]?.DeepClone() : null,
            ["journal_summary_pending"] = deferOverview || pageOnly && options.Part == JournalPart.Rows ? JsonValue.Create(true) : null,
            ["journal_change_count"] = overviewMetadata?["journal_change_count"]?.DeepClone(),
            ["histogram"] = overviewMetadata?["histogram"]?.DeepClone(),
        };
        if (validationSummary)
        {
            var hosts = new JsonObject();
            foreach (var entry in meta.Array("computers").OfType<JsonArray>())
                if (EventDetailProjection.DisplayName(entry[0]?.ToString()) is { } host)
                    hosts[host] = hosts.Number(host) + entry[1]!.GetValue<long>();
            response["journal_facets"] = new JsonObject
            {
                ["event_codes"] = new JsonObject { ["4776"] = meta["journal_event_count"]?.DeepClone() },
                ["computers"] = hosts,
            };
        }
        if (options.Overview is null) response["filtered_count"] = meta["filtered_count"]?.DeepClone();
        if (linksResolved) response["_journal_links_resolved"] = true;
        if (original is not null && pageOnly && !more && items.Count == 0)
        {
            var totals = await ReadAsync(db, original, scope, definition, fields, query,
                options with { Part = JournalPart.Summary, PageOnly = false, JitDisabled = true }, limit, boundary, ct);
            response.Remove("journal_summary_pending");
            foreach (string key in new[] { "filtered_count", "journal_event_count", "journal_counts", "journal_facets" })
            {
                response.Remove(key);
                if (totals.TryGetPropertyValue(key, out var value)) response[key] = value?.DeepClone();
            }
        }
        return response;
    }

    private static async Task<JsonObject[]> ReadWindowsAsync(IReportSession db, string statement, List<object?> values,
        DateTimeOffset start, DateTimeOffset end, DateTimeOffset boundary, DateTimeOffset? cursor, JournalOptions options,
        bool stationPage, bool grouped, long[]? logonKinds, int scanStartIndex, int windowIndex, int limitIndex, int take,
        long[]? searchKinds, bool countedFailures, string search, string? exactIp, bool probeIpBucket, bool excludeProcesses, SearchMatches? longSearch,
        bool technical, bool accounts, long[] recorderIds, bool networkEvents, long[]? networkDomains, long[]? networkServers, CancellationToken ct)
    {
        // Windows align with repeat_key. A pair can span two seconds. Its
        // mutual ranking can depend on a competing event two seconds farther.
        var bucket = TimeSpan.FromMinutes(10);
        var pairingMargin = TimeSpan.FromSeconds(grouped ? 4 : 0);
        var rows = new List<JsonObject>(take);
        var expand = options.Expand;
        var upper = expand is null && cursor is { } at && at < end ? at.AddTicks(10) : end;
        if (longSearch is not null)
        {
            // Bound the matched events one statement hydrates. Align every
            // interior edge with repeat_key and keep the ranking margin
            // outside the output range.
            var first = start < boundary ? new DateTimeOffset(start.UtcDateTime.Date, TimeSpan.Zero) : start;
            DateTimeOffset Bucket(DateTimeOffset time) => new(time.UtcTicks / bucket.Ticks * bucket.Ticks, TimeSpan.Zero);
            var edge = Bucket(upper.AddTicks(-1));
            upper = edge + bucket < end ? edge + bucket : end;
            // At the retention boundary try one daily group date before older days.
            var firstDaily = boundary.AddDays(-1);
            DateTimeOffset Lower(DateTimeOffset time)
            {
                var lower = Bucket(time);
                if (lower < first) lower = first;
                return lower < firstDaily && firstDaily < upper ? firstDaily : lower;
            }
            // A pair population is estimated as one row, and a nested loop then
            // rescans it for every witness. Only the window statement runs without
            // nested loops; counts and probes keep the defaults.
            string pairing = grouped ? "set local enable_nestloop=off;\n" : "";
            string restoring = grouped ? "\n;set local enable_nestloop=default" : "";
            void Range(DateTimeOffset from)
            {
                values[longSearch.LowIndex] = from < start ? start : from;
                values[longSearch.HighIndex] = upper;
            }
            int matchLimit = 2000;
            bool? common = null;
            var width = TimeSpan.FromHours(1);
            // A busy recorder can fill the page within an hour.
            var bottom = Lower(edge.AddMinutes(-50));
            // A cursor at midnight includes the first bucket of the new day.
            // Leave the preceding day to the existing remainder check so a
            // sparse first window still takes just one probe.
            if (longSearch.WordBounds is not null && bottom.UtcDateTime.Date < edge.UtcDateTime.Date)
                bottom = new DateTimeOffset(edge.UtcDateTime.Date, TimeSpan.Zero);
            // Raises the window so it holds about matchLimit matches. Repeats
            // group inside a bucket, so a bucket is read whole.
            async Task<JsonObject?> ProbeAsync()
            {
                Range(bottom);
                if (longSearch.WordBounds is null)
                    return (await db.QueryAsync(longSearch.Newest(matchLimit), values, ct)).SingleOrDefault();

                var floor = (DateTimeOffset)values[longSearch.LowIndex]!;
                int needed = matchLimit + 1;
                for (var hi = upper; hi > floor;)
                {
                    var day = new DateTimeOffset(hi.AddTicks(-1).UtcDateTime.Date, TimeSpan.Zero);
                    var lo = day < floor ? floor : day;
                    values[longSearch.LowIndex] = lo;
                    values[longSearch.HighIndex] = hi;
                    var hits = (await db.QueryAsync(longSearch.WordProbe(needed), values, ct)).Single();
                    needed -= (int)hits.Number("found");
                    if (needed == 0) return hits;
                    hi = lo;
                }
                return null;
            }
            async Task<bool> CutAsync()
            {
                var older = await ProbeAsync();
                if (older is null) return false;
                var stamp = DateTimeOffset.Parse(older["time_created_utc"]!.ToString(), CultureInfo.InvariantCulture);
                var newest = Bucket(upper.AddTicks(-1));
                var raised = Bucket(stamp) < newest ? Bucket(stamp) : newest;
                if (raised <= bottom) return false;
                bottom = raised;
                return true;
            }
            bool cut = await CutAsync();
            while (true)
            {
                var left = bottom - pairingMargin;
                var right = upper + pairingMargin;
                values[scanStartIndex] = left < start ? start : left;
                values[scanStartIndex + 1] = right > end ? end : right;
                values[windowIndex] = bottom;
                values[windowIndex + 1] = upper;
                values[limitIndex] = take - rows.Count;
                var batch = (await db.QueryAsync(pairing + statement + restoring, values, ct)).Single();
                rows.AddRange(batch.Array("items").OfType<JsonObject>());
                if (rows.Count >= take || bottom <= first) break;
                upper = bottom;
                // A page still short after a cut window has rows that collapse
                // many events: read more of them at once.
                if (cut) matchLimit = Math.Min(matchLimit * 4, 32000);
                if (common is null)
                {
                    // Few matches in the remainder are read at once.
                    Range(first);
                    common = (await db.QueryAsync(longSearch.Count(matchLimit + 1), values, ct))
                        .Single().Number("matches") > matchLimit;
                }
                if (common == false)
                {
                    bottom = Lower(first);
                    cut = false;
                    continue;
                }
                bottom = Lower(upper - width);
                if (width < end - first) width *= 2;
                cut = await CutAsync();
            }
            return rows.ToArray();
        }
        var seekValues = new List<object?> { start, upper };
        string Value(object? value)
        {
            string parameter = "@p" + seekValues.Count;
            seekValues.Add(value);
            return parameter;
        }
        var filters = new List<string>();
        string? selectedDomain = null, archivedWorkstationDomains = null;
        if (!stationPage && options.Domain is { } domain)
        {
            selectedDomain = Value(domain);
            if (options.ServerId is null && options.Finding is null)
                archivedWorkstationDomains = $"select id from domains where is_archived and fqdn={Value(WorkstationJournalAdmission.InstallerDomain)}";
            filters.Add(archivedWorkstationDomains is null ? $"h.domain_id={selectedDomain}" : $$"""
                (h.domain_id={{selectedDomain}} or (h.method#>>'{$origin,plugin_id}'='sli.workstations'
                    and h.domain_id in ({{archivedWorkstationDomains}})))
                """);
        }
        if (excludeProcesses) filters.Add(ExcludeProcessCreation);
        long[]? hotSeekKinds = searchKinds;
        if (logonKinds is not null)
            hotSeekKinds = hotSeekKinds is null ? logonKinds : hotSeekKinds.Intersect(logonKinds).ToArray();
        if (options.EventCode is { } eventCode)
            hotSeekKinds = hotSeekKinds is null ? [eventCode]
                : hotSeekKinds.Contains(eventCode) ? [eventCode] : [];
        if (hotSeekKinds is { Length: 0 }) return [];
        string? seekKinds = hotSeekKinds is null ? null : Value(hotSeekKinds);
        string? stationChannels = null;
        if (stationPage)
        {
            if (seekKinds is null && options.View == "all" && expand is null && search.Length == 0
                && options.StationProgram is null && options.WorkstationFailures is null)
                stationChannels = Value(options.StationPageChannels);
            filters.Add(StationSourceFilter(options, "h", Value, daily: false, perChannel: stationChannels is not null));
        }
        if (seekKinds is not null) filters.Add($"h.event_kind=any({seekKinds})");
        if (expand.HasValue) filters.Add($"h.event_id={Value(expand.Value)}");
        if (options.View == "service") filters.Add(ServiceFocus(Value(Views["authentication"]), options.SourcePlugin == "sli.workstations"));
        if (logonKinds is not null)
        {
            if (options.View == "failures" && options.Result == "success") return [];
            string wantedResult = options.View == "failures" ? "failure" : options.Result;
            if (wantedResult.Length > 0)
                filters.Add(StoredOutcome + "=" + Value(wantedResult));
        }
        // Seek through matching windows with the index, then hydrate the
        // complete pair population inside each window and its margin.
        bool seekText = expand is null && search.Length > 0;
        string eventText = "", countedText = "", coldText = "", dailyText = "";
        if (seekText)
        {
            string pattern = Value(EscapeLike(search));
            string? ip = IPAddress.TryParse(search, out _) ? Value(search) : null;
            string match = StoredSearch("h", pattern, ip);
            // Existing rows outside the backfill have no stored search text.
            // Keep them eligible for matching after projection.
            eventText = $" and (({match}) or h.journal_search is null)";
            coldText = eventText;
            countedText = $" and ({CountedSearch(pattern, ip)})";
            if (exactIp is not null)
            {
                string keys = Value(AddressKeys(exactIp));
                coldText = " and " + ColdAddressMatch("h", keys, daily: false);
                dailyText = " and " + ColdAddressMatch("d", keys, daily: true);
            }
        }
        if (options.SourceIp is not null || options.Computer is not null)
        {
            var candidates = FilterCandidates(options, technical, accounts, recorderIds, networkEvents, networkDomains, networkServers, Value);
            if (options.Finding is null)
            {
                eventText += $" and ({candidates.Hot})";
                coldText += $" and ({candidates.Cold})";
                dailyText += $" and ({candidates.Daily})";
                seekText = expand is null;
            }
            countedText += $" and ({candidates.Counted})";
        }
        // A window can contain only counted failures. Include them when looking
        // for the next row or for text matches in the remainder of the period.
        bool programPage = stationPage && options.StationProgram is { Length: > 0 } && expand is null;
        string? seekLimit = programPage || excludeProcesses ? Value(take) : null;
        string countedSeek = "", countedWitnesses = "", countedPage = "";
        if (countedFailures && options.Result != "success")
        {
            string filter = countedText;
            if (options.Domain is { } countDomain) filter += $" and c.domain_id={Value(countDomain)}";
            if (options.ServerId is { } serverId) filter += $" and c.server_id={Value(serverId)}";
            if (options.EventCode is { } countCode) filter += $" and c.event_kind={Value(countCode)}";
            if (searchKinds is not null) filter += $" and c.event_kind=any({Value(searchKinds)})";
            if (options.Finding is { } linked)
                filter += $" and c.finding_id={Value(linked.Id)} and (c.server_id::text||':Security')=any({Value(linked.Origins)})";
            string countedRange = $"""
                from public.failed_logon_counts c
                where c.hour>=date_trunc('hour',@p0::timestamptz,'UTC') and c.hour<@p1::timestamptz
                  and c.last_at>=@p0::timestamptz and c.last_at<@p1::timestamptz {filter}
                """;
            countedSeek = $",(select c.last_at {countedRange} order by c.last_at desc limit 1)";
            countedWitnesses = $" union all select c.last_at as time_created_utc {countedRange}";
            if (excludeProcesses)
                countedPage = $" union all (select c.last_at as time_created_utc {countedRange} order by c.last_at desc limit {seekLimit})";
        }
        string eligibility = filters.Count > 0 ? "and " + string.Join(" and ", filters) : "";
        // A retained summary is ordered at UTC midnight, including the
        // first calendar day of a partially selected period.
        string dailyRows = !programPage && start < boundary && options.Finding is null ? $"""
            select d.day::timestamp at time zone 'UTC' as time_created_utc from event_cold_daily d
                where d.day>=(@p0 at time zone 'UTC')::date and d.day<=(@p1 at time zone 'UTC')::date
                    and (d.day::timestamp at time zone 'UTC'>=@p0 or @p0={Value(start)}) and d.day::timestamp at time zone 'UTC'<@p1
                    and d.day<({Value(boundary)} at time zone 'UTC')::date
                    and {(stationPage ? StationSourceFilter(options, "d", Value, daily: true, logonKinds) : "true")}{dailyText}
            """ : "";
        string dailySeek = dailyRows.Length == 0 ? "" : $",({dailyRows} order by d.day desc limit 1)";
        string WindowFilter(string text) => $"time_created_utc>=@p0 and time_created_utc<@p1 {eligibility}{text}";
        string Newest(string table, string text, bool scanPeriod) => scanPeriod
            ? $"(select max(window_event) from (select time_created_utc as window_event from {table} where {WindowFilter(text)} offset 0) witness)"
            : $"(select time_created_utc from {table} where {WindowFilter(text)} order by time_created_utc desc limit 1)";
        string? findingTable = options.Finding is { } finding ? FindingSource(Value(finding.Id), Value(finding.Origins)) : null;
        // Each exact domain and kind can seek the existing (domain, kind, time) index.
        bool indexedHotSeek = !seekText && !expand.HasValue && seekKinds is not null && selectedDomain is not null && archivedWorkstationDomains is not null;
        string newestHot = indexedHotSeek
            ? $"""
                (select max(candidate.time_created_utc)
                 from (select {selectedDomain}::bigint as domain_id union {archivedWorkstationDomains}) origin
                 cross join unnest({seekKinds}::bigint[]) kind(code)
                 cross join lateral (
                     select h.time_created_utc from event_hot h
                     where {WindowFilter("")} and h.domain_id=origin.domain_id and h.event_kind=kind.code
                     order by h.time_created_utc desc limit 1
                 ) candidate)
                """
            : Newest("event_hot h", eventText, seekText);
        // An older cold row cannot change the seek result when there is a newer hot match.
        string seek = indexedHotSeek ? $"""
            select greatest(hot.at,(select h.time_created_utc from event_cold_facts h
                where {WindowFilter("")} and h.time_created_utc>=coalesce(hot.at,@p0)
                order by h.time_created_utc desc limit 1){dailySeek}{countedSeek}) as window_event
            from (select {newestHot} as at offset 0) hot
            """ : findingTable is null ? $"select greatest({newestHot},{Newest("event_cold_facts h", coldText, seekText)}{dailySeek}{countedSeek}) as window_event" : $"""
            select greatest((select time_created_utc from {findingTable}
                    and time_created_utc>=@p0 and time_created_utc<@p1 {eligibility}
                    order by time_created_utc desc limit 1){countedSeek}) as window_event
            """;
        if (stationChannels is not null)
        {
            // With no event kind, seek one timestamp per authorized channel.
            // Keep the original lower bound for partition pruning at plan time.
            // The hot timestamp is only known at execution time.
            string Latest(string table, string extra = "") => $"""
                select max((
                    select h.time_created_utc from {table} h
                    where h.method ? '$channel'
                      and h.time_created_utc>=@p0 and h.time_created_utc<@p1 {eligibility} {extra}
                    order by h.time_created_utc desc limit 1
                )) as at
                from unnest({stationChannels}::text[]) allowed(channel)
                """;
            seek = $"""
                select greatest(hot.at,({Latest("event_cold_facts", "and h.time_created_utc>=coalesce(hot.at,@p0)")}){dailySeek}) as window_event
                from ({Latest("event_hot")} offset 0) hot
                """;
        }
        if (seekLimit is not null)
        {
            // After service exclusion, a handful of events can span many
            // windows. Seek one page of timestamps, then read whole buckets.
            string PageTimes(string table) => $"""
                (select time_created_utc from {table} h where time_created_utc>=@p0 and time_created_utc<@p1
                    {eligibility} order by time_created_utc desc limit {seekLimit})
                """;
            seek = $"""
                select greatest(max(time_created_utc){dailySeek}) as window_event,min(time_created_utc) as oldest_event,count(*) as candidates from (
                    select time_created_utc from ({PageTimes("event_hot")} union all {PageTimes("event_cold_facts")}{countedPage}) matches
                    order by time_created_utc desc limit {seekLimit}
                ) slice
                """;
        }
        bool textWindowSeek = seekText && findingTable is null && !stationPage;
        Queue<JsonObject>? remainingTextWindows = null;
        string TextWitnesses(string table, string text) =>
            $"select time_created_utc from {table} h where {WindowFilter(text)}";

        async Task<JsonObject> ReadTextWindowAsync()
        {
            if (remainingTextWindows is null)
            {
                string windows = $"""
                    select max(time_created_utc) as window_event
                    from ({TextWitnesses("event_hot", eventText)} union all {TextWitnesses("event_cold_facts", coldText)}{countedWitnesses}
                        {(dailyRows.Length == 0 ? "" : "union all " + dailyRows)}) witness
                    group by date_bin(interval '10 minutes',time_created_utc,timestamptz '2000-01-01 00:00:00+00')
                    order by window_event desc
                    """;
                var probeStart = upper;
                if (probeIpBucket)
                {
                    // A frequent address can fill the page in one bucket. Probe it once
                    // before reading all previous matches, even when access hides every hit.
                    probeIpBucket = false;
                    var edge = upper.AddTicks(-1);
                    probeStart = new DateTimeOffset(edge.Ticks - edge.Ticks % bucket.Ticks, TimeSpan.Zero);
                    if (probeStart > start)
                    {
                        seekValues[0] = probeStart;
                        var recent = await db.QueryAsync(windows, seekValues, ct);
                        if (recent.Count > 0) return recent.Single();
                    }
                    else probeStart = upper;
                }
                else if (exactIp is null)
                {
                    var lookback = bucket * 3;
                    probeStart = upper - start > lookback ? upper - lookback : start;
                    seekValues[0] = probeStart;
                    var recent = (await db.QueryAsync(seek, seekValues, ct)).Single();
                    if (recent["window_event"] is not null || probeStart == start)
                        return recent;
                }

                // A gap can leave many older repeat windows. Scan that remainder
                // once and carry only the newest witness of each populated window.
                // The main page query still applies visibility, matching and grouping.
                seekValues[0] = start;
                seekValues[1] = probeStart;
                remainingTextWindows = new(await db.QueryAsync(windows, seekValues, ct));
            }
            // A service page can consume several repeat windows together.
            // Discard cached witnesses in windows the page has already read.
            while (remainingTextWindows.TryDequeue(out var next))
                if (DateTimeOffset.Parse(next["window_event"]!.ToString(), CultureInfo.InvariantCulture) < upper)
                    return next;
            return new JsonObject();
        }

        // A daily summary sorts at UTC midnight even when the selected
        // interval starts later. Its cursor can also precede the exact start.
        var firstStamp = dailyRows.Length > 0 ? new DateTimeOffset(start.UtcDateTime.Date, TimeSpan.Zero) : start;
        while (rows.Count < take && upper > firstStamp)
        {
            seekValues[1] = upper;
            // Feeds normally have recent rows. Probe the latest day first and
            // fall back to the remaining older range only for sparse periods.
            bool probeRecentDay = !textWindowSeek && !programPage && options.StationProgram is null
                && upper - start > TimeSpan.FromDays(1);
            seekValues[0] = !probeRecentDay ? start : excludeProcesses && !stationPage
                ? new DateTimeOffset(upper.AddTicks(-1).UtcDateTime.Date, TimeSpan.Zero) : upper.AddDays(-1);
            var bounds = textWindowSeek ? await ReadTextWindowAsync()
                : (await db.QueryAsync(seek, seekValues, ct)).Single();
            if (!textWindowSeek && bounds["window_event"] is null && probeRecentDay)
            {
                seekValues[1] = seekValues[0];
                seekValues[0] = start;
                bounds = (await db.QueryAsync(seek, seekValues, ct)).Single();
            }
            if (bounds["window_event"] is not { } newest) break;
            var stamp = DateTimeOffset.Parse(newest.ToString(), CultureInfo.InvariantCulture).ToUniversalTime();
            var newestBucket = new DateTimeOffset(stamp.Ticks - stamp.Ticks % bucket.Ticks, TimeSpan.Zero);
            // Process repeats can leave only a few rows per window. Read adjacent
            // service windows together, while expansion stays on the anchor's window.
            var bucketStart = expand.HasValue ? newestBucket
                : search.Length > 0 && !seekText && searchKinds is null ? newestBucket.AddMinutes(-50)
                : stationPage || options.View == "service" ? newestBucket.AddMinutes(-20) : newestBucket;
            // A logon at the start of a bucket can pair into the preceding one.
            // Read that whole bucket once instead of fetching its edge and then
            // seeking and projecting the same witnesses again to fill the page.
            if (logonKinds is not null && !stationPage && options.Finding is null && bucketStart == newestBucket
                && stamp - newestBucket < pairingMargin && newestBucket > start)
                bucketStart -= bucket;
            if (bounds["oldest_event"] is { } oldest)
            {
                var time = DateTimeOffset.Parse(oldest.ToString(), CultureInfo.InvariantCulture).ToUniversalTime();
                var oldestBucket = new DateTimeOffset(time.Ticks - time.Ticks % bucket.Ticks, TimeSpan.Zero);
                if (oldestBucket < bucketStart && (stationPage || oldestBucket.UtcDateTime.Date == newestBucket.UtcDateTime.Date))
                    bucketStart = oldestBucket;
            }
            var bucketEnd = newestBucket.Add(bucket);
            if (seekText && stamp.Add(pairingMargin) >= bucketEnd && upper > bucketEnd)
                bucketEnd = bucketEnd.Add(bucket);
            var scanStart = bucketStart.Subtract(pairingMargin);
            var scanEnd = bucketEnd.Add(pairingMargin);
            values[scanStartIndex] = scanStart > start ? scanStart : start;
            values[scanStartIndex + 1] = scanEnd < end ? scanEnd : end;
            if (!expand.HasValue)
            {
                values[windowIndex] = bucketStart;
                values[windowIndex + 1] = bucketEnd;
            }
            values[limitIndex] = take - rows.Count;
            var page = (await db.QueryAsync(statement, values, ct)).Single();
            rows.AddRange(page.Array("items").OfType<JsonObject>());
            if (expand.HasValue || programPage && bounds.Number("candidates") < take) break;
            upper = bucketStart;
        }
        return rows.ToArray();
    }

    private static string StationSourceFilter(JournalOptions options, string alias, Func<object?, string> value, bool daily,
        long[]? kinds = null, bool perChannel = false)
    {
        if (daily && (options.StationProgram is { Length: > 0 } || options.WorkstationFailures is { SummaryKeys.Length: 0 }))
            return "false";
        string filter = $$"""
            {{alias}}.domain_id={{value(options.Domain)}}
            and {{alias}}.method->>'$server_id'={{value(options.ServerId!.Value.ToString(CultureInfo.InvariantCulture))}}
            and {{alias}}.method#>>'{$origin,source_instance_id}'={{value(options.SourceInstanceId)}}
            and {{alias}}.method#>>'{$origin,plugin_id}'='sli.workstations'
            and {{alias}}.method->>'$channel'={{(perChannel ? "allowed.channel" : $"any({value(options.StationPageChannels)})")}}
            """;
        if (options.StationProgram is { Length: > 0 } program)
            return filter + $$"""
                 and h.event_kind=4688 and h.method->>'$channel'='Security'
                 and h.method->>'$provider'='Microsoft-Windows-Security-Auditing'
                 and public.workstation_program_bucket492(h.fields->>'NewProcessName')=public.workstation_program_bucket492({{value(program)}}::text)
                 and {{StationProgramMatch("h", program, value(program) + "::text")}}
                """;
        if (options.WorkstationFailures is { } failures)
            return daily ? filter + $" and {alias}.event_kind=4625"
                : filter + $" and h.event_kind=4625 and h.event_id=any({value(failures.EventIds)})";
        return kinds is null ? filter : filter + $" and {alias}.event_kind=any({value(kinds)})";
    }

    private static string StationProgramMatch(string alias, string program, string parameter)
    {
        string path = $"btrim({alias}.fields->>'NewProcessName')";
        if (!program.Contains('\\') && !program.Contains('/'))
            return Fold($"reverse(split_part(reverse(replace({path},chr(92),'/')),'/',1))") + "=" + Fold(parameter);
        return Fold(WorkstationActivity.ProgramKeySql(path)) + "=" + Fold(WorkstationActivity.ProgramKeySql(parameter));
    }

    internal static string FindingOrigin(string origins) => $"""
        ((h.method->>'$server_id')||':'||(h.method->>'$channel'))=any({origins}::text[])
        """;

    private static string FindingSource(string id, string origins) =>
        $"finding_event_copies337 h where h.finding_id={id} and {FindingOrigin(origins)}";

    private const string ServiceControlCodes = "7035,7036,7040,7045";

    private static string ServiceControl(string channel, string provider, string eventCode, bool workstation = false) =>
        $"({channel}='System' and {provider}='Service Control Manager' and {eventCode} in ({(workstation ? "7035,7036" : ServiceControlCodes)}))";

    // This is a candidate filter. Check all principal markers in one pass instead
    // of expanding every logon into rows. The scoped journal_service expression
    // still classifies the resolved account and rejects substring matches.
    private static string ServiceFocus(string authentication, bool workstation) => $$"""
        ((h.method->>'$channel'='Security' and h.method->>'$provider'='Microsoft-Windows-Security-Auditing'
              and (h.event_kind in (4688,4625,4672,4776)
                or (h.event_kind=4624 and nullif(h.fields->>'TargetLogonId','') not in ('-','0x0'))
                or (h.event_kind=any({{authentication}}) and (
                    coalesce(h.outcome->>'LogonType',h.method->>'LogonType',h.fields->>'LogonType')='5'
                    or lower(concat_ws(chr(10),h.actor,h.target,
                        h.method#>>'{$principals,TargetDomainName}',h.method#>>'{$principals,SubjectDomainName}',
                        h.method#>>'{$principals,TargetUserName}',h.method#>>'{$principals,SubjectUserName}',
                        h.method#>>'{$principals,TargetUserSid}',h.method#>>'{$principals,TargetSid}',
                        h.method#>>'{$principals,SubjectUserSid}'))
                        like any(array['%$%','%s-1-5-18%','%s-1-5-19%','%s-1-5-20%','%s-1-5-83-%',
                                       '%nt virtual machine%','%system%','%система%'])
                ))))
         or {{ServiceControl("h.method->>'$channel'", "h.method->>'$provider'", "h.event_kind", workstation)}}
         or lower(h.method->>'$channel') like '%taskscheduler%')
        """;

    private static readonly string StoredOutcome = JournalOutcome("h.method->>'$channel'", "h.method->>'$provider'", "h.event_kind", "h.outcome");

    private static string JournalOutcome(string channel, string provider, string eventKind, string outcome) => $"""
        case when {channel}='Security' and {provider}='Microsoft-Windows-Security-Auditing' then
            case when {eventKind} in (4625,4740,4771,6273) then 'failure'
                 when {eventKind} in (4624,4672,6272) then 'success'
                 when {eventKind}=4776 and nullif(btrim({outcome}->>'Status'),'') is not null
                 then case when lower(btrim({outcome}->>'Status')) in ('0','0x0','0x00000000','00000000') then 'success' else 'failure' end
                 when lower(replace(btrim({outcome}->>'keywords'),' ','')) in
                     ('auditfailure','4503599627370496','0x10000000000000','0x8010000000000000','-9218868437227405312') then 'failure'
                 when lower(replace(btrim({outcome}->>'keywords'),' ','')) in
                     ('auditsuccess','9007199254740992','0x20000000000000','0x8020000000000000','-9214364837600034816') then 'success'
            end
        end
        """;

    // Numeric searches outside the logon-pair families have no pair witnesses.
    private const string NoPairs = """
        , pairs as (
            select null::bigint as primary_id,null::timestamptz as primary_time,null::bigint as companion_id,null::timestamptz as companion_time,
                   false as privileged,false as primary_service,null::text as companion_address,
                   null::text as companion_workstation,false as search_match where false
        )
        """;

    // Logon IDs are local to the recording computer. NTLM validation does not
    // have that ID, so only pair mutually closest witnesses in a short window.
    private static string PairMatches(bool servicePage, string population, bool hasNativeSecurity, bool sessionOnly) => $"""
        , {(servicePage ? "pair_candidates" : "pairable")} as materialized (
            select id,event_id,domain_id,server_id,time_created_utc,journal_address,
                   {(sessionOnly ? "null::text as journal_workstation" : "journal_workstation")},journal_service,journal_search_match,
                   {(sessionOnly ? "logon_session" : """
                   case when event_id in (4624,4672) then 'session:'||logon_session
                        when journal_server_role='domain_controller' and journal_result='failure'
                             and (event_id=4776 or auth_package is null or auth_package in ('ntlm','negotiate'))
                        then 'ntlm:'||local_account_key end
                   """)} as match_key
            from {population} where id is not null and time_created_utc is not null and {(hasNativeSecurity ? "native_security" : NativeSecurity)}
                and ((event_id in (4624,4672) and logon_session is not null)
                     {(sessionOnly ? "" : "or (event_id in (4625,4776) and local_account_key is not null and journal_result='failure')")})
        ),
        {(servicePage ? """
        service_keys as (select distinct domain_id,server_id,match_key from pair_candidates where journal_service and match_key is not null),
        pairable as materialized (select candidate.* from pair_candidates candidate join service_keys using (domain_id,server_id,match_key)),
        """ : "")}
        pair_keys as (
            select domain_id,server_id,match_key,event_id,journal_address,time_created_utc,
                   min(id) as id,count(*) as copies,event_id in (4624,4625) as is_primary
            from pairable where match_key is not null
            group by domain_id,server_id,match_key,event_id,journal_address,time_created_utc
        ),
        -- Include timestamp peers in both directions. The reverse order keeps
        -- both frames growing, even for a long burst of one account.
        neighbours as (
            select *,
                   {PairNeighbour("max", "same_earlier")} as prior_same,
                   {PairNeighbour("min", "same_later")} as next_same,
                   {PairNeighbour("max", "earlier")} as prior_any,
                   {PairNeighbour("min", "later")} as next_any,
                   count(*) over (partition by domain_id,server_id,match_key,event_id,time_created_utc) as addresses
            from pair_keys
            window earlier as (partition by domain_id,server_id,match_key order by time_created_utc),
                   later as (partition by domain_id,server_id,match_key order by time_created_utc desc),
                   same_earlier as (partition by domain_id,server_id,match_key,journal_address order by time_created_utc),
                   same_later as (partition by domain_id,server_id,match_key,journal_address order by time_created_utc desc)
        ),
        preferred as (
            select *,case when exact then prior_same else prior_any end as prior_at,
                     case when exact then next_same else next_any end as next_at
            from neighbours
            cross join lateral (select journal_address is not null and (
                    prior_same>=time_created_utc-interval '2 seconds' or next_same<=time_created_utc+interval '2 seconds'
                ) is true as exact) priority
            where copies=1
        ),
        choices as materialized (
            select id,time_created_utc,event_id,domain_id,server_id,match_key,journal_address,is_primary,exact,addresses,
                   case when prior_at=next_at or next_at is null or time_created_utc-prior_at<next_at-time_created_utc then prior_at
                          when prior_at is null or time_created_utc-prior_at>next_at-time_created_utc then next_at end as chosen_at
            from preferred
        ),
        -- Only a validation without an address can see conflicting primary
        -- addresses. Check those keys only, retaining even tied primaries.
        -- One pass instead of a sliding min/max frame. Rows within two seconds
        -- are contiguous, so they hold two addresses exactly when they hold an
        -- adjacent pair of different ones. previous_at never decreases, so the
        -- latest such pair up to two seconds ahead decides.
        conflicts as materialized (
            select domain_id,server_id,match_key,time_created_utc
            from (
                select *,max(case when event_id=4625 and journal_address<>previous_address then previous_at end)
                           over (partition by domain_id,server_id,match_key order by time_created_utc
                                 range between unbounded preceding and interval '2 seconds' following) as change_from
                from (
                    select *,lag(journal_address) over addressed as previous_address,
                             lag(time_created_utc) over addressed as previous_at
                    from pair_keys
                    where (event_id=4625 and journal_address is not null or event_id=4776 and journal_address is null)
                      and (domain_id,server_id,match_key) in
                          (select domain_id,server_id,match_key from pair_keys where event_id=4776 and journal_address is null)
                    window addressed as (partition by domain_id,server_id,match_key,event_id
                                         order by time_created_utc,journal_address)
                ) ordered
            ) checked where event_id=4776 and change_from>=time_created_utc-interval '2 seconds'
        ),
        mutual as (
            select p.id as primary_id,p.time_created_utc as primary_time,c.id as companion_id,c.time_created_utc as companion_time
            from choices p join choices c on c.domain_id=p.domain_id and c.server_id=p.server_id and c.match_key=p.match_key
                and c.time_created_utc=p.chosen_at and p.time_created_utc=c.chosen_at
            left join conflicts x on c.event_id=4776 and c.journal_address is null
                and (x.domain_id,x.server_id,x.match_key,x.time_created_utc)=(c.domain_id,c.server_id,c.match_key,c.time_created_utc)
            where p.is_primary and not c.is_primary and x.time_created_utc is null
              and p.time_created_utc between c.time_created_utc-interval '2 seconds' and c.time_created_utc+interval '2 seconds'
              and ((p.exact and c.exact and p.journal_address=c.journal_address) or (not p.exact and not c.exact and
                   (p.event_id=4624 or p.journal_address is null or c.journal_address is null)
                   and (p.addresses=1 or (c.event_id=4776 and c.journal_address is not null))
                   and (c.addresses=1 or (p.event_id=4625 and p.journal_address is not null))))
        ),
        pairs as materialized (
            select mutual.*,p.event_id=4624 as privileged,p.journal_service as primary_service,
                   c.journal_address as companion_address,c.journal_workstation as companion_workstation,
                   p.journal_search_match or c.journal_search_match as search_match
            from mutual join pairable p on (p.id,p.time_created_utc)=(primary_id,primary_time)
                        join pairable c on (c.id,c.time_created_utc)=(companion_id,companion_time)
        )
        """;

    // Prefer the same non-null address anywhere in the two-second window.
    // Otherwise a known NTLM address may only match a missing one.
    private static string PairNeighbour(string aggregate, string direction)
    {
        string At(string filter = "") => $"""
            case when is_primary then {aggregate}(time_created_utc) filter (where not is_primary{filter}) over {direction}
                 else {aggregate}(time_created_utc) filter (where is_primary{filter}) over {direction} end
            """;
        return direction.StartsWith("same_", StringComparison.Ordinal) ? At() : $"""
            case when event_id in (4625,4776) and journal_address is not null then {At(" and journal_address is null")}
                 else {At()} end
            """;
    }

    // Read readiness and events in one statement snapshot. Coalescing gaps
    // also keeps a completely unrefreshed period to a single range scan.
    private static string HourRanges(string from, string to, string eligible = "") => $"""
        journal_hours as materialized (
            select slot.hour,slot.bucket from public.journal_clean_buckets654 slot
            where slot.hour>=date_trunc('hour',{from}::timestamptz,'UTC') and slot.hour<{to}
              and slot.bucket>={from} and slot.bucket<={to}::timestamptz-interval '10 minutes' {eligible}
        ), journal_gaps as materialized (
            select unnest(tstzmultirange(tstzrange({from},{to},'[)')) -
                coalesce(range_agg(tstzrange(bucket,bucket+interval '10 minutes','[)')), tstzmultirange())) as span
            from journal_hours
        ),
        """;

    private static string TailRows(string source) => $"""
        select tail.* from journal_gaps gap cross join lateral (
            {source} and h.time_created_utc>=lower(gap.span) and h.time_created_utc<upper(gap.span)
            offset 0
        ) tail
        """;

    private static string VisibleBucketCount(string retained) => $"""
        case when repeat_key is null then sum(case when id is null then {retained} else event_count end)
             else bit_count(bit_or(buckets)) end
        """;

    private static string ValidationRepeat(bool hasNativeSecurity, bool omitBucket) => $"""
        when id is not null and {(hasNativeSecurity ? "native_security" : NativeSecurity)} and event_id=4776
             and coalesce(journal_account_sid,journal_account) is not null
             and journal_workstation is not null and journal_result is not null
        then array[{(omitBucket ? "" : "(floor(extract(epoch from time_created_utc)/600))::text,")}domain_id::text,'4776',
             {Fold("coalesce(journal_account_sid,journal_account)")},{Fold("journal_workstation")},journal_result]
        """;

    private static string PairedActions(bool workstation, bool groupRepeats, bool service, bool keysOnly, bool textSummary, bool compact, bool includeValidation = false)
    {
        string logonRepeat = $"""
            when id is not null and {(keysOnly ? "native_security" : NativeSecurity)}
                 and event_id in (4624,4625)
                 and coalesce(journal_account_sid,journal_account) is not null
                 and coalesce(journal_address,pairs.companion_address) is not null
                 and journal_logon_type is not null
                 and (event_id<>4625 or journal_status is not null or journal_substatus is not null)
                 then array[{(compact ? "" : "(floor(extract(epoch from time_created_utc)/600))::text,")}domain_id::text,
                      server_id::text,{Fold("journal_computer")},
                      case when pairs.privileged then 'privileged' else event_id::text end,
                      {Fold("coalesce(journal_account_sid,journal_account)")},
                      coalesce(journal_address,pairs.companion_address),journal_logon_type,journal_result,journal_status,journal_substatus
                      {(workstation ? """
                      ,array[lower(station_account),station_address,
                          case when station_address in ('127.0.0.1','::1') then lower(station_workstation) end,
                          station_logon_type,lower(station_status),lower(station_substatus)]::text
                      """ : "")}]
            """;
        if (keysOnly)
            return $"""
                , actions as (
                    select {(compact ? "id,event_count,buckets," : "")}case {(includeValidation ? ValidationRepeat(hasNativeSecurity: true, omitBucket: compact) : "")}
                         {logonRepeat} end as repeat_key
                    from selected left join pairs on pairs.primary_id=selected.id and pairs.primary_time=selected.time_created_utc
                    where not selected.is_companion
                )
                """;
        string processRepeat = workstation ? $"""
            when id is not null and {NativeSecurity} and event_id=4688
                and nullif(workstation_event->>'image_path','') is not null
                and coalesce(journal_account_sid,journal_account) is not null
            then array[(floor(extract(epoch from time_created_utc)/60))::text,domain_id::text,server_id::text,'4688',
                        {Fold("coalesce(journal_account_sid,journal_account)")},
                        {Fold("journal_initiator")},workstation_event->>'image_path',workstation_event->>'parent_image_path',
                        workstation_event->>'command_line',journal_result]
            """ : $"""
            when id is not null and {NativeSecurity} and event_id=4688 and journal_process is not null and journal_parent_process is not null
                and coalesce(journal_account_sid,journal_account) is not null
            then array[(floor(extract(epoch from time_created_utc)/600))::text,domain_id::text,server_id::text,'4688',
                        {Fold("journal_computer")},{Fold("coalesce(journal_account_sid,journal_account)")},
                        {Fold("journal_process")},{Fold("journal_parent_process")}]
            """;
        bool simple = !textSummary && !(service && groupRepeats);
        string actions = textSummary ? $", actions as (select {(compact ? "id,event_count,buckets," : "")}action_key as repeat_key from bucketed)"
            : service && groupRepeats ? """
            , service_boundaries as (
                select *,case when action_key[1]='service' and lag(action_key) over recorder is distinct from action_key
                    then 1 else 0 end as service_boundary
                from bucketed
                window recorder as (partition by domain_id,server_id,channel,bucket order by time_created_utc,id)
            ), actions as materialized (
                select *,case when action_key[1]='service'
                    then action_key || array[(sum(service_boundary) over recorder)::text,bucket::text]
                    else action_key end as repeat_key
                from service_boundaries
                window recorder as (partition by domain_id,server_id,channel,bucket order by time_created_utc,id rows unbounded preceding)
            )
            """ : ", actions as materialized (select * from keyed_actions)";
        return $"""
        , keyed_actions as (
            select selected.*,pairs.companion_id,pairs.companion_time,
                   coalesce(journal_address,pairs.companion_address) as action_address,
                   coalesce(journal_workstation,pairs.companion_workstation) as action_workstation,
                   case when pairs.privileged then 'privileged_logon'
                        when id is not null and event_id=4625 and {NativeSecurity} then 'failed_logon' end as journal_action,
                   {(groupRepeats ? $"""
                   case when id is not null and {NativeSecurity} and event_id=4624 and journal_service
                        and coalesce(journal_account_sid,journal_account) is not null
                        and {(service && !workstation ? "true" : "false")}
                   then array['service',domain_id::text,server_id::text,'4624',
                       {Fold("coalesce(journal_account_sid,journal_account)")},journal_address,journal_logon_type,
                       journal_result,case when pairs.privileged then 'privileged' end]
                   {ValidationRepeat(hasNativeSecurity: false, omitBucket: compact)}
                   {logonRepeat}
                       when id is not null and nullif(journal_service_name,'') is not null
                        and journal_service_change<>jsonb_build_object()::text
                   then array[(floor(extract(epoch from time_created_utc)/600))::text,domain_id::text,
                       server_id::text,event_id::text,journal_service_name,journal_service_change]
                    {processRepeat}
                   end
                   """ : "null::text[]")} as {(simple ? "repeat_key" : "action_key")}
            from selected left join pairs on pairs.primary_id=selected.id and pairs.primary_time=selected.time_created_utc
            where not selected.is_companion
        )
        , bucketed as (
            select keyed_actions.*,(floor(extract(epoch from time_created_utc)/600))::bigint as bucket
            from keyed_actions
        )
        {actions}
        """;
    }

    private static string Fold(string value) => $"casefold(({value}) collate pg_catalog.pg_unicode_fast)";

    private static string EscapeLike(string value) => value.Replace(@"\", @"\\", StringComparison.Ordinal)
        .Replace("%", @"\%", StringComparison.Ordinal).Replace("_", @"\_", StringComparison.Ordinal);

    private static string Like(string column, string pattern, bool folded = true) =>
        $"({(folded ? column : Fold(column))}) collate \"C\" like ('%'||{Fold(pattern)}||'%') collate \"C\" escape chr(92)";

    private static (string Hot, string Cold, string Daily, string Counted) FilterCandidates(
        JournalOptions options, bool technical, bool accounts, long[] recorders, bool networkEvents,
        long[]? networkDomains, long[]? networkServers, Func<object?, string> parameter)
    {
        const string daily = "public.journal_daily_search712(d.actor,d.target,d.source,d.computer,d.method)";
        string hot = "true", cold = "true", groups = "true", counted = "true";
        if (options.SourceIp is { } ip)
        {
            if (!accounts) return ("false", "false", "false", "false");
            string pattern = parameter(EscapeLike(ip));
            string address = parameter(ip);
            // 5156 resolves SourceAddress instead of the indexed SourceNetworkAddress.
            // A missing SourceAddress can also expose a different stored fallback.
            // Both kind indexes start with domain_id. Even an all-domain read can
            // use them because RecorderJoin requires a registered domain.
            string pending = " or h.journal_search is null";
            if (networkEvents)
            {
                string domainScope = networkDomains is null ? "array(select id from domains)" : parameter(networkDomains);
                string serverScope = networkServers is null ? "" : $" and (h.method->>'$server_id')::bigint=any({parameter(networkServers)})";
                pending += $" or (h.event_kind=5156 and h.domain_id=any({domainScope}){serverScope}"
                    + $" and ({AddressText(ValidatedAddress("btrim(h.fields->>'SourceAddress')"))}={address}"
                    + $" or {AddressText(ValidatedAddress("btrim(h.source)"))}={address}))";
            }
            hot = StoredSearch("h", pattern, address) + pending;
            cold = Like("h.journal_search", pattern) + pending;
            if (!ip.Contains(':'))
            {
                hot += $" or h.source={parameter("::ffff:" + ip)}";
                if (IPAddress.TryParse(ip, out var parsed) && !IPAddress.IsLoopback(parsed))
                    cold += " or " + ColdAddressMatch("h", parameter(AddressKeys(ip)), false);
            }
            groups = Like(daily, pattern);
            // Counted samples are searchable but cannot establish the address of the group.
            counted = $"{StoredSearch("c", pattern, address)} or {AddressText(ValidatedAddress("btrim(c.source)"))}={address}";
        }
        if (options.Computer is { } name)
        {
            if (!technical && !accounts) return ("false", "false", "false", "false");
            string pattern = parameter(EscapeLike(name));
            string? ids = recorders.Length == 0 ? null : parameter(recorders);
            string Recorder(string id) => ids is null ? "" : $" or {id}=any({ids})";
            int run = 0;
            foreach (char letter in name)
            {
                run = char.IsLetterOrDigit(letter) ? run + 1 : 0;
                if (run == 3) break;
            }
            // Short literals cannot use trigrams. Search the already folded text
            // before reading principal JSON, keeping raw workstation fallbacks.
            string literal = parameter(name);
            string Contains(string value) => $"strpos(({value}) collate \"C\",{Fold(literal)} collate \"C\")>0";
            string stored = (run == 3 ? StoredSearch("h", pattern, null) : Contains("h.journal_search"))
                + " or h.journal_search is null";
            if (accounts) stored += " or " + Contains(Fold("h.source"));
            stored += Recorder("(h.method->>'$server_id')::bigint");
            hot = $"({hot}) and ({stored})";
            cold = $"({cold}) and ({stored})";
            groups = $"({groups}) and ({Like(daily, pattern)}{Recorder("(d.method->>'$server_id')::bigint")})";
            counted = $"({counted}) and ({StoredSearch("c", pattern, null)}{Recorder("c.server_id")})";
        }
        return (hot, cold, groups, counted);
    }

    private static string StoredSearch(string alias, string pattern, string? ip) => Like(alias + ".journal_search", pattern)
        + (ip is null ? "" : $" or {alias}.source={ip}");

    private static string CountedSearch(string pattern, string? ip) => $"""
        ({StoredSearch("c", pattern, ip)}) or (c.server_id,c.domain_id) in (select recorder.id,recorder.domain_id
            from servers recorder where {Like("recorder.hostname", pattern, folded: false)})
        """;

    private static string[] AddressSources(string ip) => [ip, "::ffff:" + ip];
    private static string[] AddressKeys(string ip) => AddressSources(ip).Select(source => "ip:" + source).ToArray();

    private static string ColdAddressMatch(string alias, string keys, bool daily) =>
        $"public.short_event_entity_keys339({alias}.event_kind,{alias}.actor,{alias}.target,{alias}.source," +
        $"{alias}.computer,{alias}.method,{(daily ? "'{}'::jsonb" : alias + ".fields")}) && {keys}::text[]";

    private static string ValidatedAddress(string value) => $$"""
        case when length({{value}})<=64
            and ({{value}} ~ '^[0-9]+(\.[0-9]+){3}$' or {{value}} ~ '^[0-9a-fA-F:.]*:[0-9a-fA-F:.]*$')
            and pg_input_is_valid({{value}},'inet') then {{value}}::inet end
        """;

    private static string ConnectionJoin(bool accounts, bool stationDetails, bool resolveLocalAccount, bool validationSummary = false) =>
        LocalAccountJoin(accounts && resolveLocalAccount, validationSummary) + "\n" + (accounts ? $"""
        {AddressInputs}
        cross join lateral (
            {(stationDetails ? $"""
                select {AddressText($"coalesce(canonical.ip,{ValidatedAddress("inputs.client")},{ValidatedAddress("inputs.network")},{ValidatedAddress(StoredAddressFallback)})")} as value,
                    case when canonical.ip is null then {AddressText(ValidatedAddress("btrim(event.fields->>'IpAddress')"))} end as recorded
                from (select {ValidatedAddress("inputs.ip")} as ip offset 0) canonical offset 0
                """ : $"""
                select {AddressValue("inputs.ip", "inputs.client", "inputs.network", StoredAddressFallback)} as value {(validationSummary ? "" : "offset 0")}
                """)}
        ) address
        """ : """
        cross join lateral (select null::text as workstation) source_fields
        cross join lateral (select null::text as value) address
        """);

    private static string LocalAccountJoin(bool accounts, bool validationSummary = false) => !accounts ? """
        cross join lateral (select null::text as name,null::text as display_name) local_account
        """ : $"""
        left join domains dc_domain on server.role='domain_controller' and dc_domain.id=server.domain_id
        cross join lateral (
            select case when dc_domain.id is not null and native.native_code in (4625,4776)
                        and (lower(left(subjects.account,4))<>'s-1-' or subjects.account !~* '^S-1-[0-9]+(-[0-9]+)+$')
                        then nullif(btrim(split_part(case when strpos(subjects.account,chr(92))=0 then subjects.account
                             else regexp_replace(subjects.account,'^.*'||chr(92)||chr(92),'') end,'@',1)),'') end as name
            {(validationSummary ? "offset 0" : "")}
        ) local_name
        cross join lateral (
            select local_name.name,left(coalesce(nullif(dc_domain.netbios_name,''),dc_domain.fqdn)||chr(92)||local_name.name,256) as display_name
        ) local_account
        """;

    private const string AddressInputs = """
        cross join lateral (
            select left(coalesce(
                nullif(nullif(nullif(btrim(event.method#>>'{$principals,WorkstationName}'),''),'-'),'—'),
                nullif(nullif(nullif(btrim(event.method#>>'{$principals,Workstation}'),''),'-'),'—'),
                nullif(nullif(nullif(btrim(event.fields->>'Workstation'),''),'-'),'—')),256) as workstation
        ) source_fields
        cross join lateral (
            select btrim(event.method#>>'{$principals,IpAddress}') as ip,
                   btrim(event.method#>>'{$principals,ClientAddress}') as client,
                   case when native.native_code=5156 then btrim(event.fields->>'SourceAddress')
                        else btrim(event.method#>>'{$principals,SourceNetworkAddress}') end as network,
                   btrim(event.source) as stored
        ) inputs
        """;

    private const string StoredAddressFallback = """
        case when native.native_code is distinct from 4776
                  and lower(inputs.stored) is distinct from lower(source_fields.workstation)
             then inputs.stored end
        """;

    private static string AddressValue(string ip, string client, string network, string stored) =>
        AddressText($"coalesce({ValidatedAddress(ip)},{ValidatedAddress(client)},{ValidatedAddress(network)},{ValidatedAddress(stored)})");

    private static string AddressText(string value) => $"""
        regexp_replace(host({value}),'^::ffff:([0-9.]+)$','\1')
        """;

    private static string SubjectJoin(bool accounts, bool workstation, bool validationSummary = false)
    {
        if (!accounts) return "cross join lateral (select null::text as account,null::text as initiator,null::text as account_sid) subjects";

        static string Clean(string value) => $"nullif(nullif(nullif(btrim({value}),''),'-'),'—')";
        string Field(string field)
        {
            string canonical = Clean($"event.method#>>'{{$principals,{field}}}'");
            return workstation ? $"coalesce({canonical},{Clean($"event.fields->>'{field}'")})" : canonical;
        }
        string Principal(string kind)
        {
            string name = Field(kind + "UserName");
            string domain = Field(kind + "DomainName");
            return $"case when {domain} is not null and strpos({name},chr(92))=0 and strpos({name},'@')=0 then left({domain}||chr(92)||{name},256) else left({name},256) end";
        }
        string actor = $"nullif({Clean("event.actor")},'S-1-0-0')";
        string target = $"nullif({Clean("event.target")},'S-1-0-0')";
        string subjectSid = Field("SubjectUserSid");
        string targetSid = $"coalesce({Field("TargetUserSid")},{Field("TargetSid")})";
        // Delay formatting names until needed. For 4776 the actor takes
        // precedence and only a recorded SID requires a name comparison.
        string cleanedActor = $"case when lower({actor}) not in (lower(origin.computer),split_part(lower(origin.computer),'.',1)) then {actor} end";
        if (validationSummary)
            return $"""
                cross join lateral (select {cleanedActor} as actor, nullif({targetSid},'S-1-0-0') as target_sid,
                    case when event.channel='Security' and event.provider_name='Microsoft-Windows-Security-Auditing'
                        then event.event_id end as native_code offset 0) native
                cross join lateral (
                    select case when native.native_code=4776 then
                        case when native.actor is null or native.actor=native.target_sid then coalesce({Principal("Target")},native.actor)
                             else native.actor end
                        else coalesce({Principal("Target")},
                            case when lower({target}) not in (lower(origin.computer),split_part(lower(origin.computer),'.',1)) then {target} end,
                            {Principal("Subject")},native.actor) end as account,
                        null::text as initiator,
                        case when native.native_code is null then native.target_sid
                             when native.target_sid is not null and lower(native.actor)=lower({Principal("Target")}) then native.target_sid
                             when lower(left(native.actor,4))='s-1-' and native.actor ~* '^S-1-[0-9]+(-[0-9]+)+$' then native.actor end as account_sid
                    offset 0
                ) subjects
                """;
        string processAccount = workstation ? """
            when 4688 then coalesce(principals.target_name,principals.target_sid,principals.subject_name,principals.subject_sid,
                principals.actor)
            """ : """
            when 4688 then coalesce(principals.target_name,principals.target_sid,principals.subject_name,principals.actor,principals.subject_sid)
            """;
        const string processSid = """
            when native.native_code=4688 then case when principals.target_name is not null or principals.target_sid is not null
                then principals.target_sid else principals.subject_sid end
            """;
        return $"""
            cross join lateral (select {Principal("Target")} as target_name,{Principal("Subject")} as subject_name,
                nullif({targetSid},'S-1-0-0') as target_sid,nullif({subjectSid},'S-1-0-0') as subject_sid,
                {cleanedActor} as actor,
                case when lower({target}) not in (lower(origin.computer),split_part(lower(origin.computer),'.',1)) then {target} end as target
                offset 0
            ) principals
            cross join lateral (
                select case when event.channel='Security' and event.provider_name='Microsoft-Windows-Security-Auditing' then event.event_id end as native_code
            ) native
            cross join lateral (
                select case native.native_code
                    when 4624 then coalesce(principals.target_name,principals.actor,principals.target_sid)
                    when 4625 then coalesce(principals.target_name,principals.actor)
                    when 4672 then coalesce(principals.subject_name,principals.target_name,principals.actor)
                    when 4776 then case when principals.actor is null or principals.actor=principals.target_sid
                        then coalesce(principals.target_name,principals.actor) else principals.actor end
                    when 4739 then coalesce((select left(d.fqdn,256) from domains d where d.id=event.domain_id),
                        {Field("TargetDomainName")})
                    when 4616 then origin.computer
                    when 4719 then null
                    when 4912 then coalesce(principals.target_name,principals.target_sid,principals.target)
                    when 4870 then left({Clean("event.fields->>'Requester'")},256)
                    when 4886 then left({Clean("event.fields->>'Requester'")},256)
                    when 4887 then left({Clean("event.fields->>'Requester'")},256)
                    when 4898 then null
                    {processAccount}
                    else coalesce(principals.target_name,principals.target,principals.target_sid)
                    end as account,
                    case when native.native_code in (4624,4625,4776) then coalesce(principals.subject_name,principals.subject_sid)
                         else coalesce(principals.subject_name,principals.subject_sid,principals.actor) end as initiator,
                    case when native.native_code in (4870,4886,4887,4898) then null
                         when native.native_code=4672 then coalesce(principals.subject_sid,
                             case when principals.subject_name is null then principals.target_sid end)
                         when native.native_code=4776 then case when lower(principals.actor)=lower(principals.target_name)
                             then principals.target_sid end
                         {processSid}
                         else principals.target_sid end as named_sid
                offset 0
            ) roles
            cross join lateral (
                select roles.account,roles.initiator,
                       coalesce(roles.named_sid,case when native.native_code in (4624,4625,4672,4776)
                           and principals.actor ~* '^S-1-[0-9]+(-[0-9]+)+$' and principals.actor<>'S-1-0-0' then principals.actor end) as account_sid
            ) subjects
            """;
    }
}
