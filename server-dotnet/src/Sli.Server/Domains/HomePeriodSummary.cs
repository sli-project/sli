using System.Text.Json;
using System.Text.Json.Nodes;
using System.Globalization;
using Sli.Server.Entities;
using Sli.Server.Access;
using Sli.Server.Ad;
using Sli.Server.Auth;
using Sli.Server.Gpo;
using Sli.Server.Reporting.V2;
using Sli.Server.Problems;
using Sli.Server.Storage.EventReports;
using Sli.Server.Storage.Lifecycle;
using static Sli.Server.Domains.HomeJson;
using static Sli.Server.Domains.HomePresentation;

namespace Sli.Server.Domains;

internal sealed class HomePeriodSummary(HomeSummaryReaders reads, IGpoReadStore? gpo, IConfiguration? configuration,
    ILogger<HomeSummaryService>? logger, IAdV2Store? ad, IProblemRepository? problemStore, IAdReportStore? changeStore)
{
    internal static string? ChangeName(JsonObject row)
    {
        var account = row["affected_account"];
        string? name = row["group"]?["name"]?.ToString() ?? account?["name"]?.ToString()
            ?? row["member"]?["name"]?.ToString() ?? row.Text("target_text") ?? row.Text("name");
        if (!AdSecurity.IsDirectoryChange(row.Number("event_id"))) return name;
        if (account?["display_name"]?.ToString() is { Length: > 0 } display) return display;
        var principal = new JsonObject { ["name"] = account?["distinguished_name"]?.ToString() ?? name };
        DomainChangeNames.AddDisplayName(principal);
        return principal.Text("display_name") ?? name;
    }

    private sealed record WeakSpot(string Key, string? Label, string? Name, string? Expected, string? Actual,
        DateTimeOffset? At, string? Href, string? LabelKey = null);

    // Validate publication once for the changed IDs. External witnesses still
    // require the exact domain check, even with a matching core projection.
    internal static readonly string ContextDelta = $$"""
        with candidates as materialized (
            select findings.id,findings.rule_code,findings.created_at,findings.closed_at::timestamptz as closed_at
            {{HomeSummarySql.Population}}
            where ((findings.created_at>=@since and findings.created_at<@now)
                or (findings.closed_at::timestamptz>=@since and findings.closed_at::timestamptz<@now))
              and not ({{ProblemRepository.Accepted}})
        ), published as materialized (
            select finding_id from public.home_published_findings424(array(select id from candidates))
        )
        select count(*) filter (where findings.created_at>=@since and findings.created_at<@now) as new_count,
               count(*) filter (where findings.closed_at>=@since and findings.closed_at<@now) as closed_count
        from candidates findings
        join published on published.finding_id=findings.id
        left join problem_queue_evidence443 witnesses on witnesses.finding_id=findings.id
        left join problem_queue_external443 external_evidence on external_evidence.finding_id=findings.id
        where (findings.rule_code<>'semantic.qw.file-acl-broad-write' or semantic_finding_in_domains_v265(findings.id,null))
          and not ({{ProblemRepository.Suppressed}})
          and case when external_evidence.finding_id is not null or findings.rule_code='semantic.qw.file-acl-broad-write'
                   then semantic_finding_in_domains_v265(findings.id,@ids)
                   else cardinality(witnesses.domain_ids)>0 and witnesses.domain_ids <@ @ids::bigint[] end
        """;

    internal async Task<JsonObject> Build(IReadOnlyList<HomeReport> reports, IReadOnlyList<DomainItem> domains,
        Principal principal, HomeSummaryQuery query, CancellationToken ct)
    {
        var window = query.Period!;
        bool openQueue = query.OpenQueue;
        bool includeQueue = query.Section != "context";
        bool includeContext = query.Section != "queue";
        var candidates = domains.Where(d => d.Id == query.Domain || !d.IsArchived).ToArray();
        var chosen = query.Domain is { } domain ? candidates.First(d => d.Id == domain) : candidates.FirstOrDefault();
        DomainItem[] selection = chosen is null ? [] : [chosen];
        var windowArgs = new (string Key, object? Value)[] { ("from", window.From), ("to", window.To) };
        var links = new Dictionary<string, object?> { ["domain"] = chosen?.Id };
        var filters = new Dictionary<string, object?>(links) {
            ["period"] = "custom", ["from"] = HomeWindow.Iso(window.From), ["to"] = HomeWindow.Iso(window.To)
        };
        HomeReport? Report(string key) => reports.FirstOrDefault(r => r.Key == key && r.Registered && r.Available());
        long[] Ids(HomeReport? report) => report?.Intersect(selection) ?? [];

        AccessDecision? Access(HomeReport? report) => report?.Capabilities is { } capabilities
            ? new(principal.Role, capabilities, reports.Select(item => item.Decision).DistinctBy(item => item.ReportKey).ToArray()) : null;
        var queue = Report("security.problems");
        var infrastructure = Report("ad.infrastructure");
        var journal = Report("events.journal");
        var domainChanges = Report("security.events.chains");
        var policies = Report("ad.gpo.v2");
        var queueIds = Ids(queue);
        var queueAccess = Access(queue);
        var changesAccess = Access(domainChanges);
        bool sharedQueue = openQueue && problemStore is not null;
        bool sharedChanges = openQueue && changeStore is not null;
        var openLink = sharedQueue ? new Dictionary<string, object?>(links) {
            ["queue_view"] = "open", ["period"] = query.Preset,
            ["from"] = query.Preset == "custom" ? HomeWindow.Iso(window.From) : null,
            ["to"] = query.Preset == "custom" ? HomeWindow.Iso(window.To) : null,
            ["limit"] = query.QueueLimit
        } : new Dictionary<string, object?>(links) { ["population"] = "open" };
        var dcIds = Ids(infrastructure);
        var policyIds = Ids(policies);
        var eventScope = chosen is null ? null : EventScope(journal, chosen.Id);
        var retention = eventScope is null ? window.From : EventReadService.ShortBoundary(configuration);
        bool queueIdentity = queueIds.Length > 0 && queue!.Fields(queueIds, "identity_basic");
        bool queueTechnical = queueIds.Length > 0 && queue!.Fields(queueIds, "technical");
        bool queueEvidence = queueTechnical && queue!.Fields(queueIds, "raw_evidence");
        bool eventLinks = chosen is not null && journal?.Fields([chosen.Id], "raw_evidence") == true;
        bool eventIdentity = chosen is not null && journal?.Fields([chosen.Id], "identity_basic") == true;
        bool objectLinks = infrastructure?.Capabilities?.Decide("entity.view").Allowed == true
            || queue?.Capabilities?.Decide("entity.view").Allowed == true;

        var operatorTask = ReadBlock("operators", openQueue && queueIds.Length > 0
            ? reads.Read(HomePeriodSql.OperatorContext, ct, ("session", principal.Type == "session"), ("user", principal.Id))
            : Task.FromResult<IReadOnlyList<JsonObject>>([]));
        long? adFailures = null, adTotal = null, allDomainChanges = null;
        string? adFailureState = null;
        var checkReaders = new (string Key, Task<WeakSpot[]?> Read)[]
        {
            ("ad.infrastructure", ReadAdWeakSpots(infrastructure, "controls")),
            ("ad.users.v2", ReadAdWeakSpots(Report("ad.users.v2"), "checks")),
            ("ad.computers.v6", ReadAdWeakSpots(Report("ad.computers.v6"), "checks")),
            ("ad.gpo.v2", ReadBlock("ad.gpo.v2", includeContext && openQueue && policyIds.Length > 0 && gpo is not null
                ? ReadGpoWeakSpots() : Task.FromResult<WeakSpot[]>([])))
        };
        var problemsTask = ReadBlock("problems", !includeQueue || queueIds.Length == 0 ? Task.FromResult<IReadOnlyList<JsonObject>>([]) : ReadProblems());
        var deltaTask = includeContext ? ReadSignInDelta() : Task.FromResult<JsonObject?>(null);
        var controllerTask = ReadBlock("controllers", openQueue || dcIds.Length == 0 ? Task.FromResult<IReadOnlyList<JsonObject>>([])
            : reads.Read(HomePeriodSql.Controllers, ct, ("ids", dcIds), ("to", window.To)));
        var passwordTask = ReadBlock("password-policy", !includeContext || dcIds.Length == 0 || !infrastructure!.Fields(dcIds, "technical") ? Task.FromResult<IReadOnlyList<JsonObject>>([])
            : reads.Read(HomePeriodSql.PasswordPolicyChanges, ct, [.. windowArgs, ("ids", dcIds)]));
        var gpoTask = ReadBlock("gpo-history", !includeContext || policyIds.Length == 0 || gpo is null || !policies!.Fields(policyIds, "technical", "identity_basic") ? Task.FromResult<IEnumerable<JsonObject>>([]) : ReadGpo());
        var activityTask = ReadBlock("activity", !openQueue && eventScope is { } activityScope ? ReadActivity(activityScope) : Task.FromResult<IReadOnlyList<JsonObject>>([]));
        long? domainChangeCount = null;
        bool domainChangesUnconfirmed = false;
        var eventsTask = ReadBlock("changes", !includeContext ? Task.FromResult<IReadOnlyList<JsonObject>>([])
            : sharedChanges ? ReadDomainChanges() : eventScope is { } changeScope ? ReadEventChanges(changeScope) : Task.FromResult<IReadOnlyList<JsonObject>>([]));
        await Task.WhenAll([problemsTask, deltaTask, controllerTask, passwordTask, gpoTask, activityTask, eventsTask,
            .. checkReaders.Select(reader => (Task)reader.Read)]);

        var problems = await problemsTask;
        var controllers = await controllerTask;
        var events = await eventsTask;
        var passwords = await passwordTask;
        var gpoChanges = await gpoTask;
        bool changesAvailable = (sharedChanges ? CanReadChanges() : eventScope is not null)
            || dcIds.Length > 0 && infrastructure!.Fields(dcIds, "technical")
            || policyIds.Length > 0 && gpo is not null && policies!.Fields(policyIds, "technical", "identity_basic");
        var hours = await activityTask;
        var counts = problems?.SingleOrDefault();
        var problemRows = Rows(counts?["items"]).Select(row =>
        {
            long id = row.Number("id");
            var view = sharedQueue && queueAccess is not null ? ProblemPresentation.Finding(row, new(queueAccess), query.Language, queue: true, includeDescription: false) : null;
            var (name, fact) = view is null ? HomePresentation.PeriodProblem(row, query, queueIdentity)
                : HomePresentation.QueueProblem(view, query.Language);
            var password = row["presentation_facts"];
            var subject = row["subject"];
            var accountCount = row["password_totals"]?["accounts"] is null
                ? row["password"].Number("accounts") : row["password_totals"].Number("accounts");
            var lookup = DisplayName(subject.Text("group_name")) ?? (accountCount <= 1 ? name : null);
            var entity = row["entity"];
            var observations = Rows(row["observations"]).Select(observation => new {
                at = observation.Stamp("at"), event_id = observation.Number("event_kind"),
                source = DisplayName(observation.Text("source")),
                href = queueEvidence && eventLinks && eventScope is not null && (!openQueue || observation.Stamp("at") >= retention) ? "/app/events/" + observation.Number("event_id") : null
            }).ToArray();
            return new {
                id, name, fact,
                severity = view.Text("severity") ?? row.Text("severity") ?? "unknown",
                first_at = openQueue && Problems.ProblemPresentation.IsPasswordFinding(row.Text("rule_code") ?? "")
                    ? password.Stamp("first") ?? row["password_totals"].Stamp("first_at") ?? row["password"].Stamp("first_at") : null,
                at = row.Stamp("last_seen_utc") ?? row.Stamp(openQueue ? "last_seen" : "first_seen"),
                source = openQueue && queueTechnical
                    ? DisplayName(row.Text("source")) ?? observations.FirstOrDefault()?.source
                    : observations.FirstOrDefault()?.source,
                status = row.Text("status"), assignee = view is null ? row.Text("assignee") : view.Text("assigned_to"),
                assignee_state = view is null ? row.Text("assignee_state") : view.Text("assigned_to") is null ? "unassigned" : "assigned",
                occurrence_count = row.Number("occurrence_count"),
                repeats_href = openQueue && queueIdentity && queueTechnical && row.Number("occurrence_count") > 1
                    && (row["problem_cohort"] ?? row["key"]) is JsonArray key ? HomeSummaryQuery.Href("security.problems",
                        new Dictionary<string, object?>(links) { ["queue_view"] = query.QueueFilter == "in_work" ? "active" : "open",
                            ["fold"] = "false", ["cohort"] = key.ToJsonString() }) : null,
                observations,
                observations_are_sample = row["password_totals"].Number("attempts") >
                    observations.Count(observation => observation.event_id is 4625 or 4771 or 4776),
                href = HomeSummaryQuery.Href("security.problems", sharedQueue
                    ? new Dictionary<string, object?>(openLink) {
                        ["problem"] = id, ["group"] = 1, ["queue_view"] = query.QueueFilter == "in_work" ? "active" : "open"
                    }
                    : new Dictionary<string, object?>(links) { ["id"] = id }),
                attack = view?["queue_attack"].Copy(),
                object_href = objectLinks && lookup is not null && entity.Number("id") > 0
                    && string.Equals(lookup, DisplayName(entity.Text("name")), StringComparison.OrdinalIgnoreCase)
                    ? "/app/entities/" + entity.Number("id") : null,
                events_href = !openQueue && eventScope is not null && lookup is not null
                    ? HomeSummaryQuery.Href("events.journal", new Dictionary<string, object?>(filters) { ["q"] = lookup }) : null
            };
        }).ToArray();
        var problemsById = problemRows.ToDictionary(row => row.id);

        var eventChanges = events?.Where(row => !openQueue || row.Number("event_id") != 4740).Select(row => Object(new {
            at = row.Stamp("at"), name = DisplayName(sharedChanges ? row.Text("name") : ChangeName(row)), event_id = row.Number("event_id"),
            initiator = DisplayName(row.Text("initiator")), value = DisplayName(row.Text("value")),
            attribute = DisplayName(row.Text("attribute")),
            attribute_key = row.Text("attribute") is { } attribute ? DomainChangeNames.AttributeKey(attribute) : null,
            operation = row.Text("operation") ?? DomainChangeNames.Operation(row.Text("operation_type")),
            permissions = row["permissions"].Copy(),
            before = DisplayName(row.Text("before")), after = DisplayName(row.Text("after")),
            href = eventLinks && row.Number("id") > 0 && row.Stamp("at") >= retention ? "/app/events/" + row.Number("id") : null
        }));
        var passwordChanges = passwords?.Select(row => Object(new {
            at = row.Stamp("at"), name = row.Text("name"), kind = "password", field = row.Text("field"),
            before = Scalar(row["before"]), after = Scalar(row["after"]), before_at = row.Stamp("before_at")
        }));
        var changeRows = eventChanges?.Concat(passwordChanges ?? []).Concat(gpoChanges ?? [])
            .OrderByDescending(row => row.Stamp("at")).ToArray();
        var result = Object(new {
            domains = candidates.Select(d => new { id = d.Id, name = d.DisplayName }), domain_id = chosen?.Id,
            from = window.From, to = window.To, updated_at = query.Now,
            problems = problems is null ? null : new {
                new_count = counts?["new_count"], closed_count = counts?["closed_count"], open_count = counts?["open_count"],
                unassigned_count = counts?["unassigned_count"], in_work_count = counts?["in_work_count"],
                page = counts?["page"], has_more = counts?["has_more"], items = problemRows, href = counts is not null ? HomeSummaryQuery.Href("security.problems",
                    openLink) : null
            },
            controllers = controllers is null ? null : new {
                items = controllers.OrderBy(row => row.Text("name"), StringComparer.Ordinal)
                    .Select(row => Controller(row, window.To, objectLinks)),
                href = dcIds.Length > 0 ? HomeSummaryQuery.Href("ad.infrastructure", openQueue ? filters : links) : null
            },
            changes = eventChanges is null || passwordChanges is null || gpoChanges is null ? null : new {
                items = changeRows!.Take(openQueue ? 10 : 200),
                state = chosen is null || domainChangesUnconfirmed ? "not_collected" : changesAvailable ? "available" : "unavailable",
                total = chosen is not null && changesAvailable && !domainChangesUnconfirmed
                    ? (domainChangeCount ?? eventChanges.Count()) + passwordChanges.Count() + gpoChanges.Count() : (long?)null,
                href = Ids(domainChanges).Length > 0 && (!sharedChanges || CanReadChanges()) ? HomeSummaryQuery.Href("security.events.chains", filters)
                    : openQueue ? null : eventScope is not null ? HomeSummaryQuery.Href("events.journal", filters)
                    : dcIds.Length > 0 ? HomeSummaryQuery.Href("ad.infrastructure", new Dictionary<string, object?>(filters) { ["tab"] = "changes" })
                    : policyIds.Length > 0 ? HomeSummaryQuery.Href("ad.gpo.v2", new Dictionary<string, object?>(filters) { ["tab"] = "changes" }) : null
            },
            activity = hours is null ? null : new {
                hours,
                markers = Rows(counts?["markers"]).Select(row => {
                    var problem = problemsById.GetValueOrDefault(row.Number("id"));
                    return new { at = row.Stamp("at"), severity = row.Text("severity"), name = problem?.name, fact = problem?.fact };
                })
            }
        });
        // An all-domain grant distinguishes an empty domain inventory from an empty access scope.
        if (domains.Count == 0 && queue?.Grant.Kind == DomainGrantKind.All && result["problems"] is JsonObject emptyProblems)
        {
            emptyProblems["open_count"] = 0;
            emptyProblems["hygiene"] = 0;
            emptyProblems["other"] = 0;
        }
        if (openQueue)
        {
            result.Remove("activity");
            result.Remove("controllers");
            result["active_operator_count"] = (await operatorTask)?.SingleOrDefault()?["active_operator_count"].Copy();
            result["since_previous_login"] = await deltaTask;
            var checkResults = await Task.WhenAll(checkReaders.Select(async reader => (reader.Key, Items: await reader.Read)));
            var deviations = checkResults.SelectMany(source => (source.Items ?? [])
                    .Select((item, index) => new { item, index, report = source.Key }))
                    .OrderBy(row => row.index)
                    .ThenBy(row => row.report, StringComparer.Ordinal).ToArray();
            // An unscoped Home defaults to one domain. Its report links may cover several.
            if (includeContext)
                result["sidebar_counts"] = Object(new {
                    ad_failures = query.Domain.HasValue ? adFailures : null,
                    ad_total = query.Domain.HasValue ? adTotal : null,
                    ad_failures_state = query.Domain.HasValue ? adFailureState : null,
                    domain_changes = query.Domain.HasValue && events is not null ? allDomainChanges : null
                });
            result["weak_spots"] = Object(new {
                items = deviations.Take(10).Select(row => new { id = row.report + ":" + row.item.Key, label = row.item.Label, label_key = row.item.LabelKey,
                        name = row.item.Name, expected = row.item.Expected, actual = row.item.Actual, at = row.item.At,
                        href = row.item.Href, row.report }),
                total = deviations.Length,
                href = dcIds.Length > 0 ? HomeSummaryQuery.Href("ad.infrastructure", new Dictionary<string, object?>(links) {
                    ["tab"] = "controls", ["qualification"] = "failed" }) : deviations.FirstOrDefault()?.item.Href,
                failed = checkResults.Where(source => source.Items is null).Select(source => source.Key)
            });
        }
        if (query.Section is { } section) result["section"] = section;
        return result;

        async Task<IReadOnlyList<JsonObject>> ReadProblems()
        {
            if (!openQueue)
                return await reads.Read(HomePeriodSql.Problems, ct, [.. windowArgs, ("ids", queueIds), ("identity", queueIdentity), ("technical", queueTechnical)]);
            if (sharedQueue)
            {
                if (queueAccess is null) return [];
                var access = new ProblemAccess(queueAccess);
                var scope = access.Scope("security.queue").Domains();
                var ids = scope is null ? queueIds : scope.Intersect(queueIds).ToArray();
                if (ids.Length == 0) return [];
                var raw = await problemStore!.FindingsAsync(new(null, null, null, HomeWindow.Iso(window.From),
                    HomeWindow.Iso(window.To), null, null, ids, query.QueueLimit, false) {
                    Population = "open",
                    QueueView = query.QueueFilter == "in_work" ? "active" : "open",
                    PageQueue = true, QueueList = true, GroupQueue = true,
                    QueueAssigneesVisible = queueIdentity, SeverityFirst = true, Timezone = query.TimeZone,
                    QueueUnassignedOnly = query.QueueFilter == "unassigned", QueueOffset = (query.QueuePage - 1L) * query.QueueLimit
                }, access, ct);
                bool unknown = raw["items"] is JsonArray { Count: 0 } && raw.Text("state") is "partial" or "stale";
                return [new JsonObject {
                    ["open_count"] = unknown ? null : JsonValue.Create(SecurityProblemsReader.OpenCount(raw)),
                    ["in_work_count"] = unknown ? null : JsonValue.Create(SecurityProblemsReader.InWorkCount(raw)),
                    ["unassigned_count"] = unknown || raw.Boolean("show_assignment") != true ? null
                        : JsonValue.Create(SecurityProblemsReader.UnassignedOpenCount(raw)),
                    ["page"] = query.QueuePage, ["has_more"] = raw["has_more"].Copy(), ["items"] = raw["items"].Copy()
                }];
            }
            var operators = (await operatorTask)?.SingleOrDefault();
            bool showAssignment = queueIdentity && operators.Number("active_operator_count") >= 2;
            bool reset = query.QueueFilter == "unassigned" && !showAssignment;
            return await reads.Read(HomePeriodSql.OpenQueue, ct, ("ids", queueIds), ("identity", queueIdentity),
                ("assignment", showAssignment), ("technical", queueTechnical), ("queue", reset ? "all" : query.QueueFilter),
                ("limit", query.QueueLimit), ("offset", reset ? 0L : (query.QueuePage - 1L) * query.QueueLimit));
        }

        async Task<JsonObject?> ReadSignInDelta()
        {
            var operators = (await operatorTask)?.SingleOrDefault();
            var since = operators.Stamp("previous_login_at");
            if (since is null || since >= query.Now) return null;
            var signInSql = operators.Boolean("has_domain_projection") != true
                ? HomePeriodSql.SincePreviousLogin
                : query.Section == "context" ? ContextDelta : HomePeriodSql.SincePreviousLoginProjected;
            var rows = await ReadBlock("sign-in", reads.Read(signInSql, ct, ("ids", queueIds),
                ("since", since.Value), ("now", query.Now)));
            if (rows?.SingleOrDefault() is not { } row) return null;
            return Object(new {
                from = since.Value, to = query.Now, new_count = row.Number("new_count"), closed_count = row.Number("closed_count"),
                new_href = HomeSummaryQuery.Href("security.problems", new Dictionary<string, object?>(links) {
                    ["queue_view"] = "all", ["fold"] = "false",
                    ["created_from"] = HomeSummaryQuery.Iso(since.Value), ["created_to"] = HomeSummaryQuery.Iso(query.Now)
                }),
                closed_href = HomeSummaryQuery.Href("security.problems", new Dictionary<string, object?>(links) {
                    ["queue_view"] = "resolved", ["fold"] = "false",
                    ["closed_from"] = HomeSummaryQuery.Iso(since.Value), ["closed_to"] = HomeSummaryQuery.Iso(query.Now)
                })
            });
        }

        async Task<WeakSpot[]?> ReadAdWeakSpots(HomeReport? report, string tab)
        {
            var ids = Ids(report);
            if (!includeContext || !openQueue || ad is null || report is null || ids.Length == 0) return [];
            var definition = AdV2Endpoints.Definitions[report.Key];
            bool Fields(IEnumerable<string> required) => report.Fields(ids, required.ToArray());
            if (!Fields(AdV2Endpoints.Strings(definition?["view_fields"]?[tab])
                .Concat(AdV2Endpoints.Strings(definition?["param_fields"]?[tab == "controls" ? "row_id" : "check"]))
                .Concat(report.Key == "ad.users.v2" ? AdV2Endpoints.Strings(definition?["param_fields"]?["account_rows"]) : []))) return [];
            var parameters = tab == "controls" ? new JsonObject { ["qualification"] = "failed" } : new JsonObject();
            var request = new AdV2Request(report.Key, "view", null, ids, parameters, tab, null, false, 200, null, query.TimeZone);
            var data = await ReadBlock(report.Key, tab == "controls"
                ? HomeDirectoryControls.Read(ad, report, ids, query, parameters, ct)
                : query.Section == "context" && tab == "checks" && ad is AdV2Store && reads.Connections is { } db
                ? HomeReviewChecks.ReadAsync(db, request, configuration, ct)
                : ad.ReadAsync(request, Fields, ct));
            if (!report.Available() || data.Text("state") == "denied") return [];
            if (data is null || data.Text("state") is "error" or "unavailable") return null;
            bool english = DomainHttp.SelectEnglish(query.Language);
            if (tab == "controls")
            {
                // The sidebar links to failed infrastructure controls only. Other checks and
                // the sample of weak spots have separate scopes and independent limits.
                var state = data.Text("state");
                bool limited = state is "partial" or "stale";
                if (data["filtered_count"] is JsonValue count && count.GetValueKind() == JsonValueKind.Number
                    && long.TryParse(count.ToJsonString(), NumberStyles.None, CultureInfo.InvariantCulture, out long failed)
                    && (state is "ok" or "empty" || limited && failed > 0))
                {
                    adFailures = failed;
                    if (data["overview_total"] is JsonValue total && total.GetValueKind() == JsonValueKind.Number
                        && long.TryParse(total.ToJsonString(), NumberStyles.None, CultureInfo.InvariantCulture, out long visible)
                        && visible >= failed) adTotal = visible;
                    adFailureState = limited ? state : null;
                }
                var localized = ReportPresentation.Apply(data, english);
                return Rows(localized["items"]).Where(row => row.Text("qualification") == "failed" && row.Text("row_id") is not null)
                    .DistinctBy(row => row.Text("row_id"))
                    .Select(row => new WeakSpot(row.Text("row_id")!, row.Text("label"), row.Text("entity_name") ?? row.Text("domain_name"),
                        row.Text("expected_condition"), row.Text("actual_text"), row.Stamp("observed_at_utc"),
                        HomeSummaryQuery.Href(report.Key, new Dictionary<string, object?>(links) {
                            ["tab"] = tab, ["qualification"] = "failed", ["row_id"] = row.Text("row_id")
                        }))).ToArray();
            }
            AdReviewChecks.Localize(data, english);
            bool canOpenObjects = report.Capabilities?.Decide("entity.view").Allowed == true;
            return Rows(data["items"]).Where(row => row.Text("key") is not (null or "new_computer" or "locked_out"))
                .SelectMany(row => Rows(row["objects"]).Select(item =>
                {
                    long id = item.Number("entity_id");
                    string? name = item.Text("name");
                    var checkFilters = new Dictionary<string, object?>(links) { ["tab"] = tab, ["check"] = row.Text("key") };
                    if (id > 0) checkFilters["entity_id"] = id;
                    return new WeakSpot($"{row.Text("key")}:{id}:{name}", row.Text("title"), name,
                        row.Text("expected_condition"), item.Text("actual_text"), item.Stamp("observed_at_utc"),
                        id > 0 && canOpenObjects ? "/app/entities/" + id : HomeSummaryQuery.Href(report.Key, checkFilters));
                })).ToArray();
        }

        async Task<WeakSpot[]> ReadGpoWeakSpots()
        {
            var pair = await gpo!.PairAsync(policyIds, ct);
            if (pair["current"] is not JsonObject snapshot)
            {
                if (pair.Text("state") is "error" or "unavailable") throw new GpoSourceException();
                return [];
            }
            if (policies?.Available() != true) return [];
            if (!policies.Fields(policyIds, "technical", "identity_basic")) return [];
            return Rows(GpoInventory.Filter(snapshot, "version_mismatch").Items).SelectMany(policy =>
                Rows(policy["reasons"]).Where(reason => reason.Text("code") == "version_mismatch" && reason.Text("category") == "deviation")
                    .Select(reason => new WeakSpot(policy.Text("id") ?? policy.Text("name") ?? "", null,
                        policy.Text("display_name") ?? policy.Text("name"), null, reason.Text("fact"),
                        pair.Stamp("observed_at_utc"), HomeSummaryQuery.Href("ad.gpo.v2", new Dictionary<string, object?>(links) {
                            ["tab"] = "gpos", ["view"] = "version_mismatch", ["q"] = policy.Text("display_name") ?? policy.Text("name")
                        }), "reports.v2.ad.gpo.v2.reasons.version_mismatch.title"))).ToArray();
        }

        async Task<T?> ReadBlock<T>(string block, Task<T> read) where T : class
        {
            long started = System.Diagnostics.Stopwatch.GetTimestamp();
            try { return await read; }
            catch (Exception error) when (!ct.IsCancellationRequested && error is (Npgsql.NpgsqlException or TimeoutException or GpoSourceException))
            {
                logger?.LogWarning("Home block read failed for {Block} ({ErrorType})", block, error.GetType().Name);
                return null;
            }
            finally
            {
                logger?.LogDebug("Home block {Block} took {ElapsedMs:F2} ms", block,
                    System.Diagnostics.Stopwatch.GetElapsedTime(started).TotalMilliseconds);
            }
        }

        async Task<IEnumerable<JsonObject>> ReadGpo()
        {
            var history = await gpo!.HistoryAsync(policyIds, window.From, window.To, "", ct);
            var changes = Rows(history["items"]).Where(row => row.Text("id") is not null).OrderByDescending(row => row.Stamp("observed_at")).Take(200).ToArray();
            if (changes.Length == 0) return [];
            var details = await reads.Read(HomePeriodSql.GpoPresentation, ct,
                [.. windowArgs, ("ids", policyIds), ("records", changes.Select(row => row.Text("id")!).ToArray())]);
            var byRecord = details.ToLookup(row => row.Text("record_id"), StringComparer.Ordinal);
            var href = HomeSummaryQuery.Href("ad.gpo.v2", new Dictionary<string, object?>(filters) { ["tab"] = "changes" });
            return changes.Select(row =>
            {
                var detail = byRecord[row.Text("id")].FirstOrDefault();
                var before = VerifiedValue(detail.Text("before_value"), row.Text("before_sha256"));
                var after = VerifiedValue(detail.Text("after_value"), row.Text("after_sha256"));
                return Object(new {
                    at = detail.Stamp("at") ?? row.Stamp("observed_at"), before_at = detail.Stamp("before_at"), kind = "gpo", operation = row.Text("kind"),
                    name = detail.Text("name") ?? (row.Text("field") == "display_name" ? after ?? before : null),
                    label = detail.Text("label"), before, after, href
                });
            });
        }

        bool CanReadChanges() => chosen is not null && changesAccess is not null &&
            AdReportEndpoints.Allowed(changesAccess, "security", chosen.Id);

        async Task<IReadOnlyList<JsonObject>> ReadDomainChanges()
        {
            if (!CanReadChanges()) return [];
            long id = chosen!.Id;
            var raw = await changeStore!.ReadAsync(new("security", false, false, id,
                new AdPeriod(window.From, window.To), 10,
                new JsonObject { ["changes_view"] = "all", ["repeat_mode"] = "collapsed", ["changes_order"] = "desc" }, null)
            {
                AuthenticationCutoff = EventReadService.ShortBoundary(configuration),
                ExcludeAccountLockouts = true,
                SecurityAccess = changesAccess,
                ChangeProblemDomains = SecurityEventsReader.ChangeProblemDomains(changesAccess!),
                IncludeChangeGpoNames = ResourceAccessDecisions.ReportAction(changesAccess!, "ad.gpo.v2", "view",
                    [[new("domain", id)]], new HashSet<string> { "identity_basic" }).Allowed,
                IncludeChangeSnapshotValues = ResourceAccessDecisions.ReportAction(changesAccess!, "ad.users.v2", "view",
                    [[new("domain", id)]], new HashSet<string> { "identity_basic", "technical" }).Allowed
            }, false, ct);
            string? state = raw.Text("state");
            if (state is "error" or "unavailable" or "denied" or "not_authorized") throw new GpoSourceException();
            // Only the grouped all-tab total corresponds to the destination. When the only
            // groups were lockouts the preview itself may have no remaining observations.
            if (long.TryParse(raw["change_counts"]?["all"]?.ToString(), out long all) &&
                (all > 0 && state is "available" or "empty" or "not_collected" || all == 0 && state == "empty"))
                allDomainChanges = all;
            domainChangesUnconfirmed = state is "not_collected" or "empty_unverified";
            if (raw["filtered_count"] is JsonValue) domainChangeCount = raw.Number("filtered_count");
            return Rows(raw["items"]).Select(row => new JsonObject {
                ["id"] = row["event_db_id"].Copy(), ["at"] = row["time_created_utc"].Copy(), ["event_id"] = row["event_id"].Copy(),
                ["name"] = ChangeName(row),
                ["attribute"] = row["change"]?["attribute"].Copy(),
                ["operation"] = row["change"]?["operation"].Copy(),
                ["permissions"] = row["change"]?["permissions"].Copy(),
                ["initiator"] = row["actor"]?["name"].Copy(), ["value"] = (row["change"]?["observed_value"] ?? row["value_text"]).Copy(),
                ["before"] = row["before_text"].Copy(), ["after"] = row["after_text"].Copy()
            }).ToArray();
        }

        Task<IReadOnlyList<JsonObject>> ReadEventChanges((string Sql, Dictionary<string, object> Parameters) scope)
        {
            var source = EventReadService.ShortSource("@from", daily: false);
            (string Key, object? Value)[] args = [
                .. windowArgs, ("ids", new[] { chosen!.Id }), .. scope.Parameters.Select(p => (p.Key, (object?)p.Value))
            ];
            return openQueue
                ? reads.Read(HomePeriodSql.OpenQueueChanges(source, scope.Sql), ct,
                    [.. args, ("queue_access", queueIds.Length > 0), ("assignment", false), ("event_identity", eventIdentity),
                     ("kinds", AdSecurity.ChangeEventIds().Where(id => id is not (4723 or 4724 or 4740)).Distinct().ToArray())])
                : reads.Read(HomePeriodSql.EventChanges(source, scope.Sql), ct, args);
        }

        async Task<IReadOnlyList<JsonObject>> ReadActivity((string Sql, Dictionary<string, object> Parameters) scope)
        {
            var zone = TimeZoneInfo.FindSystemTimeZoneById(query.TimeZone);
            var local = TimeZoneInfo.ConvertTime(window.From, zone);
            var hour = local.AddTicks(-(local.Ticks % TimeSpan.TicksPerHour)).ToUniversalTime();
            var localStart = DateOnly.FromDateTime(local.DateTime);
            DateTimeOffset Midnight(DateOnly date)
            {
                var midnight = date.ToDateTime(TimeOnly.MinValue);
                while (zone.IsInvalidTime(midnight)) midnight = midnight.AddMinutes(1);
                return new(TimeZoneInfo.ConvertTimeToUtc(midnight, zone));
            }
            var history = Midnight(localStart.AddDays(-7));
            string source = EventReadService.ShortSource("@read_from", daily: false);
            var schema = await reads.ReadActivity("select to_regclass('public.failed_logon_counts') is not null as present", ct);
            if (schema.FirstOrDefault()?.Flag("present") == true)
                source += "\nunion all\n" + EntityShortSql.FailedLogonCounts("@read_from", "@to", "and c.event_kind=4625");
            return await reads.ReadActivity(HomePeriodSql.Activity(source, scope.Sql), ct,
                [.. windowArgs, ("ids", new[] { chosen!.Id }), ("zone", query.TimeZone), ("hour", hour),
                 ("read_from", history > retention ? history : retention),
                 .. scope.Parameters.Select(p => (p.Key, (object?)p.Value))]);
        }
    }

    private static (string Sql, Dictionary<string, object> Parameters)? EventScope(HomeReport? journal, long domain)
    {
        if (journal?.Capabilities is not { } capabilities || !journal.Fields([domain], "security", "technical")) return null;
        const string auditing = "e.domain_id=any(@ids) and (e.provider_name='Microsoft-Windows-Security-Auditing' "
            + "or lower(e.provider_name)='microsoft-windows-security-auditing')";
        var compiler = new EventSearchSql();
        if (capabilities.IsOwner)
            return (auditing + " and (e.channel='Security' or lower(e.channel)='security')", compiler.Parameters);
        if (!capabilities.Capabilities.Contains("events.view") && !capabilities.ResourceCapabilities.Contains("events.view")) return null;
        var rules = capabilities.Policies.Where(p => p.CapabilityKey == "events.view").ToArray();
        var parts = new List<string> { auditing, "e.channel='Security'",
            "exists (select 1 from servers s where s.id=e.server_id and s.domain_id=e.domain_id)" };
        try
        {
            if (!capabilities.Capabilities.Contains("events.view"))
                parts.Add(compiler.Scope(rules.Where(p => p.Valid && p.Effect == "allow").Select(p => p.Scope)));
            foreach (var deny in rules.Where(p => p.Effect == "deny"))
                parts.Add(deny.Valid ? "not (" + compiler.Scope([deny.Scope]) + ")" : "false");
        }
        catch (EventSearchException) { return null; }
        return (string.Join(" and ", parts.Select(part => "(" + part + ")")), compiler.Parameters);
    }

    private static object Controller(JsonObject row, DateTimeOffset end, bool link)
    {
        var attributes = row["attributes"];
        var checks = new List<object>();
        int passed = 0;
        void Check(string key, bool ok, string? actual)
        {
            if (ok) passed++;
            else checks.Add(new { key, actual });
        }
        foreach (var (field, key) in new[] {
            ("dns_state", "dns"), ("sysvol_state", "sysvol"), ("services_state", "services"),
            ("connectivity_state", "connectivity"), ("advertising_state", "advertising"), ("time_service_state", "time")
        })
        {
            var value = attributes.Text(field)?.ToLowerInvariant();
            if (value is "passed" or "failed" or "running" or "stopped")
                Check(key, value is "passed" or "running", value);
        }
        var os = attributes.Text("operating_system");
        if (AdComputerPosture.SupportEnd(os, attributes.Text("operating_system_version")) is { } supportEnd)
            Check("os", end < supportEnd, os);
        return new {
            id = row.Number("entity_id"), name = DisplayName(row.Text("name")), at = row.Stamp("observed_at"), passed, failures = checks,
            href = link ? "/app/entities/" + row.Number("entity_id") : null
        };
    }

    private static IEnumerable<JsonObject> Rows(JsonNode? node) => (node as JsonArray ?? []).OfType<JsonObject>();
    private static string? VerifiedValue(string? value, string? hash)
    {
        if (value is null || string.IsNullOrEmpty(hash)) return null;
        bool Matches(JsonNode node) => string.Equals(hash, LifecycleJson.Hash(node), StringComparison.OrdinalIgnoreCase);
        if (Matches(JsonValue.Create(value))) return value;
        try { return JsonNode.Parse(value) is JsonValue scalar && Matches(scalar) ? value : null; }
        catch (JsonException) { return null; }
    }
    private static string? Scalar(JsonNode? node) => node is JsonValue ? node.ToString() : null;
}
