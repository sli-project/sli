using System.Text.Json.Nodes;
using Sli.Server.Access;
using Sli.Server.Auth;
using Sli.Server.Problems;
using static Sli.Server.Domains.HomeJson;

namespace Sli.Server.Domains;

[Flags]
internal enum WeeklyReviewSections { None = 0, Score = 1, Decisions = 2, Risks = 4 }

internal sealed class HomeWeeklyReview(IDomainRepository domains, HomeSummaryReaders reads, IProblemRepository? problems)
{
    internal const string PrintKey = ReportEligibility.WeeklyPrintKey;
    private static readonly string[] ScoreFields = ["identity_basic", "technical", "security"];
    private static readonly string[] DecisionFields = ["security", "identity_basic", "raw_evidence"];
    private static readonly string[] RiskFields = ["security"];

    internal static WeeklyReviewSections PrintedSections(IReadOnlyList<HomeReport> reports, long domain)
    {
        if (!CanPrint(reports.FirstOrDefault(r => r.Key == PrintKey), domain)) return WeeklyReviewSections.None;
        var infrastructure = reports.FirstOrDefault(r => r.Key == "ad.infrastructure" && r.Registered);
        var queue = reports.FirstOrDefault(r => r.Key == "security.problems" && r.Registered);
        return (Permitted(infrastructure, domain, ScoreFields) ? WeeklyReviewSections.Score : WeeklyReviewSections.None)
            | (Permitted(queue, domain, DecisionFields) ? WeeklyReviewSections.Decisions : WeeklyReviewSections.None)
            | (Permitted(queue, domain, RiskFields) ? WeeklyReviewSections.Risks : WeeklyReviewSections.None);
    }

    internal async Task<JsonObject> BuildAsync(Principal principal, IReadOnlyList<HomeReport> reports, HomeSummaryQuery query, CancellationToken ct)
    {
        var infrastructure = reports.FirstOrDefault(r => r.Key == "ad.infrastructure" && r.Registered && !r.WeeklyDenied && r.Available());
        var queue = reports.FirstOrDefault(r => r.Key == "security.problems" && r.Registered && !r.WeeklyDenied && r.Available());
        var grants = new[] { infrastructure?.Grant ?? DomainGrant.None, queue?.Grant ?? DomainGrant.None };
        var visible = grants.Any(grant => grant.Kind == DomainGrantKind.All) ? DomainGrant.All
            : DomainGrant.Scoped(grants.SelectMany(grant => grant.DomainIds));
        if (query.Domain is { } selected)
        {
            if (visible.Kind == DomainGrantKind.None || visible.Kind == DomainGrantKind.Scoped && !visible.DomainIds.Contains(selected))
                return State("denied");
            visible = DomainGrant.Scoped([selected]);
        }
        var candidates = (await domains.ReadAsync(visible, ct)).Where(domain => !domain.IsArchived).ToArray();
        if (candidates.Length != 1) return State(candidates.Length > 1 && query.Domain is null ? "select_domain" : "denied");

        var domain = candidates[0];
        bool print = query.Section == "weekly-print";
        bool canPrint = CanPrint(reports.FirstOrDefault(r => r.Key == PrintKey), domain.Id);
        if (print && !canPrint) return State("denied");
        var decision = queue?.Capabilities is { } caps ? new AccessDecision(principal.Role, caps, [queue.Decision]) : null;
        var score = Read(infrastructure, domain.Id, ScoreFields,
            token => new HomeDomainScore(reads).WeeklyAsync(domain.Id, query.Current, query.TimeZone, token), ct);
        var decisions = Read(queue, domain.Id, DecisionFields,
            token => DecisionsAsync(domain.Id, query.Current, token), ct);
        var risks = Read(queue, domain.Id, RiskFields, token => RisksAsync(domain.Id, queue!, decision, query, print, token), ct);
        await Task.WhenAll(score, decisions, risks);
        if (new[] { score.Result, decisions.Result, risks.Result }.All(section => section.Text("state") == "denied"))
            return State("denied");

        return Object(new { state = "available", domain_id = domain.Id, domain_name = domain.DisplayName,
            time_zone = query.TimeZone, period = query.Current.Json(), generated_at = query.Now,
            can_print = canPrint && (Permitted(infrastructure, domain.Id, ScoreFields) || Permitted(queue, domain.Id, RiskFields)),
            score = score.Result, decisions = decisions.Result, risks = risks.Result });
    }

    private static JsonObject State(string value) => Object(new { state = value });

    private static bool CanPrint(HomeReport? report, long domain)
    {
        if (report?.Capabilities is not { } capabilities || !Permitted(report, domain, ["security"])) return false;
        var restricted = capabilities with { IsOwner = false };
        var resources = new[] { new[] { new AccessResource("domain", domain) { DomainId = domain } } };
        return restricted.DecideForResourceGroups("reports.export", resources).Allowed
            && ResourceAccessDecisions.ReportAction(new("viewer", restricted, [report.Decision]), PrintKey, "export", resources,
                new HashSet<string> { "security" }).Allowed;
    }

    private static bool Permitted(HomeReport? report, long domain, string[] fields)
    {
        if (report?.Capabilities is not { } capabilities || report.WeeklyDenied || !report.Available() || !report.Fields([domain], fields)) return false;
        var restricted = capabilities with { IsOwner = false };
        var access = new AccessDecision("viewer", restricted, [report.Decision]);
        var resource = new AccessResource("domain", domain) { DomainId = domain };
        var required = fields.Concat(report.Rule.RequiredFields).ToHashSet();
        var categories = required.Select(field => "field." + field);
        if (required.Contains("raw_evidence")) categories = categories.Append("evidence.exact");
        return ResourceAccessDecisions.ReportAction(access, report.Decision.ReportKey, "view", [[resource]], required).Allowed
            && categories.All(cap => restricted.DecideForResourceGroups(cap, [[resource]]).Allowed
                // A domain aggregate cannot prove coverage of narrower server/channel restrictions.
                && !restricted.Policies.Any(policy => policy.CapabilityKey == cap && policy.Effect == "deny"
                    && policy.Valid && !policy.Global && policy.Scope.Text("kind") != "domain"));
    }

    private static async Task<JsonObject> Read(HomeReport? report, long domain, string[] fields,
        Func<CancellationToken, Task<JsonObject>> reader, CancellationToken ct)
    {
        if (!Permitted(report, domain, fields)) return State("denied");
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(TimeSpan.FromSeconds(3));
        try
        {
            var result = await reader(budget.Token);
            return report!.Available() ? result : State("denied");
        }
        catch (ProblemException error) when (error.Status == 403) { return State("denied"); }
        catch (Exception error) when (!ct.IsCancellationRequested && error is OperationCanceledException or TimeoutException or Npgsql.NpgsqlException)
        { return State("unavailable"); }
    }

    private async Task<JsonObject> DecisionsAsync(long domain, HomeWindow window, CancellationToken ct)
    {
        // Only the queue's audited, typed decisions count. Notes and actor data never leave storage.
        var rows = await reads.Read($$"""
            with decisions as materialized (
                select case when target_key ~ '^[1-9][0-9]{0,15}$' then target_key::bigint end as finding_id,
                    details_json->>'to' as status,details_json#>>'{decision,classification}' as classification
                from public.access_audit_v4 where action='finding_queue_decision' and target_type='finding' and outcome='ok'
                    and created_at>=@from and created_at<@to
            )
            select count(*) filter(where d.status='closed' and d.classification='fixed') as marked_fixed,
                count(*) filter(where d.status='closed' and d.classification='expected') as expected,
                count(*) filter(where d.status='false_positive' and d.classification='false_positive') as false_positive
            from decisions d join public.findings_active findings on findings.id=d.finding_id
            where public.is_semantic_finding_published_v1(findings.id)
                and public.semantic_finding_in_domains_v265(findings.id,@domains)
                and not ({{ProblemRepository.BuiltInWindowsTask}})
                and not ({{ProblemRepository.Suppressed}})
            """, ct, ("domains", new[] { domain }), ("from", window.From.ToUniversalTime()), ("to", window.To.ToUniversalTime()));
        var counts = rows.Single();
        var fixedCount = counts.Number("marked_fixed");
        var expected = counts.Number("expected");
        var falsePositive = counts.Number("false_positive");
        return Object(new { state = fixedCount + expected + falsePositive == 0 ? "empty" : "available",
            marked_fixed = fixedCount, expected, false_positive = falsePositive });
    }

    private async Task<JsonObject> RisksAsync(long domain, HomeReport queue, AccessDecision? access, HomeSummaryQuery query, bool print, CancellationToken ct)
    {
        if (problems is null || access is null) return State("unavailable");
        var selection = new FindingQuery(null, null, null, null, null, null, null, [domain], 3, false)
        {
            QueueView = "current", QueueList = true, PageQueue = true, Compact = true, SeverityFirst = true,
            GroupQueue = Permitted(queue, domain, ["security", "identity_basic"]), Timezone = query.TimeZone
        };
        var result = await problems.FindingsAsync(selection, new(access), ct);
        var priority = ((JsonArray?)result["items"] ?? []).OfType<JsonObject>()
            .Where(item => item.Text("severity") is "critical" or "high").ToArray();
        var state = result.Text("state");
        var observedAt = result.Stamp("generated_at_utc") ?? query.Now;
        if (print)
            return Object(new { state, observed_at = observedAt,
                counts = new { critical = priority.Count(item => item.Text("severity") == "critical"), high = priority.Count(item => item.Text("severity") == "high") } });
        var items = priority
            .Select(item => new { id = item.Number("id"), rule = item.Text("rule_code"), severity = item.Text("severity"),
                label = ProblemPresentation.KnownRuleName(item.Text("rule_code") ?? "", query.Language), last_seen = item.Stamp("last_seen_utc") });
        return Object(new { state, items, observed_at = observedAt });
    }
}
