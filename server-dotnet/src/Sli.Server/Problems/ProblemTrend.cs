using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Agents.Ingress;
using Sli.Server.Domains;
using Sli.Server.Storage.Direct;

namespace Sli.Server.Problems;

public sealed partial class ProblemRepository
{
    private static readonly string[] TrendSeverities = ["critical", "high", "medium", "low"];

    public async Task<JsonObject> TrendAsync(HomeSummaryQuery request, ProblemAccess access, CancellationToken ct)
    {
        var allowed = access.Scope("security.queue").Domains();
        long[]? domains = allowed;
        if (request.Domain is { } domain)
        {
            if (allowed is not null && !allowed.Contains(domain)) throw new ProblemException("domain_scope_denied", 403);
            domains = [domain];
        }
        var window = request.Period!;
        bool hourly = window.To - window.From <= TimeSpan.FromDays(1);
        var step = hourly ? TimeSpan.FromHours(1) : TimeSpan.FromDays(1);
        var starts = Enumerable.Range(0, (int)Math.Ceiling((window.To - window.From) / step))
            .Select(index => (window.From + step * index).ToUniversalTime()).ToArray();
        var query = new FindingQuery(null, null, null, HomeWindow.Iso(window.From), HomeWindow.Iso(window.To), null, null, domains, 50, false) {
            QueueView = "open", QueueList = true, PageQueue = true, GroupQueue = request.FoldTrend,
            IncludeWorkgroup = request.Domain.HasValue, Timezone = request.TimeZone,
            QueueAssigneesVisible = request.FoldTrend && access.Fields("identity_basic")
        };

        await using var db = await connections.OpenAsync(ct);
        await using var tx = await db.BeginTransactionAsync(ct);
        await Execute(tx, "set transaction read only; set local jit=off; set local " + QueueWorkMem, new(), ct);
        await DirectRuntimeAuthorization.LoadAsync(db, tx, clock.GetUtcNow().UtcDateTime, ct);
        query = await IncludeQueueWorkgroup(tx, query, access, ct);
        query = query with { QueueAssigneesVisible = await QueueAssignmentVisible(tx, query, ct) };
        var (stored, queueRead, passwordProjection, countedAttempts) = await QueueProjections(tx, query, ct);
        var (_, sql, args) = FindingsQueries(query, usePasswordProjection: passwordProjection,
            useQueueRead: queueRead, useStoredRows: stored, trend: true, countedAttempts: countedAttempts);
        args["activity_from"] = window.From;
        args["activity_to"] = window.To;
        args["bucket_starts"] = starts;
        bool showObjects = access.Fields("identity_basic");
        args["show_objects"] = showObjects;
        args["show_sources"] = access.Fields("identity_basic", "technical");
        var data = await One(tx, sql, args, ct) ?? throw new InvalidOperationException("problem_trend_missing");
        await tx.CommitAsync(ct);

        var buckets = data["buckets"]!.AsArray().OfType<JsonObject>().ToLookup(row => ProblemJson.Long(row["bucket"]));
        var ranked = buckets.SelectMany(bucket => bucket).GroupBy(TrendKind)
            .Select(group => new { Id = group.Key, Count = group.Sum(row => ProblemJson.Long(row["count"])) })
            .OrderByDescending(row => row.Count).ThenBy(row => row.Id, StringComparer.Ordinal)
            .Select(row => new { row.Id, Label = TrendLabel(row.Id, request.Language) }).Where(row => row.Label.Length > 0).Take(5)
            .Select((row, index) => new { row.Id, row.Label, Key = "kind" + (index + 1) }).ToArray();
        var keys = ranked.ToDictionary(row => row.Id, row => row.Key);
        var labels = new JsonArray(ranked.Select(row => (JsonNode)new JsonObject {
            ["key"] = row.Key, ["label"] = row.Label
        }).ToArray());
        if (buckets.SelectMany(bucket => bucket).Any(row => !keys.ContainsKey(TrendKind(row))))
            labels.Add(new JsonObject { ["key"] = "other", ["label"] = ProblemPresentation.Message("problems.trend.other", request.Language)["text"]?.DeepClone() });

        var items = new JsonArray();
        for (int index = 0; index < starts.Length; index++)
        {
            var rows = buckets[index + 1];
            var item = CountsBySeverity(rows, "trend_severity");
            item["at"] = starts[index];
            item["kinds"] = JsonSerializer.SerializeToNode(rows.GroupBy(row => keys.GetValueOrDefault(TrendKind(row), "other"))
                .ToDictionary(group => group.Key, group => group.Sum(row => ProblemJson.Long(row["count"]))));
            item["new_by_severity"] = CountsBySeverity(rows, "trend_severity", "new_count");
            item["new_by_kind"] = JsonSerializer.SerializeToNode(rows.GroupBy(row => keys.GetValueOrDefault(TrendKind(row), "other"))
                .ToDictionary(group => group.Key, group => group.Sum(row => ProblemJson.Long(row["new_count"]))));
            items.Add(item);
        }
        return new() { ["bucket"] = hourly ? "hour" : "day", ["items"] = items, ["kinds"] = labels,
            ["top_objects"] = showObjects ? data["top_objects"]?.DeepClone() : null,
            ["open_by_severity"] = CountsBySeverity(data["open_counts"]!.AsArray().OfType<JsonObject>(), "severity"),
            ["from"] = window.From, ["to"] = window.To };
    }

    private static string TrendKind(JsonObject row)
    {
        string rule = ProblemJson.Text(row["trend_kind"]);
        return rule == "semantic.qw.password-brute-force" && ProblemJson.Text(row["trend_severity"]) == "critical"
            ? "semantic.qw.password-success" : rule;
    }

    private static string TrendLabel(string rule, string language)
    {
        string? code = rule switch {
            "semantic.qw.password-spray" => "problems.queue.sprayTitle",
            "semantic.qw.password-success" => "problems.queue.bruteSuccessTitle",
            "semantic.qw.password-brute-force" => "security.problems.presentation.brute_title",
            _ => null
        };
        if (code is not null) return ProblemJson.Text(ProblemPresentation.Message(code, language)["text"]);
        return ProblemPresentation.HasRuleMessage(rule, "title", language)
            ? ProblemJson.Text(ProblemPresentation.RuleMessage(new() { ["rule_code"] = rule }, "title", language)["text"]) : "";
    }

    private static JsonObject CountsBySeverity(IEnumerable<JsonObject> rows, string field, string countField = "count")
    {
        var counts = JsonSerializer.SerializeToNode(TrendSeverities.ToDictionary(severity => severity, _ => 0L))!.AsObject();
        foreach (var row in rows)
        {
            string severity = ProblemJson.Text(row[field]);
            if (!TrendSeverities.Contains(severity)) severity = "low";
            counts[severity] = counts[severity]!.GetValue<long>() + ProblemJson.Long(row[countField]);
        }
        return counts;
    }

    private static string ActivityMembers(bool queueRead) => queueRead ? """
        queue_group_members member join queue_groups on
            (member.problem_cohort,member.view_key,member.owner)=(queue_groups.problem_cohort,queue_groups.view_key,queue_groups.owner)
        """ : "queue_population member join queue_groups using(queue_cursor_id)";

    // An index probe can stop at the first event in a bucket, even for findings with many witnesses.
    private static string ActivityInRange(string member, string last, bool countedAttempts,
        string from = "@activity_from", string to = "@activity_to") => $"""
        (exists(select 1 from public.finding_event_copies337 event
            where event.finding_id={member}.id and event.time_created_utc>={from} and event.time_created_utc<{to})
        {(countedAttempts ? $"""
        or ({member}.rule_code in ('semantic.qw.password-brute-force','semantic.qw.password-spray') and exists(
            select 1 from public.failed_logon_counts attempt
            where attempt.finding_id={member}.id and attempt.finding_id>0
                and attempt.hour>=date_trunc('hour',{from}::timestamptz,'UTC') and attempt.hour<{to}
                and ((attempt.first_at>={from} and attempt.first_at<{to}) or (attempt.last_at>={from} and attempt.last_at<{to}))))
        """ : "")}
        or ({last}>={from} and {last}<{to}
            and ({member}.rule_code in ('semantic.qw.password-brute-force','semantic.qw.password-spray')
                or (select event.time_created_utc from public.finding_event_copies337 event where event.finding_id={member}.id
                    order by event.time_created_utc limit 1) is null)))
        """;

    private static async Task<FindingQuery> IncludeQueueWorkgroup(NpgsqlTransaction tx, FindingQuery query, ProblemAccess access, CancellationToken ct)
    {
        if (!query.IncludeWorkgroup || query.Domains is not { Length: > 0 }) return query;
        var allowed = access.Scope("security.queue").Domains();
        var namespaces = await Rows(tx, """
            select id from domains where fqdn=@namespace and is_archived
                and (@allowed::bigint[] is null or id=any(@allowed::bigint[]))
            """, new() { ["namespace"] = WorkstationJournalAdmission.InstallerDomain, ["allowed"] = allowed }, ct);
        return query with { WorkgroupDomains = namespaces.Select(row => ProblemJson.Long(row!["id"])).ToArray() };
    }

    private static async Task<bool> QueueAssignmentVisible(NpgsqlTransaction tx, FindingQuery query, CancellationToken ct) =>
        query.QueueAssigneesVisible &&
        (await One(tx, "select active_operator_count>=2 as visible from (" + HomePeriodSql.OperatorContext + ") operators",
            new() { ["session"] = false, ["user"] = 0L }, ct))?["visible"]?.GetValue<bool>() == true;

    private static async Task<(bool Stored, bool QueueRead, bool PasswordProjection, bool CountedAttempts)> QueueProjections(NpgsqlTransaction tx, FindingQuery query, CancellationToken ct)
    {
        if (!query.QueueList) return (false, false, false, false);
        var projections = await One(tx, """
            select to_regclass('public.problem_queue_visible543') is not null as stored_rows,
                   to_regclass('public.problem_queue_visible443') is not null as queue_read,
                   to_regprocedure('public.password_queue_presentation399(bigint,text)') is not null as password_projection,
                   to_regclass('public.failed_logon_counts') is not null as counted_attempts
            """, null, ct);
        bool stored = CanReadStoredRows(query) && ProblemJson.Bool(projections?["stored_rows"]);
        return (stored, IsQueueList(query) && ProblemJson.Bool(projections?["queue_read"]),
            !stored && (query.GroupQueue || StoredPasswordCohort(query)) && ProblemJson.Bool(projections?["password_projection"]),
            ProblemJson.Bool(projections?["counted_attempts"]));
    }
}
