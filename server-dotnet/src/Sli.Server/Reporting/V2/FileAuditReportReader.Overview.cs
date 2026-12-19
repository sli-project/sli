using System.Text.Json.Nodes;
using Sli.Server.Semantic;

namespace Sli.Server.Reporting.V2;

public sealed partial class FileAuditReportReader
{
    private static bool AuditedResource(JsonNode root)
    {
        string name = Text(root, "share_name") ?? "";
        if (name.Equals("NETLOGON", StringComparison.OrdinalIgnoreCase)
            || name.Equals("SYSVOL", StringComparison.OrdinalIgnoreCase)
            || name.StartsWith("SLIFileAuditPilot", StringComparison.OrdinalIgnoreCase) && name.EndsWith('$')) return false;
        // Retained configurations remain readable when no live catalog entry is available.
        return Text(root, "audit_state") == "enabled" || root["catalog_configured"] is null;
    }

    private static async Task<JsonObject> PrioritizedOverviewAsync(JsonArray roots, Dictionary<string, JsonObject> facts,
        JsonObject options, int limit, Func<JsonArray, JsonObject, int, Task<JsonObject>> read)
    {
        var (priority, other) = (new JsonArray(), new JsonArray());
        foreach (var root in roots.OfType<JsonObject>())
            (facts.ContainsKey(ShareKey(root)) ? priority : other).Add(root.DeepClone());
        if (priority.Count == 0 || other.Count == 0) return await read(roots, options, limit);

        // The existing root IDs make the two keyset ranges disjoint without changing the cursor schema.
        string? afterId = Text(options, "id");
        bool afterPriority = afterId is null || priority.Any(root =>
            afterId == $"{Text(root, "agent_id")}:{Text(root, "source_instance_id")}:{Text(root, "collection_scope_id")}");
        var start = options.Copy();
        start.Remove("at");
        start.Remove("id");
        var first = await read(priority, afterPriority ? options : start, afterPriority ? limit : 1);
        var leading = afterPriority ? Array(first["items"]) : [];
        int remaining = limit - leading.Count;
        var second = await read(other, afterPriority ? start : options, Math.Max(remaining, 1));
        if (first["service_filter_version"]?.GetValue<int>() != 1 || second["service_filter_version"]?.GetValue<int>() != 1)
            return new JsonObject();

        var tail = Array(second["items"]).Take(remaining).ToArray();
        var summary = new JsonObject();
        foreach (string key in new[] { "read", "write", "delete", "denials" })
            if (first["summary"]?[key] is { } a && second["summary"]?[key] is { } b)
                summary[key] = a.GetValue<long>() + b.GetValue<long>();
        return new JsonObject
        {
            ["service_filter_version"] = 1,
            ["items"] = new JsonArray(leading.Concat(tail).Select(row => row?.DeepClone()).ToArray()),
            ["filtered_count"] = first["filtered_count"]!.GetValue<long>() + second["filtered_count"]!.GetValue<long>(),
            ["has_more"] = afterPriority && first.Flag("has_more") || second.Flag("has_more") || (remaining == 0 && Array(second["items"]).Count > 0),
            ["after"] = (tail.Length > 0 ? second["after"] : first["after"])?.DeepClone(),
            ["summary"] = summary,
            ["timeline"] = new JsonArray(Array(first["timeline"]).Concat(Array(second["timeline"]))
                .GroupBy(row => Text(row, "at")).OrderBy(g => g.Key, StringComparer.Ordinal)
                .Select(g => (JsonNode)new JsonObject { ["at"] = g.Key, ["actions"] = g.Sum(r => r!["actions"]!.GetValue<long>()) }).ToArray()),
        };
    }

    internal static bool ResourceMatches(JsonNode root, string? search, bool nested)
    {
        if (string.IsNullOrWhiteSpace(search)) return true;
        string term = search.Trim().Replace('/', '\\').TrimEnd('\\');
        string path = (Text(root, "path") ?? "").Replace('/', '\\').TrimEnd('\\');
        if (term.StartsWith(@"\\", StringComparison.Ordinal))
            path = $@"\\{SourceName(root)}\{Text(root, "share_name")}";
        if (term.StartsWith(@"\\", StringComparison.Ordinal) || term.Length >= 2 && term[1] == ':')
            return path.Equals(term, StringComparison.OrdinalIgnoreCase)
                || nested && path.StartsWith(term + "\\", StringComparison.OrdinalIgnoreCase);
        return (Text(root, "share_name") ?? "").Contains(term, StringComparison.OrdinalIgnoreCase)
            || path.Contains(term, StringComparison.OrdinalIgnoreCase);
    }

    private static async Task OverviewActionCountsAsync(ISemanticSession session, ReportQueryContext context,
        JsonArray rows, DateTime from, DateTime to, JsonObject options, CancellationToken ct)
    {
        var configured = new JsonArray(rows.OfType<JsonObject>()
            .Where(row => row["source_instance_id"] is not null).Select(row => (JsonNode)new JsonObject
            {
                ["agent_id"] = row["agent_id"]?.DeepClone(), ["source_instance_id"] = row["source_instance_id"]?.DeepClone(),
                ["collection_scope_id"] = row["collection_scope_id"]?.DeepClone()
            }).ToArray());
        if (configured.Count == 0) return;
        var counts = await ProjectedActionCountsAsync(session, configured, from, to, Text(context.Params, "path"),
            context.Params.Text("include_nested", "true") == "true", Text(context.Params, "employee"), Text(context.Params, "operation"), options, ct);
        foreach (var row in rows.OfType<JsonObject>())
            if (row["native_action_observations"] is JsonValue native && native.TryGetValue<long>(out var count))
                row["action_observations"] = count + (counts.GetValueOrDefault(ShareKey(row))?["count"]?.GetValue<long>() ?? 0);
    }

    private static async Task<Dictionary<string, JsonObject>> ProjectedActionCountsAsync(ISemanticSession session, JsonArray roots,
        DateTime from, DateTime to, string? path, bool nested, string? employee, string? operation, JsonObject options, CancellationToken ct)
    {
        var result = (await session.QueryAsync(ActionSeriesSql, ct, roots, "overview", from, to, path, nested, employee, operation, options, 1))[0];
        return Array(result?["data"]?["action_totals"]).OfType<JsonObject>().ToDictionary(ShareKey);
    }

    private static async Task<Dictionary<string, JsonObject>> OverviewFactsAsync(ISemanticSession session,
        JsonArray roots, DateTime from, DateTime to, bool scopedMassRows, bool permissionFindings, CancellationToken ct)
    {
        var facts = new Dictionary<string, JsonObject>(StringComparer.Ordinal);
        var configured = roots.OfType<JsonObject>().Where(r => r["catalog_configured"]?.GetValue<bool>() != false).ToArray();
        foreach (string tab in permissionFindings ? new[] { "permissions" } : new[] { "mass-operations", "permissions" })
        {
            // Newest-first cursors let us stop reading a root once its newest
            // critical finding is known, since no later page can outrank it.
            var remaining = configured.ToDictionary(ShareKey, StringComparer.Ordinal);
            var options = new JsonObject { ["omit_evidence"] = true };
            while (remaining.Count > 0)
            {
                var candidates = new JsonArray(remaining.Values.Select(r => r.DeepClone()).ToArray());
                var response = tab == "mass-operations" && scopedMassRows
                    ? await session.QueryAsync(ScopedMassRowsSql, ct, candidates, tab, from, to, null, true, null, null, options, 200)
                    : await session.QueryAsync("""
                        select sli_plugin_file_audit.report_rows($1::jsonb,$2,$3,$4,null,true,null,null,$5::jsonb,200) as data
                        """, ct, candidates, tab, from, to, options);
                var result = response[0]!["data"]!.AsObject();
                if (result["service_filter_version"]?.GetValue<int>() != 1)
                    throw new ReportRequestException("file_audit_source_unreadable");
                var items = Array(result["items"]).OfType<JsonObject>().ToArray();
                await RuleSeveritiesAsync(session, items, ct);
                foreach (var row in items)
                {
                    string key = ShareKey(row);
                    if (!remaining.ContainsKey(key)) continue;
                    var fact = RuleFact(tab, row, Text(row, "severity"));
                    if (fact is not null && (!facts.TryGetValue(key, out var previous) || IsPreferredFact(fact, previous)))
                        facts[key] = fact;
                    if (Text(row, "severity") == "critical") remaining.Remove(key);
                }
                if (!result.Flag("has_more") || result["after"] is not JsonObject next
                    || JsonNode.DeepEquals(options["at"], next["at"]) && JsonNode.DeepEquals(options["id"], next["id"])) break;
                options["at"] = next["at"]?.DeepClone();
                options["id"] = next["id"]?.DeepClone();
            }
        }
        if (permissionFindings) return facts;
        foreach (var root in roots.OfType<JsonObject>())
        {
            string? state = Text(root, "audit_state");
            if (state == "error")
                facts.TryAdd(ShareKey(root), new JsonObject { ["kind"] = "audit_error" });
        }
        return facts;
    }

    private static async Task RuleSeveritiesAsync(ISemanticSession session, JsonObject[] rows, CancellationToken ct)
    {
        var ids = new JsonArray(rows.Select(r => Text(r, "result_id")).OfType<string>().Distinct()
            .Select(id => JsonValue.Create("file-audit:" + id)).ToArray());
        if (ids.Count == 0) return;
        var severities = await session.QueryAsync("""
            select f.fingerprint,f.severity from jsonb_array_elements_text($1::jsonb) ids(fingerprint)
            join public.findings f using(fingerprint)
            """, ct, ids);
        var byId = severities.OfType<JsonObject>().ToDictionary(r => Text(r, "fingerprint")!, r => Text(r, "severity"));
        foreach (var row in rows)
            if (byId.TryGetValue("file-audit:" + Text(row, "result_id"), out var severity)) row["severity"] = severity;
    }

    private static JsonObject? RuleFact(string tab, JsonObject row, string? severity)
    {
        string? code = Text(row, "rule_code");
        if (code is not ("file-audit.mass-read" or "file-audit.mass-write" or "file-audit.mass-delete"
            or "file-audit.broad-write" or "file-audit.direct-user-rights" or "file-audit.disabled-account-rights" or "file-audit.acl-review"))
            return null;
        var details = row["details"];
        return new JsonObject
        {
            ["kind"] = tab == "mass-operations" ? "mass" : "acl",
            ["rule"] = code,
            ["severity"] = severity,
            ["at"] = row["observed_at"]?.DeepClone(),
            ["id"] = row["id"]?.DeepClone(),
            ["paths"] = details?["distinct_files"]?.DeepClone(),
            ["layer"] = details?["layer"]?.DeepClone(),
            ["mask"] = (details?["share_mask"] ?? details?["ntfs_mask"])?.DeepClone(),
            ["subject"] = row["subject_sid"]?.DeepClone(),
            ["path"] = row["path"]?.DeepClone(),
            ["snapshot"] = row["snapshot_id"]?.DeepClone(),
        };
    }

    private static bool IsPreferredFact(JsonObject candidate, JsonObject current)
    {
        static int Rank(string? severity) => severity switch { "critical" => 4, "high" => 3, "medium" => 2, "low" => 1, _ => 0 };
        int bySeverity = Rank(Text(candidate, "severity")).CompareTo(Rank(Text(current, "severity")));
        if (bySeverity != 0) return bySeverity > 0;
        DateTimeOffset.TryParse(Text(candidate, "at"), out var candidateAt);
        DateTimeOffset.TryParse(Text(current, "at"), out var currentAt);
        return candidateAt > currentAt || candidateAt == currentAt && string.CompareOrdinal(Text(candidate, "id"), Text(current, "id")) > 0;
    }
}
