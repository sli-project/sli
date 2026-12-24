using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using static Sli.Server.Ad.AdJson;
using static Sli.Server.Ad.AdInventoryRows;

namespace Sli.Server.Ad;

internal static partial class AdInfrastructure
{
    internal static void Describe(JsonObject row, JsonObject args, string? fact, string finding, string action)
    {
        var messages = new JsonObject();
        row["presentation_messages"] = messages;
        void Set(string field, string key)
        {
            var message = AdPresentation.Message($"reports.v2.ad.infrastructure.controls.{row.Text("control_id")}.{key}", args)!;
            messages[field] = message;
            row[field] = message["text"]!.DeepClone();
        }
        Set("label", "label");
        Set("expected_condition", "expected");
        if (fact != null) Set("actual_text", "fact." + fact);
        if (row.Text("qualification") != "failed") return;
        Set("finding", "finding." + finding);
        Set("threat", args.Text("source") == "<source>" ? "threat.unknown" : "threat");
        Set("action", "action." + action);
    }

    static bool Older(JsonObject entity) => Date(entity["latest_utc"]) is {} latest && Date(entity["observed_at_utc"]) != latest;

    static bool ReplicationError(JsonObject attrs) => attrs["health_error_codes"] is JsonArray codes &&
        codes.Any(c => c?.ToString() is "replication_unavailable" or "replication_budget_exhausted" or "replication_limit" or "replication_no_neighbors");

    static IEnumerable<JsonObject> Replication(IEnumerable<(JsonObject Entity, JsonObject Attrs)> controllers,
        IEnumerable<JsonObject> links, IReadOnlyDictionary<(long, string, string), JsonObject>? history)
    {
        static JsonObject Attributes(JsonObject e) => JsonNode.Parse(e.Text("record")!)!["attributes"]!.AsObject();
        static string Host(string? name) => ControllerName(name).Split('.')[0].ToLowerInvariant();
        var active = controllers
            .GroupBy(dc => Host(dc.Attrs.Text("dns_host_name") ?? dc.Entity.Text("display_name")?.Split('\\').Last()))
            .ToDictionary(g => g.Key, g => g.OrderBy(dc => Older(dc.Entity)).First());
        // The store restricts health records to the enumerated GUIDs when the census is complete.
        var expected = active.Values.Max(dc => dc.Entity.Int("expected_dc_count"));
        bool resolved = expected == active.Count && !active.ContainsKey("—");
        var inbound = links.Select(e => (Entity: e, Attrs: Attributes(e)))
            // Directory connection objects share the entity type but carry no neighbor measurement.
            .Where(l => l.Attrs.ContainsKey("naming_context") && !string.IsNullOrWhiteSpace(l.Attrs.Text("destination_dc")))
            .ToLookup(l => Host(l.Attrs.Text("destination_dc")));
        foreach (var (host, dc) in active)
        {
            var latest = Date(dc.Entity["latest_utc"]) ?? Date(dc.Entity["observed_at_utc"]);
            var missing = Older(dc.Entity);
            var off = !missing && dc.Attrs.Text("connectivity_state") == "failed";
            var incomplete = missing || off || ReplicationError(dc.Attrs);
            var empty = !missing && dc.Attrs["health_error_codes"] is JsonArray codes &&
                codes.Any(c => c?.ToString() == "replication_no_neighbors");
            // A later failed read must not resurrect a link removed by a complete read.
            var lastComplete = Date(dc.Entity["last_complete_utc"]);
            if (missing && !ReplicationError(dc.Attrs) && dc.Attrs.Text("connectivity_state") != "failed")
                lastComplete = Date(dc.Entity["observed_at_utc"]);
            var occurrences = new Dictionary<(DateTimeOffset?, string), int>();
            var pairs = inbound[host].Where(l => Date(l.Entity["observed_at_utc"]) == latest ||
                    incomplete && (lastComplete is null || Date(l.Entity["observed_at_utc"]) >= lastComplete))
                .OrderBy(l => l.Entity.Int("entity_id"))
                .GroupBy(l =>
                {
                    var name = Host(l.Attrs.Text("source_dc"));
                    string? identity = null;
                    if (name == "—")
                    {
                        var invocation = l.Attrs.Text("source_invocation_id")?.Trim();
                        if (!string.IsNullOrEmpty(invocation)) identity = "invocation:" + invocation.ToLowerInvariant();
                        else
                        {
                            // Match the nth occurrence of each context within the same snapshot.
                            var key = (Date(l.Entity["observed_at_utc"]), l.Attrs.Text("naming_context")?.Trim().ToLowerInvariant() ?? "");
                            var ordinal = occurrences[key] = occurrences.GetValueOrDefault(key) + 1;
                            identity = "anonymous:" + ordinal;
                        }
                    }
                    return (name, identity);
                })
                .Where(g => g.Key.identity != null || active.ContainsKey(g.Key.name) ||
                    !resolved && g.Any(l => Date(l.Entity["observed_at_utc"]) == latest)).ToArray();
            string destination = ControllerName(dc.Attrs.Text("dns_host_name") ?? dc.Entity.Text("display_name")?.Split('\\').Last());
            if (Math.Max(active.Count, expected) > 1 && pairs.Length == 0 && incomplete && (!inbound[host].Any() || off || empty))
                yield return Pair(dc.Entity, latest, "", destination, [], off, empty, true);
            foreach (var pair in pairs)
            {
                var partitions = pair.OrderByDescending(l => Date(l.Entity["observed_at_utc"]))
                    .Select(l =>
                    {
                        var prior = history?.GetValueOrDefault((l.Entity.Int("entity_id"), "domain_health", "last_replication_success_utc"));
                        var previous = prior?.Text("previous_json") is { } json ? Date(JsonNode.Parse(json)) : null;
                        return (l.Attrs, Date(l.Entity["observed_at_utc"]), previous);
                    }).ToArray();
                var first = partitions[0].Attrs;
                yield return Pair(dc.Entity, latest, pair.Key.identity != null ? "—" : ControllerName(first.Text("source_dc")),
                    ControllerName(first.Text("destination_dc")), partitions, off, empty, incomplete, pair.Key.identity);
            }
        }
    }

    static JsonObject Pair(JsonObject dc, DateTimeOffset? latest, string source, string destination,
        (JsonObject Attrs, DateTimeOffset? At, DateTimeOffset? Previous)[] partitions, bool off, bool empty, bool incomplete, string? identity = null)
    {
        static int? Number(JsonNode? n) => int.TryParse(n?.ToString(), out int value) ? value : null;
        var parts = partitions.Select(p =>
        {
            var result = Number(p.Attrs["last_replication_result"]);
            var failures = Number(p.Attrs["consecutive_failure_count"]);
            var measured = Date(p.Attrs["last_replication_success_utc"]);
            var success = measured ?? p.Previous;
            var context = p.Attrs.Text("naming_context");
            bool failed = result is not (null or 0) || failures > 0 || latest - success > TimeSpan.FromHours(24);
            bool known = latest != null && p.At == latest && measured != null && result != null && failures >= 0 &&
                !string.IsNullOrWhiteSpace(context);
            return new { result, failures, success, context, failed, known, p.At };
        }).OrderBy(p => p.success).ThenBy(p => p.context, StringComparer.OrdinalIgnoreCase).ToArray();
        var failed = parts.Where(p => p.failed).ToArray();
        bool unconfirmed = incomplete || identity != null || source == "" || parts.Any(p => !p.known);
        string qualification = failed.Length > 0 || empty || off && unconfirmed ? "failed" : unconfirmed ? "not_evaluated" : "passed";
        var success = failed.Length > 0 ? failed.FirstOrDefault(p => p.success != null)?.success : parts.FirstOrDefault(p => p.success != null)?.success;
        var error = failed.FirstOrDefault(p => p.result == 8614) ?? failed.FirstOrDefault(p => p.result is not (null or 0));
        int? code = error?.result;
        var fact = empty ? "empty" : off && parts.Length == 0 ? "offline" : success != null ?
            qualification == "failed" ? "since" : "success" : qualification == "failed" ? "never" : "unknown";
        long domain = dc.Int("domain_id");
        string key = $"{domain}|{identity ?? source.Split('.')[0]}|{destination.Split('.')[0]}".ToLowerInvariant();
        var digest = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(key)));
        var row = Obj(new
        {
            row_id = $"{digest}:replication.pair", control_id = "replication.pair", category = "replication",
            domain_id = domain, domain_name = dc.Text("domain_name"), entity_type = "replication_link",
            entity_name = $"{source} → {destination}".Trim(), source_section = "domain_health",
            qualification, authority = "report_rule_v1", observed_at_utc = latest,
            actual_value = fact, actual_text = success, last_success_utc = success, error_code = code,
            partitions = parts.Select(p => new
            {
                naming_context = ObjectText(p.context), last_replication_success_utc = p.success,
                consecutive_failure_count = p.failures, last_replication_result = p.result, observed_at_utc = p.At
            })
        });
        var reason = code switch { 8524 => "dns", 1722 => "network", 5 or 8453 => "rights", 8614 => "expired", null => "plain", _ => "code" };
        var finding = empty ? "empty" : source == "" && off ? "offline" : reason;
        var action = code == 8614 ? "expired" : off ? "offline" : reason is "dns" or "network" ? reason : "check";
        static bool SafeHost(string value) => Regex.IsMatch(value, @"\A[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}\z");
        var partition = error?.context;
        if (partition == null || partition.Length > 253 || !Regex.IsMatch(partition, @"\A(?:[A-Za-z]+=[A-Za-z0-9_.-]+,)*[A-Za-z]+=[A-Za-z0-9_.-]+\z"))
            partition = "<partition>";
        Describe(row, Obj(new { source = SafeHost(source) ? source : "<source>",
            destination = SafeHost(destination) ? destination : "<destination>", partition, code }),
            fact is "success" or "since" ? null : fact, finding, action);
        return row;
    }
}
