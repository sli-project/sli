using System.Data;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Ad;
using Sli.Server.Infrastructure;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Domains;

// Home shows current objects, without the report's comparisons or per-object change evidence.
internal static class HomeReviewChecks
{
    private static readonly JsonObject Templates = AdV2Store.Resource("review-templates");

    internal static async Task<JsonObject> ReadAsync(IPostgresConnectionFactory connections, AdV2Request request,
        IConfiguration? config, CancellationToken ct)
    {
        bool users = request.Key == "ad.users.v2";
        string family = users ? "users_v2" : "computers_v6";
        var domains = request.Domains;
        try
        {
            await using var db = await connections.OpenAsync(ct);
            await using var tx = await db.BeginTransactionAsync(IsolationLevel.RepeatableRead, ct);
            await using (var command = new NpgsqlCommand("set transaction read only", db, tx))
                await command.ExecuteNonQueryAsync(ct);
            var sources = await AdV2Store.Snapshots(db, family, domains, ct, computerDirectoryFacts: !users);
            var source = sources.SingleOrDefault();
            if (source?["snapshot"]?[users ? "users" : "objects"] is not JsonArray objects)
                return new() { ["state"] = "not_collected" };

            static string Identity(JsonObject row) =>
                (row.Text("objectGuid") ?? row.Text("sid") ?? row.Text("entityId") ?? "").ToLowerInvariant();
            var current = objects.OfType<JsonObject>().Where(row => Identity(row).Length > 0)
                .GroupBy(Identity).Select(group => group.Last()).ToArray();
            // Only new_privileged needs a predecessor. Only disabled and service accounts
            // use event history in the assessment itself. Keep those reads in the same snapshot.
            var previous = users ? await AdV2Store.PreviousSnapshot(db, source, family, ct) : null;
            var before = (previous?["snapshot"]?["users"] as JsonArray ?? []).OfType<JsonObject>()
                .GroupBy(Identity).ToDictionary(group => group.Key, group => group.Last());
            var metadata = previous?["snapshot"]?["metadata"];
            bool complete = previous is not null && metadata?["coverage"]?["truncated"]?.GetValue<bool>() != true &&
                (previous.Text("source_state") == "complete" || previous.Text("source_state") == "partial" &&
                 metadata.Int("user_count") == previous["snapshot"]!["users"]!.AsArray().Count &&
                 (metadata?["sources"] as JsonArray ?? []).Any(s => s.Text("name") == "directory" && s.Text("status") == "observed"));
            var exceptions = new JsonObject();
            List<JsonObject> events = [];
            if (users)
            {
                // Use the account view's lifecycle and scoped logon query. Service account
                // classification is normally populated later by Evaluate.
                foreach (var row in current) row["serviceAccountType"] = AdInventoryRows.ServiceAccountType(row);
                if (current.Any(row => row.Text("serviceAccountType") is not null || AdInventoryRows.Bool(row["enabled"]) == false))
                    events = (await AdReviewChecks.EventsAsync(db, domains, true, ct, config, accountSources: sources,
                        homeAccounts: current)).Rows ?? [];
                var settings = await AdJson.ReadAsync(db, "select value from platform_settings where key='ad.service_account_exceptions'", ct);
                foreach (var entry in JsonNode.Parse(settings.FirstOrDefault().Text("value") ?? "[]")!.AsArray())
                {
                    var sid = entry is JsonObject obj ? obj.Text("sid") : entry?.ToString();
                    if (sid is not null) exceptions[sid.ToUpperInvariant()] = true;
                }
            }
            var agents = users ? null : new AdComputerPosture.AgentIndex(await AdComputerPosture.AgentsAsync(db, domains, ct));
            await tx.CommitAsync(ct);

            var inventory = !users && AdV2Store.ComputerInventoryTruncated(sources)
                ? objects.Take(AdV2Store.ComputerInventoryLimit).OfType<JsonObject>().Select(Identity).ToHashSet() : null;
            var bySid = events.ToLookup(e => e.Text("membership_member_sid") ?? e.Text("target_user_sid"), StringComparer.OrdinalIgnoreCase);
            var matches = new Dictionary<string, List<JsonObject>>();
            var at = source.Time("observed_at_utc");
            foreach (var row in current)
            {
                JsonObject? computer = null;
                if (!users)
                {
                    computer = AdInventoryRows.Computer(row, source, source.Text("observed_at_utc")!, new());
                    computer["sli_agent"] = AdComputerPosture.Agent(computer, source.Int("domain_id"), agents!);
                }
                var checks = AdReviewChecks.Evaluate(users, row, at, before.GetValueOrDefault(Identity(row)), complete,
                    bySid[row.Text("sid")].ToArray(), exceptions, computer);
                foreach (var (key, failed) in checks)
                {
                    if (failed != true || key is "locked_out" or "new_computer" ||
                        key == "no_sli_agent" && inventory is not null && !inventory.Contains(Identity(row))) continue;
                    if (!matches.TryGetValue(key, out var items)) matches[key] = items = [];
                    items.Add(row);
                }
            }

            var templates = Templates[users ? "users" : "computers"]!;
            var results = new JsonArray();
            foreach (var (key, items) in matches.OrderBy(pair => templates[pair.Key].Text("severity") switch
                     { "high" => 0, "medium" => 1, "low" => 2, _ => 3 })
                     .ThenByDescending(pair => pair.Value.Count).ThenBy(pair => pair.Key, StringComparer.Ordinal))
            {
                var check = templates[key]!.DeepClone().AsObject();
                check["key"] = key;
                check["section"] = check.Text("severity") == "low" ? "hygiene" : "review";
                check["objects"] = Array(items.Take(3).Select(row => new {
                    entity_id = users ? row.Int("entityId") : source["entity_ids"].Int((row.Text("objectGuid") ?? "").ToLowerInvariant()),
                    name = users ? row.Text("samAccountName") ?? row.Text("displayName") : row.Text("name"),
                    observed_at_utc = Iso(at)
                }));
                results.Add(check);
            }
            return new() { ["state"] = "ok", ["items"] = results };
        }
        catch (Exception error) when (!ct.IsCancellationRequested && error is NpgsqlException or IOException or
            InvalidDataException or InvalidOperationException or System.Text.Json.JsonException or FormatException)
        {
            return new() { ["state"] = "error" };
        }
    }
}
