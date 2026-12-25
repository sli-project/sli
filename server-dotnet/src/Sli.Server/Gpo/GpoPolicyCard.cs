using System.Text;
using System.Text.Json.Nodes;
using static Sli.Server.Gpo.GpoJson;

namespace Sli.Server.Gpo;

internal static class GpoPolicyCard
{
    private static JsonObject SnapshotUnavailable() => GpoReport.Result("not_collected",
        coverage: new JsonObject { ["reason"] = "gpo_snapshot_unavailable" });

    internal static async Task<JsonObject> ExactAsync(IGpoReadStore store, IGpoSnapshotReadStore snapshots,
        GpoRequest request, CancellationToken ct)
    {
        long domain = request.DomainId!.Value;
        var selected = await snapshots.ExactSnapshotAsync(domain, request.ExactSnapshot!.Value, request.Tab != "changes", ct);
        if (selected?.Payload is not { } snapshot) return SnapshotUnavailable();

        var pair = new JsonObject { ["domain_id"] = domain, ["previous_domain_id"] = domain, ["previous"] = selected.PreviousPayload };
        return await QueryAsync(store, pair, snapshot, request.PolicyId!, request, ct, selected);
    }

    // A separate, opt-in read keeps the snapshot and its diff independent of
    // event retention, timeouts and channel access. Use the exact same window.
    private static async Task<JsonObject> ControllerEventsAsync(IGpoPolicyEvents events,
        Sli.Server.Access.AccessDecision access, JsonObject policy, long domain,
        GpoPolicySnapshot exact, TimeSpan period, CancellationToken ct, ILogger? logger = null)
    {
        var to = exact.ObservedAt.AddTicks(10);
        var from = to - period;
        var facts = new GpoEventFacts("unavailable", []);
        if (Guid.TryParse(policy.Text("guid"), out var policyGuid) && policyGuid != Guid.Empty)
        {
            try { facts = await events.PolicyEventsAsync(access, domain, policyGuid, from, to, ct); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception) when (ct.IsCancellationRequested)
            {
                ct.ThrowIfCancellationRequested();
                throw;
            }
            catch (Exception e) when (e is Npgsql.NpgsqlException or OperationCanceledException or TimeoutException)
            {
                (logger ?? (events as GpoReadStore)?.Logger)?.LogError(e,
                    "GPO policy events read failed for domain {DomainId}", domain);
                facts = new GpoEventFacts("error", []);
            }
        }
        var coverage = new JsonObject {
            ["domain_id"] = domain, ["snapshot_id"] = exact.Id.ToString("D"),
            ["observed_at_utc"] = Iso(exact.ObservedAt), ["policy_events_state"] = facts.State,
            ["policy_events_truncated"] = facts.Truncated
        };
        if (facts.State == "partial" && access.Capabilities.Decide("access.manage").Allowed)
            coverage["policy_events_manage"] = true;
        var state = facts.State switch { "unavailable" or "error" => "error", "restricted" => "denied",
            "partial" or "limited" => "partial", _ => facts.Events.Count == 0 ? "empty" : "ok" };
        return GpoReport.Result(state, coverage: coverage, collections: new JsonObject { ["policy_events"] = facts.Events },
            window: new JsonObject { ["from_utc"] = Iso(from), ["to_utc_exclusive"] = Iso(to) });
    }

    internal static async Task<JsonObject> QueryAsync(IGpoReadStore store, JsonObject pair, JsonObject snapshot,
        string policyReference, GpoRequest request, CancellationToken ct, GpoPolicySnapshot? exact = null, ILogger? logger = null)
    {
        var isGuid = Guid.TryParse(policyReference, out var guid);
        var policy = snapshot.Rows("gpos").FirstOrDefault(row => row.Text("id") == policyReference ||
            isGuid && Guid.TryParse(row.Text("guid"), out var rowGuid) && rowGuid == guid);
        if (policy is null) return exact is null ? GpoReport.Result("empty") : SnapshotUnavailable();
        string policyId = policy.Text("id");
        if (request.PolicyEvents)
        {
            if (exact is null || request.Access is not { } access || request.DomainId is not long selectedDomain
                || selectedDomain != pair.Number("domain_id") || store is not IGpoPolicyEvents events)
                return SnapshotUnavailable();
            return await ControllerEventsAsync(events, access, policy, selectedDomain, exact, request.To - request.From, ct, logger);
        }

        var rawSettings = snapshot.Rows("settings").Where(row => row.Text("gpo_id") == policyId).ToArray();
        var settings = Array(rawSettings.Select(row => GpoSettings.Project(row, "audit_mode")));
        foreach (var setting in settings.OfType<JsonObject>())
            if (setting.TryGetPropertyValue("audit_mode", out var mode)
                && (mode is not JsonValue value || !value.TryGetValue<string>(out var mask) || mask is not ("0" or "1" or "2" or "3" or "4")))
                setting.Remove("audit_mode");
        var settingRows = GpoSettings.RowsFor(rawSettings).ToArray();
        var countedSettings = request.VisibleSettings ? GpoSettings.VisibleRows(settingRows).ToArray() : settingRows;
        var rawLinks = snapshot.Rows("links").Where(row => row.Text("gpo_id") == policyId).ToArray();
        var permissions = Select("permissions", "trustee_name", "trustee_sid", "permission", "denied", "inherited");
        var current = Observation(snapshot, policy);
        if (exact is not null) current["observed_at"] = Iso(exact.ObservedAt);
        var versions = new JsonArray(current);
        long domain = pair.Number("domain_id");
        if (domain > 0 && pair.Number("previous_domain_id") == domain && pair["previous"] is JsonObject previous
            && previous.Text("observed_at") != snapshot.Text("observed_at")
            && previous.Rows("gpos").FirstOrDefault(row => row.Text("id") == policyId) is { } oldPolicy)
            versions.Add(Observation(previous, oldPolicy));

        bool historyRequested = request.Tab == "changes";
        var linkPaths = historyRequested ? null : GpoEffectiveAccess.LinkedScopes(snapshot, policyId: policyId);
        var winningOrders = linkPaths is null ? null : GpoEffectiveAccess.WinningOrders(snapshot,
            linkPaths.Rows("items").Where(row => !row.True("inherited")).Select(GpoEffectiveAccess.TargetScopeId).Where(id => id.Length > 0).ToHashSet(StringComparer.Ordinal));
        var links = linkPaths is null ? new JsonArray() : Links(linkPaths, rawLinks, policy, winningOrders!);
        var data = historyRequested ? new JsonObject() : new JsonObject
        {
            ["settings"] = settings, ["setting_rows"] = Array(settingRows),
            ["links"] = links, ["permissions"] = permissions, ["versions"] = versions,
            ["aces"] = Aces(snapshot, policyId, permissions),
        };
        if (request.VisibleSettings && !historyRequested) data["visible_setting_rows"] = Array(countedSettings);
        var coverage = new JsonObject { ["observed_at_utc"] = snapshot["observed_at"]?.DeepClone() };
        var items = historyRequested && exact is null ? null : new JsonArray(Project(policy, "id", "display_name", "guid", "gpo_status"));
        if (items?[0] is JsonObject item)
        {
            item["owner"] = Bounded(policy["owner"]?["name"]);
            item["owner_sid"] = Bounded(policy["owner"]?["sid"]);
            item["unlinked"] = GpoInventory.Reasons(policy, snapshot).OfType<JsonObject>().Any(reason => reason.Text("code") == "unlinked");
            item["link_count"] = rawLinks.Length > 0 || item.True("unlinked") ? JsonValue.Create(rawLinks.Length) : null;
            GpoInventory.ProjectSettingCounts(item, policy, snapshot, countedSettings);
        }
        coverage["domain_id"] = domain;
        coverage["snapshot_id"] = exact is null ? pair["snapshot_id"]?.DeepClone() : JsonValue.Create(exact.Id.ToString("D"));
        if (exact is not null) coverage["observed_at_utc"] = Iso(exact.ObservedAt);
        if (!historyRequested)
        {
            coverage["domain_sid"] = Bounded(snapshot["domain"]?["sid"]);
            var sources = new JsonObject();
            foreach (string source in new[] { "report", "links", "permissions", "acl" })
                sources[source] = Bounded(policy["source_states"]?[source]?["status"] ?? snapshot["source_states"]?[source]?["status"]);
            sources["gpt"] = Bounded(policy["source_states"]?["gpt"]?["status"] ?? policy["source_states"]?["sysvol_gpt"]?["status"]);
            coverage["policy_sources"] = sources;
            coverage["links_truncated"] = linkPaths?["coverage"]?["truncated"]?.DeepClone();
        }
        JsonObject? window = null;
        if (historyRequested && domain > 0)
        {
            // The history reader uses a half-open interval and PostgreSQL timestamps have microsecond precision.
            var to = exact?.ObservedAt.AddTicks(10) ?? request.To;
            var from = exact is null ? request.From : to - (request.To - request.From);
            var history = await store.PolicyHistoryAsync([domain], from, to, policyId, policy.Text("guid"), ct);
            window = new JsonObject { ["from_utc"] = Iso(from), ["to_utc_exclusive"] = Iso(to) };
            coverage["policy_history_state"] = history["state"]?.DeepClone();
            var settingsById = rawSettings.ToDictionary(row => row.Text("id"));
            var targets = rawLinks.ToDictionary(row => row.Text("id"), row => row.Text("scope_name"));
            data["changes"] = Array(history.Rows("items").Where(Displayable).Select(change => {
                var row = Project(change, "id", "object_id", "object_type", "kind", "field", "observed_at",
                    "before_value", "after_value", "before_sha256", "after_sha256");
                var setting = settingsById.GetValueOrDefault(change.Text("object_id"));
                if (change.Text("object_type") == "gpo_setting")
                {
                    if (change.Text("kind") == "object_removed")
                    {
                        row.Remove("before_value");
                        if (change.Text("before_value") is { Length: > 0 } previous)
                            setting = JsonNode.Parse(previous) as JsonObject;
                    }
                    row["path"] = Bounded(setting?["path"]);
                }
                string? name = change.Text("object_type") switch {
                    "gpo_setting" => setting?.Text("setting_name"),
                    "gpo_link" => targets.GetValueOrDefault(change.Text("object_id")),
                    _ => null,
                };
                row["name"] = name;
                return row;
            }));
        }
        return GpoReport.Result("ok", items, coverage, data, window: window);

        JsonArray Select(string collection, params string[] fields) => Array(snapshot.Rows(collection)
            .Where(row => row.Text("gpo_id") == policyId)
            .Select(row => Project(row, ["id", .. fields])));
    }

    static JsonArray Links(JsonObject paths, JsonObject[] rawLinks, JsonObject policy, Dictionary<string, int?> winningOrders)
    {
        var rows = paths.Rows("items").ToArray();
        var directIds = rows.Where(row => !row.True("inherited")).Select(row => row.Text("link_id")).ToHashSet();
        var direct = rawLinks.Where(row => !directIds.Contains(row.Text("id"))).Select(link =>
        {
            var row = Project(link, "id", "scope_name", "scope_type", "scope_dn", "order", "enabled", "enforced");
            row["link_id"] = Bounded(link["id"]);
            row["inherited"] = false;
            row["winning_order"] = null;
            row["wmi_filter_id"] = Bounded(policy["wmi_filter_id"]);
            row["wmi_state"] = Bounded(policy["source_states"]?["wmi_filter"]?["status"]);
            return row;
        });
        return Array(rows.Select(row =>
        {
            var projected = Project(row, "id", "link_id", "scope_name", "scope_type", "scope_dn", "path", "order", "enabled", "enforced",
                "inherited", "inheritance_blocked", "outcome", "wmi_filter_id", "wmi_name", "wmi_state");
            projected["winning_order"] = winningOrders.TryGetValue(row.Text("id"), out var rank) && rank is int value
                ? JsonValue.Create(value) : null;
            projected["wmi_queries"] = Array((row["wmi_queries"] as JsonArray ?? []).Select(Bounded).OfType<JsonNode>());
            return projected;
        }).Concat(direct));
    }

    static JsonArray Aces(JsonObject snapshot, string policyId, JsonArray permissions)
    {
        var names = permissions.OfType<JsonObject>()
            .Where(row => row.Text("trustee_sid").Length > 0 && IsName(row.Text("trustee_name")))
            .ToLookup(row => row.Text("trustee_sid"), row => row.Text("trustee_name"), StringComparer.OrdinalIgnoreCase);
        return Array(snapshot.Rows("acl").Where(row => row.Text("gpo_id") == policyId)
            .OrderBy(row => row.Number("ace_index")).Select(ace =>
            {
                var row = Project(ace, "id", "ace_index", "trustee_sid", "inherited", "access_mask", "object_type", "propagation_flags");
                var observedName = ace.Text("trustee_name");
                var matches = names[ace.Text("trustee_sid")].Distinct(StringComparer.OrdinalIgnoreCase).Take(2).ToArray();
                row["trustee_name"] = Bounded(JsonValue.Create(IsName(observedName) ? observedName
                    : matches.Length == 1 ? matches[0] : null));
                row["denied"] = ace.Text("access_control_type") switch { "Allow" => false, "Deny" => true, _ => (bool?)null };
                row["rights"] = Array(GpoEffectiveAccess.Rights(ace).Select(right => (JsonNode)JsonValue.Create(right)!));
                return row;
            }));
        static bool IsName(string value)
        {
            var name = value.Trim();
            return name.Length > 0 && !name.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase)
                && !name.StartsWith("CN=", StringComparison.OrdinalIgnoreCase)
                && !name.StartsWith("OU=", StringComparison.OrdinalIgnoreCase)
                && !name.StartsWith("DC=", StringComparison.OrdinalIgnoreCase);
        }
    }

    static bool Displayable(JsonObject change) => (change.Text("object_type"), change.Text("field")) switch
    {
        ("gpo_setting", "" or "setting_name" or "value_display" or "category" or "path") => true,
        ("gpo_link", "" or "order" or "enabled" or "enforced") => true,
        ("gpo", "" or "display_name" or "modification_time" or "computer.directory_version" or "computer.sysvol_version"
            or "user.directory_version" or "user.sysvol_version") => true,
        _ => false,
    };

    static JsonObject Observation(JsonObject snapshot, JsonObject policy)
    {
        var versions = GpoInventory.Versions(policy);
        versions["observed_at"] = snapshot["observed_at"]?.DeepClone();
        return versions;
    }

    static JsonObject Project(JsonObject source, params string[] fields) => new(fields
        .Where(source.ContainsKey).Select(field => KeyValuePair.Create(field, Bounded(source[field]))));

    internal static JsonNode? Bounded(JsonNode? value) => value is JsonValue scalar && scalar.TryGetValue<string>(out var text)
        ? JsonValue.Create(string.Concat(text.EnumerateRunes().Take(2048).Select(rune => rune.ToString())))
        : value is JsonValue ? value.DeepClone() : null;
}
