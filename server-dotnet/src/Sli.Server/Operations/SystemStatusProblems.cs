using System.Text.Json.Nodes;
using Sli.Server.Notifications;
using static Sli.Server.Operations.OpsJson;

namespace Sli.Server.Operations;

internal static class SystemStatusProblems
{
    internal static readonly IReadOnlySet<string> SourceModules = new HashSet<string> { "sli.windows.ad-dc", "sli.ad-snapshot", "sli.gpo-snapshot" };

    internal static JsonArray? Agents(JsonArray? domains, JsonObject health)
    {
        if (domains is null || health["diagnostics"] is not null || S(health["state"]) == "unavailable") return null;
        var archived = domains.OfType<JsonObject>().Where(d => B(d["is_archived"]))
            .Select(d => S(d["fqdn"])).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var problems = new JsonArray();
        foreach (var agent in (health["items"] as JsonArray ?? []).OfType<JsonObject>())
        {
            if (S(agent["state"]) is "paused" or "disabled" || !Guid.TryParse(S(agent["id"]), out var id)) continue;
            var names = (agent["domains"] as JsonArray ?? []).Select(d => S(d)).ToArray();
            if (names.Length > 0 && names.All(archived.Contains)) continue;
            var modules = (agent["modules"] as JsonArray ?? []).OfType<JsonObject>().ToArray();
            var visible = modules.Where(m => SourceModules.Contains(S(m["module_id"]))).ToArray();
            if (modules.Length > 0 && visible.Length == 0) continue;
            var channels = visible.SelectMany(m => m["channels"] as JsonArray ?? []).OfType<JsonObject>()
                .Where(c => S(c["state"]) is not ("paused" or "disabled")).ToArray();
            if (visible.Length > 0 && channels.Length == 0) continue;
            string? title = S(agent["connection"]) == "offline" && agent["last_seen"] is not null ? "agent_offline"
                : channels.Any(c => S(c["state"]) == "error") ? "collection_failed" : null;
            if (title is not null) problems.Add(Row(id.ToString("D"), title, S(agent["name"])));
        }
        return problems;
    }

    internal static JsonArray? Workers(JsonObject workers)
    {
        if (S(workers["status"]) == "unavailable") return null;
        var problems = new JsonArray();
        foreach (var worker in (workers["items"] as JsonArray ?? []).OfType<JsonObject>())
        {
            if (worker["feature_enabled"] is JsonValue enabled && enabled.TryGetValue<bool>(out var active) && !active) continue;
            string state = S(worker["state"]);
            string status = S(worker["status"]);
            if (state is "disabled" or "unknown" or "not_registered" || state == "active" && status is not
                ("failed" or "error" or "blocked" or "partial" or "warning" or "stopped")) continue;
            string name = S(worker["worker_name"]);
            string? title = OperationsService.Components.FirstOrDefault(component => component.Name == name)?.StatusTitle;
            if (title is not null) problems.Add(Row(name, "worker_failed", title));
        }
        return problems;
    }

    internal static void AddNotificationCounterProblem(JsonArray problems, long? dropped)
    {
        if (dropped is null)
            problems.Add(Row("notification_counter_unreadable", "notification_counter_unreadable", "notification_deferred_state560.dropped"));
        else if (dropped > 0 && !problems.Any(problem => S(problem?["row_key"]) == "notification_delivery"))
            problems.Add(Row("notification_delivery", "worker_failed", "systemStatus.service.notifications"));
    }

    internal static JsonArray? Storage(JsonObject storage, JsonObject? backupHealth = null)
    {
        var problems = new JsonArray();
        if (S(backupHealth?["status"]) == "failed" && Time(backupHealth?["at_utc"]) is { } at)
        {
            string reason = S(backupHealth?["reason_code"]);
            string code = reason == "backup_missed" ? "backupRuns.missed" : BackupSettingsClient.MessageFor(reason).Code;
            problems.Add(Row("backup_run", "backup_failed", $"{Stamp(at)}|{code}"));
        }
        foreach (var row in (storage["places"] as JsonArray ?? []).OfType<JsonObject>())
        {
            string place = S(row["place"]);
            if (row["free_bytes"] is not JsonValue free || !free.TryGetValue<long>(out var bytes)) continue;
            bool full = bytes == 0 || place == "inbox" && bytes < N(storage["inbox_bytes_last_day"]);
            bool shortForecast = row["forecast_days"] is JsonValue forecast
                && forecast.TryGetValue<double>(out var days) && days < 7;
            if (!full && !shortForecast) continue;
            var facts = (JsonObject)row.DeepClone();
            facts["path"] = NotificationMessage.Line(S(row["path"]), 512);
            problems.Add(new JsonObject { ["row_key"] = place, ["title"] = full ? "disk_full" : "disk_forecast",
                ["subject"] = facts.ToJsonString() });
        }
        return problems;
    }

    private static JsonObject Row(string key, string title, string subject) => new()
    {
        ["row_key"] = key, ["title"] = title, ["subject"] = NotificationMessage.Line(subject, 200)
    };
}
