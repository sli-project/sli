using System.Text;
using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;
using Sli.Server.Auth;
using Sli.Server.Auth.Administration;
using Sli.Server.Auth.Lifecycle.Security;

namespace Sli.Server.Access.Administration;

internal static class ActionJournal
{
    internal static bool CanRead(Principal principal, CapabilityDecisionSet access) =>
        principal.Type == "session" && (principal.Role == "admin" || access.AllowedPackages.ContainsKey("action_auditor"))
        && access.Decide("administrative.activity.view").Allowed;

    private static string Limit(string value, int length = 256) =>
        string.Concat(value.Replace("\0", "").EnumerateRunes().Take(length).Select(r => r.ToString()));

    private static bool Secret(string field) => field != "ad.password_max_age_days" &&
        new[] { "pass", "token", "secret", "key", "credential", "hash", "signature", "authorization", "private" }
            .Any(word => field.Contains(word, StringComparison.OrdinalIgnoreCase));

    internal static JsonArray Diff(JsonObject? previous, JsonObject current)
    {
        var result = new JsonArray();
        Compare("", previous ?? new(), current);
        return result;

        void Compare(string prefix, JsonObject before, JsonObject after)
        {
            foreach (string name in before.Concat(after).Select(x => x.Key).Distinct(StringComparer.Ordinal))
            {
                JsonNode? left = before[name], right = after[name];
                if (JsonNode.DeepEquals(left, right)) continue;
                string field = prefix + name;
                var change = new JsonObject { ["field"] = Limit(field, 128) };
                if (Secret(name)) change["redacted"] = true;
                else if ((left is JsonObject || right is JsonObject) && (left is null or JsonObject) && (right is null or JsonObject))
                {
                    Compare(field + ".", left as JsonObject ?? new(), right as JsonObject ?? new());
                    continue;
                }
                else if (left is JsonArray || right is JsonArray)
                {
                    var oldItems = (left as JsonArray ?? new()).Select(x => x?.ToJsonString()).ToHashSet();
                    var newItems = (right as JsonArray ?? new()).Select(x => x?.ToJsonString()).ToHashSet();
                    if (oldItems.SetEquals(newItems)) continue;
                    int remaining = 10;
                    void Summary(string key, IEnumerable<string?> delta)
                    {
                        var items = delta.ToArray();
                        var names = new JsonArray();
                        foreach (var item in items)
                        {
                            if (remaining == 0) break;
                            if (item is null || JsonNode.Parse(item) is not JsonValue scalar) continue;
                            names.Add(Limit(scalar.ToString(), 80));
                            remaining--;
                        }
                        change[key] = new JsonObject { ["count"] = items.Length, ["names"] = names };
                    }
                    Summary("added", newItems.Except(oldItems));
                    Summary("removed", oldItems.Except(newItems));
                }
                else if (left is JsonObject || right is JsonObject) change["redacted"] = true;
                else
                {
                    change["before"] = left is null ? null : Limit(left.ToString(), 512);
                    change["after"] = right is null ? null : Limit(right.ToString(), 512);
                }
                result.Add(change);
            }
        }
    }

    internal static JsonArray Settings(JsonArray changes)
    {
        var result = new JsonArray();
        foreach (var item in changes.OfType<JsonObject>())
        {
            string field = item["setting"]!.ToString();
            if (item["redacted"]?.GetValue<bool>() == true)
                result.Add(new JsonObject { ["field"] = Limit(field), ["redacted"] = true });
            else
                foreach (var row in Diff(new() { [field] = item["previous"]?.DeepClone() },
                                         new() { [field] = item["value"]?.DeepClone() }))
                    result.Add(row!.DeepClone());
        }
        return result;
    }

    internal static async Task AppendAsync(NpgsqlTransaction tx, string actorType, long? actorId, string? actorName,
        string? ip, string section, string action, string kind, string key, string name, string? link,
        JsonArray changes, CancellationToken ct, string result = "done")
    {
        // Older installations can still be serving requests while the package is being upgraded.
        await using var ready = new NpgsqlCommand("select to_regclass('public.action_journal673') is not null", tx.Connection, tx);
        if (await ready.ExecuteScalarAsync(ct) is not true) return;
        await using var command = new NpgsqlCommand("""
            insert into public.action_journal673(actor_kind,actor_name,ip,section,action,object_kind,object_key,object_name,link,result,changes)
            values(@kind,coalesce(nullif(@name,''),case @type
                when 'session' then (select username from public.auth_users where id=@actor)
                when 'api_key' then (select label from public.auth_api_keys where id=@actor) end,
                case when @kind='sli' then 'SLI' else @type end),@ip,@section,@action,@object,@key,@display,@link,@result,@changes)
            """, tx.Connection, tx);
        var p = command.Parameters;
        p.AddWithValue("kind", actorType switch { "system" or "sli" => "sli", "telegram" => "telegram", "agent" => "agent", _ => "user" });
        p.AddWithValue("type", actorType);
        p.AddWithValue("name", Limit(actorName ?? ""));
        p.AddWithValue("actor", NpgsqlDbType.Bigint, (object?)actorId ?? DBNull.Value);
        p.AddWithValue("ip", NpgsqlDbType.Text, ip is null ? DBNull.Value : Limit(ip, 64));
        p.AddWithValue("section", section);
        p.AddWithValue("action", action);
        p.AddWithValue("object", kind);
        p.AddWithValue("key", Limit(key));
        p.AddWithValue("display", Limit(string.IsNullOrWhiteSpace(name) || Guid.TryParse(name, out _) ? "SLI" : name));
        p.AddWithValue("link", NpgsqlDbType.Text, (object?)link ?? DBNull.Value);
        p.AddWithValue("result", result);
        p.AddWithValue("changes", NpgsqlDbType.Jsonb, changes.ToJsonString());
        await command.ExecuteNonQueryAsync(ct);
    }

    internal static async Task AuthAsync(NpgsqlTransaction tx, AuthAuditEvent audit, CancellationToken ct)
    {
        string[] parts = audit.Action.Split(':', 3);
        string action = parts[0];
        bool login = action == "login", api = action is "api_key_issued" or "api_key_revoked";
        if (!login && !api && !action.StartsWith("user_", StringComparison.Ordinal)
            && action is not ("password_changed" or "initial_admin_password_changed")) return;
        string key = parts.ElementAtOrDefault(1) ?? audit.ActorId?.ToString() ?? "";
        string name = parts.Length == 3 && !api && UserAdministrationService.ValidUsername(parts[2]) ? parts[2] : "SLI";
        string? actor = audit.LoginName is { } input && UserAdministrationService.ValidUsername(input) ? input : null;
        if (api && long.TryParse(key, out long id))
        {
            await using var label = new NpgsqlCommand("select label from auth_api_keys where id=@id", tx.Connection, tx);
            label.Parameters.AddWithValue("id", id);
            name = await label.ExecuteScalarAsync(ct) as string ?? "API";
        }
        else if (!login && name == "SLI" && long.TryParse(key, out long userId))
        {
            await using var user = new NpgsqlCommand("select username from auth_users where id=@id", tx.Connection, tx);
            user.Parameters.AddWithValue("id", userId);
            name = await user.ExecuteScalarAsync(ct) as string ?? name;
        }
        JsonArray changes = action switch
        {
            "user_role_changed" or "user_created" when audit.NewRole != null =>
                Diff(new() { ["role"] = audit.OldRole }, new() { ["role"] = audit.NewRole }),
            "user_disabled" or "user_enabled" =>
                Diff(new() { ["enabled"] = action == "user_disabled" }, new() { ["enabled"] = action == "user_enabled" }),
            _ when api || action.Contains("password", StringComparison.Ordinal) =>
                new(new JsonObject { ["field"] = api ? "api_key" : "password", ["redacted"] = true }),
            _ => new()
        };
        await AppendAsync(tx, audit.ActorType, audit.ActorId, actor, audit.RemoteAddress, login ? "login" : "access",
            action, login ? "sli" : api ? "api_key" : "user", key, name, login ? null : "/app/access",
            audit.Outcome == "ok" ? changes : new(), ct, audit.Outcome == "ok" ? "done" : "denied");
    }
}
