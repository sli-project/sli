using System.Globalization;
using System.Text.Json.Nodes;
using Sli.Server.Semantic.Password;

namespace Sli.Server.Semantic.Detections;

internal static class WorkstationLocalAdmin
{
    internal const string Check = "workstations.C02";
    internal const string Rule = "qw.workstation-local-admin";
    internal const string Finding = "semantic." + Rule;
    internal const string Plugin = "sli.workstations";

    internal static JsonObject? Match(JsonObject scope, JsonObject facts, DateTimeOffset now)
    {
        if (scope.Text("plugin_id") != Plugin || scope.Text("collection_scope_id") != "" ||
            !Guid.TryParse(scope.Text("installation_id"), out _) || string.IsNullOrWhiteSpace(scope.Text("source_instance_id")) ||
            scope.Text("source_instance_id") != scope.Text("source_generation") ||
            string.IsNullOrWhiteSpace(facts.Text("station")) ||
            facts.Number("kind") != 4732 || facts.Text("channel") != "Security" ||
            facts.Text("provider") != "Microsoft-Windows-Security-Auditing" ||
            facts.Text("target") != "S-1-5-32-544" || !ValidSid(facts.Text("member")) ||
            !DateTimeOffset.TryParse(facts.Text("activation"), CultureInfo.InvariantCulture, DateTimeStyles.None, out var activation) ||
            !DateTimeOffset.TryParse(facts.Text("at"), CultureInfo.InvariantCulture, DateTimeStyles.None, out var at) ||
            at < activation || !long.TryParse(facts.Text("id"), NumberStyles.None, CultureInfo.InvariantCulture, out var id) ||
            id <= 0 || id.ToString(CultureInfo.InvariantCulture) != facts.Text("id") ||
            facts.Text("hash") is not { Length: 64 } hash || !Guid.TryParse(facts.Text("agent"), out _)) return null;

        string entity = PasswordJson.Hash(new JsonArray(Check, scope.Text("installation_id"), scope.Text("source_instance_id"), facts.Text("member")));
        string episode = PasswordJson.Hash(new JsonArray(entity, facts.Text("id")));
        var reference = SemanticProduction.Reference(scope, "core_event", facts.Text("id")!, hash);
        var context = new JsonObject();
        foreach (string key in new[] { "member", "member_name", "station", "actor", "actor_name" })
            if (facts.Text(key) is { Length: > 0 } value && value != "-" && !value.Any(char.IsControl))
                context[key] = string.Concat(value.EnumerateRunes().Take(256).Select(r => r.ToString()));
        return SemanticProduction.Signal(SemanticProduction.Definition(Rule, scope), entity, episode, at, now,
            new JsonArray(reference), contextKey: "workstation_context", context: context);
    }

    private static bool ValidSid(string? sid)
    {
        if (sid is null || sid.Length > 184) return false;
        var parts = sid.Split('-');
        return parts.Length is >= 4 and <= 18 && parts[0] == "S" && parts[1] == "1" &&
            ulong.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out var authority) &&
            authority is > 0 and <= 0xffffffffffff && authority.ToString(CultureInfo.InvariantCulture) == parts[2] &&
            parts.Skip(3).All(p => uint.TryParse(p, NumberStyles.None, CultureInfo.InvariantCulture, out var n)
                && n.ToString(CultureInfo.InvariantCulture) == p);
    }
}
