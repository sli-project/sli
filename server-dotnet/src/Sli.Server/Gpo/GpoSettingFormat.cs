using System.Text.Json.Nodes;
using Sli.Agent.Protocol;
using static Sli.Server.Gpo.GpoJson;

namespace Sli.Server.Gpo;

internal static class GpoSettingFormat
{
    internal static (JsonObject[] Before, JsonObject[] After) Align(JsonObject[] before, JsonObject[] after)
    {
        var removed = new HashSet<JsonObject>();
        var left = before.ToLookup(Key);
        var right = after.ToLookup(Key);
        foreach (var group in left)
        {
            var other = right[group.Key];
            bool readable = group.Any(GpoPasswordPolicy.IsReadable);
            if (readable != other.Any(GpoPasswordPolicy.IsReadable))
            {
                var hidden = (readable ? other : group).Where(row => row.Text("category") == "Account Policy"
                    && row.Text("setting_name") == "значение скрыто").ToArray();
                if (hidden.Length > 0)
                {
                    removed.UnionWith(hidden);
                    removed.UnionWith((readable ? group : other).Where(GpoPasswordPolicy.IsReadable));
                }
            }
            bool first = group.Any(New);
            if (first == other.Any(New)) continue;
            AlignGroup(first ? group : other, first ? other : group);
        }
        return removed.Count == 0 ? (before, after)
            : (before.Where(r => !removed.Contains(r)).ToArray(), after.Where(r => !removed.Contains(r)).ToArray());

        static (string, string) Key(JsonObject row) => (row.Text("gpo_id"), row.Text("side"));
        static bool New(JsonObject row) => GpoSettings.IsTemplate(row) && row["part_ids"] is JsonArray { Count: > 0 };

        void AlignGroup(IEnumerable<JsonObject> modern, IEnumerable<JsonObject> legacy)
        {
            var ids = modern.Select(r => r.Text("id")).ToHashSet();
            var old = legacy.Where(r => r.Text("path").StartsWith("Policy/", StringComparison.Ordinal)
                && !ids.Contains(r.Text("id"))).ToArray();
            if (old.Length == 0) return;

            var oldIds = old.Select(r => r.Text("id")).ToHashSet();
            var parts = new HashSet<string>();
            bool kept = false;
            foreach (var row in modern.Where(New))
            {
                var keys = row["part_ids"]!.AsArray().Select(id => id.Text()).ToArray();
                parts.UnionWith(keys);
                if (keys.All(oldIds.Contains)) removed.Add(row);
                else kept = true;
            }
            // The old collector shared identical leaves between settings on the same side.
            var unmatched = old.Where(r => !parts.Contains(r.Text("id"))).ToArray();
            bool names = unmatched.Any(r => r.Text("path") == "Policy/Name");
            foreach (var row in old)
            {
                string path = row.Text("path");
                if (parts.Contains(row.Text("id")) || path is "Policy/Explain" or "Policy/Supported"
                    || (names || kept) && path != "Policy/Name") removed.Add(row);
            }
        }
    }
}
