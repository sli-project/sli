using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Npgsql;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Ad;

internal static class DirectoryPermissions
{
    // Compare explicit allow entries, not effective access. Never infer a
    // removal from a descriptor that may have hit the short-store bound.
    private static Dictionary<string, HashSet<string>>? Parse(string? descriptor)
    {
        if (descriptor is not { Length: > 0 and < 1024 }) return null;
        int start = descriptor.IndexOf("D:", StringComparison.Ordinal);
        if (start < 0) return null;
        string dacl = descriptor[(start + 2)..].Split("S:", 2)[0];
        var entries = dacl.Split('(');
        if (!Regex.IsMatch(entries[0], @"^(?:P|AI|AR)*$", RegexOptions.NonBacktracking)) return null;
        var result = new Dictionary<string, HashSet<string>>();
        foreach (string entry in entries.Skip(1))
        {
            if (!entry.EndsWith(')') || entry.IndexOf(')') != entry.Length - 1) return null;
            var fields = entry[..^1].Split(';');
            if (fields.Length != 6) return null;
            if (fields[0] != "A" || fields[1].Contains("IO") || fields[1].Contains("ID")
                || fields[3] != "" || fields[4] != "" || !fields[5].StartsWith("S-1-", StringComparison.Ordinal)) continue;
            if (!result.TryGetValue(fields[5], out var rights)) result[fields[5]] = rights = [];
            string codes = fields[2] switch
            {
                "CCDCLCSWRPWPDTLOCRSDRCWDWO" or "0x000f01ff" or "0xf01ff" => "GA",
                _ => fields[2]
            };
            if (codes.Length % 2 != 0 || !codes.All(char.IsAsciiLetterUpper)) return null;
            for (int i = 0; i < codes.Length; i += 2) rights.Add(codes.Substring(i, 2));
        }
        return result;
    }

    internal static async Task AddAsync(NpgsqlConnection db, long domain, JsonObject[] rows,
        Dictionary<long, JsonObject> sources, CancellationToken ct)
    {
        var changes = new List<(JsonObject Change, string Sid, string Right, bool Added)>();
        foreach (var row in rows)
        {
            if (row["change"] is not JsonObject change || change.Text("attribute_key") != "permissions"
                || change.Text("operation") != "pair") continue;
            var source = sources[row.Int("event_db_id")];
            var before = Parse(source.Text("directory_previous_value"));
            var after = Parse(JsonNode.Parse(source.Text("compact_fields")!)?["AttributeValue"]?.ToString());
            if (before is null || after is null) continue;
            foreach (var sid in before.Keys.Union(after.Keys))
            {
                HashSet<string> oldRights = before.GetValueOrDefault(sid) ?? [];
                HashSet<string> newRights = after.GetValueOrDefault(sid) ?? [];
                foreach (var right in oldRights.Union(newRights))
                    if (oldRights.Contains(right) != newRights.Contains(right))
                        changes.Add((change, sid.ToLowerInvariant(), right, newRights.Contains(right)));
            }
        }
        if (changes.Count == 0) return;
        var names = await ReadAsync(db, """
            select a.normalized_value as sid, min(e.display_name) as name
            from ad_context_entity_aliases a
            join entities_v2 e on e.id=a.entity_id and e.domain_id=a.domain_id
            where a.domain_id=$1 and a.alias_type='object_sid' and a.normalized_value=any($2)
            group by a.normalized_value having count(distinct e.id)=1
            """, ct, domain, changes.Select(c => c.Sid).Distinct().ToArray());
        var bySid = names.ToDictionary(n => n.Text("sid")!, n => DomainChangeNames.DisplayText(n.Text("name")));
        foreach (var (change, sid, right, added) in changes)
        {
            if (bySid.GetValueOrDefault(sid) is not { } account || account.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase)) continue;
            var permissions = change["permissions"] ??= new JsonArray();
            permissions.AsArray().Add(Obj(new { account, right, added }));
        }
    }
}
