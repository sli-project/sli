using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Sli.Server.Semantic.Password;

namespace Sli.Server.Semantic.Detections;

public static partial class IdentityAttacks
{
    internal const string DcSync = "qw.dcsync";
    internal const string NewAdmin = "qw.new-account-admin";
    private const string Changes = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2";
    private const string All = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2";
    private const string Filtered = "89e95b76-444d-4c62-991a-0facbeda640c";
    private const string DomainSid = @"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-";

    internal static string? ReplicationRights(string properties)
    {
        bool Has(string id) => Regex.IsMatch(properties, "(?<![a-z0-9])" + id + "(?![a-z0-9])",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        bool changes = Has(Changes), all = Has(All), filtered = Has(Filtered);
        if (!all && !(changes && filtered)) return null;
        var names = new List<string>();
        if (changes) names.Add("DS-Replication-Get-Changes");
        if (all) names.Add("DS-Replication-Get-Changes-All");
        if (filtered) names.Add("DS-Replication-Get-Changes-In-Filtered-Set");
        return string.Join(", ", names);
    }

    private static string? ReplicationSubject(DetectionRow row, HashSet<string> controllers)
    {
        string name = Text(row.Get("SubjectUserName")), sid = Text(row.Get("SubjectUserSid"));
        string domain = Text(row.Get("SubjectDomainName"));
        if (sid is "s-1-5-18" || name is "system" or @"nt authority\system" ||
            controllers.Contains(sid) || controllers.Contains(name) ||
            name.EndsWith('$') && name[..^1] == Text(row.Host).Split('.')[0]) return null;
        if (ReplicationRights(string.Join(",", row.Get("replication_rights"), row.Get("Properties"), row.Get("AccessMask"))) is null)
            return null;
        if (Match(sid, @"S-1-[0-9]+(?:-[0-9]+)+")) return sid;
        return name is "" or "-" ? null : domain + "\\" + name;
    }

    internal static IReadOnlyList<JsonObject> EvaluateDirectory(PasswordScope scope, IReadOnlyList<DetectionRow> rows,
        DateTimeOffset now, IEnumerable<JsonObject> computers, IdentityAttackPolicy? policy = null)
    {
        policy ??= new();
        policy.Validate();
        D.Require(scope.PluginId == "sli.windows.ad-dc" && scope.CollectionScopeId == "" &&
            rows.All(r => r.Ref.Scope == scope && r.Ref.Kind == "core_event"), "identity_attack_source_invalid");
        D.Require(rows.Count <= 10000, "identity_attack_window_truncated");
        var controllers = new HashSet<string>(StringComparer.Ordinal);
        foreach (var computer in computers)
        {
            var attributes = computer["attributes"];
            if (D.Text(computer["identity"]?["kind"]) != "ad_computer" ||
                ((D.Number(attributes?["user_account_control"]) ?? 0) & 8192) == 0 &&
                D.Number(attributes?["primary_group_id"]) is not (516 or 521)) continue;
            controllers.Add(Text(D.Text(computer["identity"]?["object_sid"])));
            controllers.Add(Text(D.Text(attributes?["sam_account_name"])));
        }
        controllers.Remove("");
        controllers.Remove("-");
        var subjects = new HashSet<(string, long)>();
        var created = new Dictionary<string, DetectionRow>();
        var additions = new HashSet<(string, string)>();
        var result = new List<JsonObject>();
        foreach (var row in rows.Where(r => r.At <= now && r.Channel == "Security" &&
            r.Provider == "Microsoft-Windows-Security-Auditing").OrderBy(r => r.At).ThenBy(r => long.Parse(r.Ref.NativeId)))
        {
            if (row.EventId == 4662 && ReplicationSubject(row, controllers) is { } subject &&
                subjects.Add((subject, row.At.ToUnixTimeSeconds() / 3600)))
                result.Add(Signal(scope, DcSync, JsonValue.Create(subject)!, [row], now, policy));

            string target = row.Get("TargetSid").ToUpperInvariant();
            if (row.EventId == 4720 && Match(target, DomainSid + "[0-9]+")) created[target] = row;
            if (row.EventId is not (4728 or 4732 or 4756) ||
                !(Match(target, DomainSid + "(512|518|519)") || target is "S-1-5-32-544" or "S-1-5-32-548" or "S-1-5-32-551"))
                continue;
            string member = row.Get("MemberSid").ToUpperInvariant();
            if (created.TryGetValue(member, out var creation) && row.At - creation.At <= TimeSpan.FromHours(1) &&
                additions.Add((member, target)))
                result.Add(Signal(scope, NewAdmin, new JsonArray(member, target), [creation, row], now, policy));
        }
        return result;
    }
}
