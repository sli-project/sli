using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Sli.Server.Semantic.Detections;

// The content half of "SLI changed this audit list itself" (who, where and when
// are decided by folder_audit_own753). The server runs on Linux, so the SACL text
// of 4907 is parsed here. Anything that cannot be read in full is not ours.
internal static class FolderAuditOwn
{
    // The catalog cuts OldSd/NewSd at this length.
    internal const int DescriptorLimit = 8192;
    private const int ObjectInherit = 1, ContainerInherit = 2, NoPropagate = 4, InheritOnly = 8,
        Inherited = 16, Success = 64, Failure = 128;

    // One audited outcome of one trustee: "SAFA" equals an SA and an FA entry.
    private readonly record struct Entry(string Sid, uint Mask, int Flags);

    private static readonly Dictionary<string, int> AceFlags = new(StringComparer.Ordinal)
    {
        ["OI"] = ObjectInherit, ["CI"] = ContainerInherit, ["NP"] = NoPropagate, ["IO"] = InheritOnly,
        ["ID"] = Inherited, ["SA"] = Success, ["FA"] = Failure
    };
    private static readonly Dictionary<string, uint> Rights = new(StringComparer.Ordinal)
    {
        ["GA"] = 0x10000000, ["GX"] = 0x20000000, ["GW"] = 0x40000000, ["GR"] = 0x80000000,
        ["RC"] = 0x20000, ["SD"] = 0x10000, ["WD"] = 0x40000, ["WO"] = 0x80000,
        ["CC"] = 0x1, ["DC"] = 0x2, ["LC"] = 0x4, ["SW"] = 0x8, ["RP"] = 0x10, ["WP"] = 0x20,
        ["DT"] = 0x40, ["LO"] = 0x80, ["CR"] = 0x100,
        ["FA"] = 0x1f01ff, ["FR"] = 0x120089, ["FW"] = 0x120116, ["FX"] = 0x1200a0
    };
    private static readonly Dictionary<string, string> Aliases = new(StringComparer.Ordinal)
    {
        ["WD"] = "S-1-1-0", ["AU"] = "S-1-5-11", ["BA"] = "S-1-5-32-544", ["BU"] = "S-1-5-32-545",
        ["SY"] = "S-1-5-18", ["AN"] = "S-1-5-7", ["IU"] = "S-1-5-4", ["NU"] = "S-1-5-2", ["SU"] = "S-1-5-6"
    };
    private static readonly Regex Shape = new(@"\AS:(?<flags>(?:P|AR|AI|NO_ACCESS_CONTROL)*)(?<ace>\([^()]*\))*\z",
        RegexOptions.CultureInvariant);

    private static (bool Protected, HashSet<Entry> Entries)? Read(string value)
    {
        if (value.Length >= DescriptorLimit) return null;
        var match = Shape.Match(value);
        if (!match.Success) return null;
        var entries = new HashSet<Entry>();
        foreach (Capture ace in match.Groups["ace"].Captures)
        {
            var part = ace.Value[1..^1].Split(';');
            if (part.Length != 6 || part[0] != "AU" || part[3] != "" || part[4] != "" || part[1].Length % 2 != 0)
                return null;
            int flags = 0;
            for (int i = 0; i < part[1].Length; i += 2)
            {
                if (!AceFlags.TryGetValue(part[1].Substring(i, 2), out var flag)) return null;
                flags |= flag;
            }
            uint mask = 0;
            if (part[2].StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                if (!uint.TryParse(part[2][2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out mask)) return null;
            }
            else
            {
                if (part[2].Length % 2 != 0) return null;
                for (int i = 0; i < part[2].Length; i += 2)
                {
                    if (!Rights.TryGetValue(part[2].Substring(i, 2), out var right)) return null;
                    mask |= right;
                }
            }
            string sid = part[5].StartsWith("S-1-", StringComparison.Ordinal) ? part[5]
                : Aliases.GetValueOrDefault(part[5]) ?? (part[5].Length == 2 ? part[5] : "");
            if (mask == 0 || sid == "" || (flags & (Success | Failure)) == 0) return null;
            foreach (int outcome in new[] { Success, Failure })
                if ((flags & outcome) != 0) entries.Add(new(sid, mask, flags & ~(Success | Failure) | outcome));
        }
        return (match.Groups["flags"].Value.Replace("AR", "").Replace("AI", "").Replace("NO_ACCESS_CONTROL", "")
            .Contains('P'), entries);
    }

    // Mirrors FileAuditPolicy.DesiredAces and the forms Windows gives it on children.
    private static bool SetBySli(Entry entry, JsonNode sacl, bool important)
    {
        if (sacl["trustee_sids"] is not JsonArray trustees ||
            !trustees.Any(sid => string.Equals(sid?.ToString(), entry.Sid, StringComparison.OrdinalIgnoreCase)))
            return false;
        int desired = (sacl["inherit_files"]?.GetValue<bool>() == true ? ObjectInherit : 0)
            | (sacl["inherit_directories"]?.GetValue<bool>() == true ? ContainerInherit : 0);
        if (entry.Mask != (0xd0046u | ((entry.Flags & Failure) != 0 || important ? 1u : 0u))
            || (entry.Flags & NoPropagate) != 0) return false;
        int inherit = entry.Flags & (ObjectInherit | ContainerInherit);
        bool inheritOnly = (entry.Flags & InheritOnly) != 0;
        if ((entry.Flags & Inherited) == 0) return !inheritOnly && (inherit == 0 || inherit == desired);
        if (inheritOnly) return inherit == ObjectInherit && desired == ObjectInherit;
        return inherit == 0 ? (desired & ObjectInherit) != 0 : inherit == desired;
    }

    // apply and the daily re-check only add SLI's entries; restore only removes them.
    internal static bool Ours(string action, string oldSd, string newSd, JsonNode? sacl, bool important)
    {
        // Windows writes an empty OldSd when the object had no audit list. An event
        // stored without the descriptors has no NewSd either.
        if (sacl is null || Read(oldSd == "" ? "S:" : oldSd) is not { } before || Read(newSd) is not { } after
            || before.Protected != after.Protected) return false;
        var added = after.Entries.Except(before.Entries).ToArray();
        var removed = before.Entries.Except(after.Entries).ToArray();
        return action switch
        {
            "apply" => removed.Length == 0 && added.All(e => SetBySli(e, sacl, important)),
            "restore" => added.Length == 0 && removed.All(e => SetBySli(e, sacl, important)),
            _ => false
        };
    }
}
