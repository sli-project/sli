using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Sli.Server.Ad;

internal sealed record DcPatchLevel(int? MinimumUbr, string? Kb, string? Source, DcPatchLevel? Hotpatch = null)
{
    internal static readonly IReadOnlyDictionary<int, DcPatchLevel> Shipped =
        Load(AdV2Store.Resource("dc-security-updates-v1"));

    static DcPatchLevel ReadUpdate(JsonNode row, string revisionField)
    {
        int? revision = row[revisionField]?.GetValue<int>();
        string? kb = row["kb"]?.GetValue<string>();
        string? source = row["source"]?.GetValue<string>();
        if (revision is <= 0 || (revision is null) != (kb is null) || (kb is null) != (source is null)
            || kb is not null && (!Regex.IsMatch(kb, @"\AKB[0-9]{7}\z", RegexOptions.CultureInvariant)
                || source != $"https://support.microsoft.com/en-us/help/{kb[2..]}"))
            throw new InvalidDataException("Invalid DC update or Microsoft KB source");
        return new(revision, kb, source);
    }

    internal static IReadOnlyDictionary<int, DcPatchLevel> Load(JsonObject table)
    {
        var releases = new HashSet<string>(StringComparer.Ordinal);
        var levels = new Dictionary<int, DcPatchLevel>();
        if (table["version"]?.GetValue<int>() != 1 || table["versions"] is not JsonArray { Count: > 0 } versions)
            throw new InvalidDataException("Invalid DC update table");
        foreach (var row in versions)
        {
            int build = row?["build"]?.GetValue<int>() ?? 0;
            if (row?["server"]?.GetValue<string>() is not { Length: > 0 } release || !releases.Add(release)
                || build <= 0 || levels.ContainsKey(build))
                throw new InvalidDataException("Invalid or duplicate DC update requirement");
            var level = ReadUpdate(row, "minimum_ubr");
            if (row["hotpatch"] is { } alternative)
            {
                var hotpatch = ReadUpdate(alternative, "ubr");
                if (hotpatch.MinimumUbr is null || level.MinimumUbr is null || hotpatch.MinimumUbr >= level.MinimumUbr)
                    throw new InvalidDataException("Invalid DC hotpatch revision");
                level = level with { Hotpatch = hotpatch };
            }
            levels.Add(build, level);
        }
        return levels;
    }

    internal static (string? Fact, string? Requirement, DcPatchLevel? Level, string Result) Evaluate(
        JsonObject? patch, IReadOnlyDictionary<int, DcPatchLevel> levels)
    {
        if (patch?["build"] is not JsonValue buildValue || !buildValue.TryGetValue<int>(out int build))
            return (null, null, null, "not_evaluated");
        if (!levels.TryGetValue(build, out var level))
            return ("—", null, null, "not_evaluated");

        string? requirement = level.MinimumUbr is int minimum ? $"≥ {build}.{minimum} ({level.Kb})" : null;
        if (patch["ubr"] is not JsonValue revision || !revision.TryGetValue<int>(out int ubr) || ubr < 0)
            return (null, requirement, level, "not_evaluated");

        string fact = $"{build}.{ubr}";
        // A hotpatch fixes the same CVEs on a separate servicing track. Only its exact build is known.
        if (level.Hotpatch is { } hotpatch && ubr == hotpatch.MinimumUbr)
        {
            level = hotpatch;
            requirement = $"{fact} ({level.Kb})";
        }
        if (AdInventoryRows.Date(patch["last_install_utc"]) is { } stamp)
            fact += " · " + stamp.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        return (fact, requirement, level, level.MinimumUbr is null ? "not_evaluated" :
            ubr < level.MinimumUbr ? "failed" : "passed");
    }
}
