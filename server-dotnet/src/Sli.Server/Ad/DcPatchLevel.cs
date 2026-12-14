using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Sli.Server.Ad;

internal sealed record DcPatchLevel(int? MinimumUbr, string? Kb)
{
    internal static readonly IReadOnlyDictionary<int, DcPatchLevel> Shipped =
        Load(AdV2Store.Resource("dc-security-updates-v1"));

    internal static IReadOnlyDictionary<int, DcPatchLevel> Load(JsonObject table)
    {
        var releases = new HashSet<string>(StringComparer.Ordinal);
        var levels = new Dictionary<int, DcPatchLevel>();
        if (table["version"]?.GetValue<int>() != 1 || table["versions"] is not JsonArray { Count: > 0 } versions)
            throw new InvalidDataException("Invalid DC update table");
        foreach (var row in versions)
        {
            int build = row?["build"]?.GetValue<int>() ?? 0;
            int? minimum = row?["minimum_ubr"]?.GetValue<int>();
            string? kb = row?["kb"]?.GetValue<string>();
            // A listed release can report its build before a verified KB is available.
            if (row?["server"]?.GetValue<string>() is not { Length: > 0 } release || !releases.Add(release)
                || build <= 0 || minimum is <= 0 || (minimum is null) != (kb is null)
                || kb is not null && !Regex.IsMatch(kb, @"\AKB[0-9]{7}\z", RegexOptions.CultureInvariant)
                || !levels.TryAdd(build, new(minimum, kb)))
                throw new InvalidDataException("Invalid or duplicate DC update requirement");
        }
        return levels;
    }

    internal static (string? Fact, string? Requirement, string? Kb, string Result) Evaluate(
        JsonObject? patch, IReadOnlyDictionary<int, DcPatchLevel> levels)
    {
        if (patch?["build"] is not JsonValue buildValue || !buildValue.TryGetValue<int>(out int build))
            return (null, null, null, "not_evaluated");
        if (!levels.TryGetValue(build, out var level))
            return ("—", null, null, "not_evaluated");

        string? requirement = level.MinimumUbr is int minimum ? $"≥ {build}.{minimum} ({level.Kb})" : null;
        if (patch["ubr"] is not JsonValue revision || !revision.TryGetValue<int>(out int ubr) || ubr < 0)
            return (null, requirement, level.Kb, "not_evaluated");

        string fact = $"{build}.{ubr}";
        if (AdInventoryRows.Date(patch["last_install_utc"]) is { } stamp)
            fact += " · " + stamp.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        return (fact, requirement, level.Kb, level.MinimumUbr is null ? "not_evaluated" :
            ubr < level.MinimumUbr ? "failed" : "passed");
    }
}
