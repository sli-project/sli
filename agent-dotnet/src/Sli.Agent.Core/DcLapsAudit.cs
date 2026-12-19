using System.Text.RegularExpressions;

namespace Sli.Agent.Core;

public static class DcLapsAudit
{
    public const string Inventory = "laps_attribute_guids";
    private static readonly Guid Computer = new("bf967a86-0de6-11d0-a285-00aa003049e2");

    // Schema extensions have forest-specific IDs. Only match attribute GUIDs in Properties.
    public static Guid? ReadAttribute(string? name, string? type, string? access, string? keywords,
        string? properties, IReadOnlySet<Guid>? attributes)
    {
        if (attributes is not { Count: 1 or 2 } || string.IsNullOrWhiteSpace(name) || name is "-" or { Length: > 512 }
            || name.Any(char.IsControl) || string.IsNullOrEmpty(type) || string.IsNullOrEmpty(properties)
            || !(type.Equals("computer", StringComparison.OrdinalIgnoreCase)
                || Guid.TryParse(type.TrimStart('%'), out var cls) && cls == Computer)
            || !DcBackupKeyAudit.Number(access, out var mask) || (mask & 0x110) == 0
            || !DcBackupKeyAudit.Number(keywords, out var flags) || (flags & 0x0030000000000000UL) != 0x0020000000000000UL)
            return null;
        foreach (Match match in EventCatalog.GuidToken.Matches(properties))
        {
            var id = Guid.Parse(match.Value);
            if (id != Guid.Empty && id != Computer && attributes.Contains(id)) return id;
        }
        return null;
    }
}
