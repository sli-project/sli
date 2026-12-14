using System.Globalization;
using System.Text.RegularExpressions;

namespace Sli.Agent.Core;

public static class DcBackupKeyAudit
{
    // Match the entire DN. A marker inside another object's name, a nested
    // container or an arbitrary property must never widen the 4662 filter.
    private static readonly Regex Secret = new(
        @"\ACN=(BCKUPKEY_[a-z0-9_{}-]+),CN=System(?:,DC=[a-z0-9_-]+)+\z",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    public static string? ReadObject(string? name, string? type, string? access, string? keywords)
    {
        if (name is not { Length: > 0 and <= 1024 } || string.IsNullOrWhiteSpace(type)
            || !Number(access, out ulong mask) || (mask & 0x110) == 0) return null;
        // Windows may render the class as an unresolved schema GUID.
        if (!type.Equals("secret", StringComparison.OrdinalIgnoreCase)
            && !Guid.TryParse(type.TrimStart('%'), out _)) return null;
        if (!string.IsNullOrEmpty(keywords) && (!Number(keywords, out ulong flags)
            || (flags & 0x0030000000000000UL) != 0x0020000000000000UL)) return null;
        var match = Secret.Match(name);
        return match.Success && match.Groups[1].Length <= 128 ? match.Groups[1].Value : null;
    }

    private static bool Number(string? text, out ulong result) =>
        text?.StartsWith("0x", StringComparison.OrdinalIgnoreCase) == true
            ? ulong.TryParse(text.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out result)
            : ulong.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out result);
}
