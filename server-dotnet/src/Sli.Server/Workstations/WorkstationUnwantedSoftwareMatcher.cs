using System.Text;
using System.Text.RegularExpressions;

namespace Sli.Server.Workstations;

internal static class WorkstationUnwantedSoftwareMatcher
{
    private static readonly TimeSpan MatchTimeout = TimeSpan.FromMilliseconds(100);

    internal static string NormalizeMicro(string value) =>
        value.IndexOfAny(['\u00B5', '\u03BC']) >= 0
            ? value.Replace('\u00B5', 'u').Replace('\u03BC', 'u')
            : value;

    internal static string? FindMatch(IReadOnlyList<string> patterns, string? name, string? location, string? entryId = null)
    {
        foreach (string pattern in patterns)
        {
            if (Matches(pattern, name, location, entryId))
                return pattern;
        }
        return null;
    }

    internal static bool Matches(string pattern, string? name, string? location, string? entryId = null)
    {
        if (string.IsNullOrWhiteSpace(pattern)) return false;
        string p = NormalizeMicro(pattern.Trim());
        string? n = name is null ? null : NormalizeMicro(name);
        string? loc = location is null ? null : NormalizeMicro(location);
        string? id = entryId is null ? null : NormalizeMicro(entryId);

        if (p.IndexOfAny(['*', '?']) >= 0)
        {
            var regex = GlobToRegex(p);
            return (!string.IsNullOrEmpty(loc) && regex.IsMatch(loc))
                || (!string.IsNullOrEmpty(n) && regex.IsMatch(n))
                || (!string.IsNullOrEmpty(id) && regex.IsMatch(id));
        }

        // Word-boundary check prevents short tokens (e.g. "Jan", "frp") from matching unrelated words like "Trojan".
        var wordRegex = new Regex(
            @"(?<![A-Za-z0-9])" + Regex.Escape(p) + @"(?![A-Za-z0-9])",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
            MatchTimeout);

        return (!string.IsNullOrEmpty(n) && wordRegex.IsMatch(n))
            || (!string.IsNullOrEmpty(loc) && wordRegex.IsMatch(loc));
    }

    internal static bool MatchesException(string exceptionPattern, string categoryPattern, string? name, string? location, string? entryId = null) =>
        string.Equals(NormalizeMicro(exceptionPattern.Trim()), NormalizeMicro(categoryPattern.Trim()), StringComparison.OrdinalIgnoreCase)
        || Matches(exceptionPattern, name, location, entryId);

    private static Regex GlobToRegex(string glob)
    {
        var sb = new StringBuilder(glob.Length * 2 + 4);
        sb.Append('^');
        foreach (char c in glob)
        {
            switch (c)
            {
                case '*':
                    sb.Append(".*");
                    break;
                case '?':
                    sb.Append('.');
                    break;
                default:
                    sb.Append(Regex.Escape(c.ToString()));
                    break;
            }
        }
        sb.Append('$');
        return new Regex(sb.ToString(), RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeout);
    }
}
