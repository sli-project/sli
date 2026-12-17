using System.Text;
using System.Text.RegularExpressions;

namespace Sli.Server.Workstations;

internal static class WorkstationUnwantedSoftwareMatcher
{
    private static readonly TimeSpan MatchTimeout = TimeSpan.FromMilliseconds(100);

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
        string p = pattern.Trim();

        if (p.IndexOfAny(['*', '?']) >= 0)
        {
            var regex = GlobToRegex(p);
            return (!string.IsNullOrEmpty(location) && regex.IsMatch(location))
                || (!string.IsNullOrEmpty(name) && regex.IsMatch(name))
                || (!string.IsNullOrEmpty(entryId) && regex.IsMatch(entryId));
        }

        // Word-boundary check prevents short tokens (e.g. "Jan", "frp") from matching unrelated words like "Trojan".
        var wordRegex = new Regex(
            @"(?<![A-Za-z0-9])" + Regex.Escape(p) + @"(?![A-Za-z0-9])",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
            MatchTimeout);

        return (!string.IsNullOrEmpty(name) && wordRegex.IsMatch(name))
            || (!string.IsNullOrEmpty(location) && wordRegex.IsMatch(location));
    }

    internal static bool MatchesException(string exceptionPattern, string categoryPattern, string? name, string? location, string? entryId = null) =>
        string.Equals(exceptionPattern.Trim(), categoryPattern.Trim(), StringComparison.OrdinalIgnoreCase)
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
