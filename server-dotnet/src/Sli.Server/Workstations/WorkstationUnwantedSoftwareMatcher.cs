using System.Text;
using System.Text.RegularExpressions;

namespace Sli.Server.Workstations;

internal static class WorkstationUnwantedSoftwareMatcher
{
    private const RegexOptions Options = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase;

    internal static string NormalizeMicro(string value) =>
        value.IndexOfAny(['\u00B5', '\u03BC']) >= 0
            ? value.Replace('\u00B5', 'u').Replace('\u03BC', 'u')
            : value;

    internal static string? FindMatch(IReadOnlyList<string> patterns, string? name, string? location, string? entryId = null) =>
        new Request().FindMatch(patterns, name, location, entryId);

    internal static bool Matches(string pattern, string? name, string? location, string? entryId = null) =>
        !string.IsNullOrWhiteSpace(pattern) && new Template(pattern).Matches(name, location, entryId);

    internal static bool MatchesException(string exceptionPattern, string categoryPattern, string? name, string? location, string? entryId = null) =>
        new Request().MatchesException(exceptionPattern, categoryPattern, name, location, entryId);

    internal sealed class Request
    {
        private readonly Dictionary<string, Template> templates = new(StringComparer.Ordinal);

        private Template Prepare(string pattern)
        {
            if (!templates.TryGetValue(pattern, out var template))
                templates.Add(pattern, template = new Template(pattern));
            return template;
        }

        internal string? FindMatch(IReadOnlyList<string> patterns, string? name, string? location, string? entryId = null)
        {
            for (int i = 0; i < patterns.Count; i++)
            {
                string pattern = patterns[i];
                if (!string.IsNullOrWhiteSpace(pattern) && Prepare(pattern).Matches(name, location, entryId))
                    return pattern;
            }
            return null;
        }

        internal bool MatchesException(string exceptionPattern, string categoryPattern, string? name, string? location, string? entryId = null)
        {
            var exception = Prepare(exceptionPattern);
            return string.Equals(exception.Text, Prepare(categoryPattern).Text, StringComparison.OrdinalIgnoreCase)
                || exception.Matches(name, location, entryId);
        }
    }

    private sealed class Template
    {
        internal string Text { get; }
        private readonly bool glob;
        private readonly Regex regex;

        internal Template(string pattern)
        {
            Text = NormalizeMicro(pattern.Trim());
            glob = Text.IndexOfAny(['*', '?']) >= 0;
            regex = new Regex(glob ? GlobExpression(Text) : Regex.Escape(Text), Options);
        }

        internal bool Matches(string? name, string? location, string? entryId) =>
            Text.Length > 0 && (MatchesField(name) || MatchesField(location) || (glob && MatchesField(entryId)));

        private bool MatchesField(string? value)
        {
            if (string.IsNullOrEmpty(value)) return false;
            value = NormalizeMicro(value);
            if (glob) return regex.IsMatch(value);

            // NonBacktracking excludes lookarounds. Resume one character later to include overlapping hits.
            int start = 0;
            while (start < value.Length)
            {
                var matches = regex.EnumerateMatches(value.AsSpan(), start);
                if (!matches.MoveNext()) break;
                int index = matches.Current.Index;
                int end = index + matches.Current.Length;
                if ((index == 0 || !IsWordChar(value[index - 1])) && (end == value.Length || !IsWordChar(value[end])))
                    return true;
                start = index + 1;
            }
            return false;
        }

        // Invariant ignore-case [A-Za-z0-9] also includes the Kelvin sign.
        private static bool IsWordChar(char c) => char.IsAsciiLetterOrDigit(c) || c == '\u212A';
    }

    private static string GlobExpression(string glob)
    {
        var sb = new StringBuilder(glob.Length * 2 + 4);
        sb.Append('^');
        for (int i = 0; i < glob.Length; i++)
        {
            switch (glob[i])
            {
                case '*':
                    if (i == 0 || glob[i - 1] != '*') sb.Append(".*");
                    break;
                case '?':
                    sb.Append('.');
                    break;
                default:
                    sb.Append(Regex.Escape(glob[i].ToString()));
                    break;
            }
        }
        return sb.Append('$').ToString();
    }
}
