using System.Globalization;

namespace Sli.Server.Domains;

public sealed class HomeQueryException(string code, int status = 400) : Exception(code)
{
    public int Status { get; } = status;
}

public sealed record HomeWindow(DateTimeOffset From, DateTimeOffset To)
{
    public static string Iso(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'", CultureInfo.InvariantCulture);
    public object Json() => new { from_utc = Iso(From), to_utc = Iso(To) };
}

public sealed record HomeSummaryQuery(string Contract, long? Domain, string TimeZone, string Preset,
    DateTimeOffset Now, HomeWindow? Period, HomeWindow Current, HomeWindow Previous, bool WindowComplete)
{
    internal bool OpenQueue => Contract == "v5";
    internal bool PeriodSummary => Contract is "v4" or "v5";
    internal string QueueFilter { get; init; } = "all";
    internal int QueuePage { get; init; } = 1;
    internal int QueueLimit { get; init; } = 25;
    internal string? Section { get; init; }
    internal bool FoldTrend { get; init; } = true;
    public string Language { get; init; } = "";
    public static string Iso(DateTimeOffset value)
    {
        value = value.ToUniversalTime();
        var micros = value.Ticks % TimeSpan.TicksPerSecond / 10;
        return value.ToString("yyyy-MM-dd'T'HH:mm:ss", CultureInfo.InvariantCulture)
            + (micros == 0 ? "" : "." + micros.ToString("D6", CultureInfo.InvariantCulture)) + "+00:00";
    }
    public object Context(long[] domains) => new
    {
        scope = Domain.HasValue ? "domain" : "accessible", domain_id = Domain, domain_ids = domains,
        time_zone = TimeZone,
        period = Period is null ? (object)new { preset = Preset, kind = "snapshot", as_of_utc = Iso(Now) }
            : new { preset = Preset, kind = "observations", from_utc = HomeWindow.Iso(Period.From), to_utc = HomeWindow.Iso(Period.To) }
    };

    public static HomeSummaryQuery Parse(IQueryCollection query, DateTimeOffset now)
    {
        if (query.TryGetValue("domain_id", out var selection) && (selection.Count != 1 || string.IsNullOrEmpty(selection[0])))
            throw new HomeQueryException("domain_scope_invalid");
        // Python's parse_qs drops blank values before the home handler sees them.
        query = new QueryCollection(query.Select(p => KeyValuePair.Create(p.Key,
            new Microsoft.Extensions.Primitives.StringValues(p.Value.Where(v => !string.IsNullOrEmpty(v)).ToArray())))
            .Where(p => p.Value.Count > 0).ToDictionary(p => p.Key, p => p.Value, StringComparer.Ordinal));
        string[] allowed = ["contract", "scope", "domain", "domain_id", "period", "from", "to", "tz", "queue", "page", "limit", "section", "fold"];
        if (query.Keys.Except(allowed, StringComparer.Ordinal).Any()) throw new HomeQueryException("home_parameter_unknown");
        var selectedDomain = DomainQuery.ParseDomainId(query);
        if (query.Any(p => p.Value.Count != 1)) throw new HomeQueryException("home_parameter_invalid");
        string First(string key, string fallback = "") => query.TryGetValue(key, out var values) ? values[0] ?? "" : fallback;
        var contract = First("contract", "v1");
        if (contract is not ("v1" or "v2" or "v3" or "v4" or "v5")) throw new HomeQueryException("home_contract_invalid");
        if (contract != "v5" && new[] { "queue", "page", "limit", "section", "fold" }.Any(query.ContainsKey))
            throw new HomeQueryException("home_parameter_unknown");
        var filter = First("queue", "all");
        var section = First("section");
        bool weekly = section is "weekly-review" or "weekly-print";
        if (section is not ("" or "queue" or "context" or "trend" or "score" or "score-history") && !weekly || filter is not ("all" or "unassigned" or "in_work")
            || query.ContainsKey("fold") && (section != "trend" || First("fold") is not ("true" or "false"))
            || !int.TryParse(First("page", "1"), NumberStyles.None, CultureInfo.InvariantCulture, out int page) || page < 1
            || !int.TryParse(First("limit", "25"), NumberStyles.None, CultureInfo.InvariantCulture, out int limit)
            || limit is not (25 or 50 or 100 or 200))
            throw new HomeQueryException("home_parameter_invalid");
        bool periodSummary = contract is "v4" or "v5";
        long? domain = selectedDomain;
        var scope = First("scope", "accessible");
        var rawDomain = First("domain");
        if (query.ContainsKey("domain_id"))
        {
            if (query.ContainsKey("scope") || query.ContainsKey("domain")) throw new HomeQueryException("domain_scope_invalid");
            rawDomain = First("domain_id"); scope = "domain";
        }
        if (scope is not ("accessible" or "domain") || (scope == "domain") != (rawDomain.Length > 0))
            throw new HomeQueryException("home_scope_invalid");
        if (scope == "domain" && domain is null)
        {
            if (!long.TryParse(rawDomain, NumberStyles.Integer, CultureInfo.InvariantCulture, out var id) || id <= 0)
                throw new HomeQueryException(query.ContainsKey("domain_id") ? "domain_scope_invalid" : "home_scope_invalid");
            domain = id;
        }
        var zoneName = First("tz", "UTC");
        TimeZoneInfo zone;
        try { zone = TimeZoneInfo.FindSystemTimeZoneById(zoneName); }
        catch (Exception e) when (e is TimeZoneNotFoundException or InvalidTimeZoneException or ArgumentException)
        { throw new HomeQueryException("home_timezone_invalid"); }
        // ZoneInfo accepts IANA names, not Windows registry aliases.
        if (zoneName != "UTC" && !TimeZoneInfo.TryConvertIanaIdToWindowsId(zoneName, out _))
            throw new HomeQueryException("home_timezone_invalid");
        DateTimeOffset DayStart(DateTime date, int dayOffset = 0)
        {
            try
            {
                var local = date.AddDays(dayOffset);
                var midnightAsUtc = new DateTimeOffset(local, TimeSpan.Zero);
                var before = midnightAsUtc >= DateTimeOffset.MinValue.AddDays(1) ? midnightAsUtc.AddDays(-1) : DateTimeOffset.MinValue;
                var after = midnightAsUtc <= DateTimeOffset.MaxValue.AddDays(-1) ? midnightAsUtc.AddDays(1) : DateTimeOffset.MaxValue;

                // Probe the offsets on both sides. Wall-clock lookups can misclassify
                // midnight at the boundary between IANA adjustment rules.
                var first = midnightAsUtc - zone.GetUtcOffset(before);
                var last = midnightAsUtc - zone.GetUtcOffset(after);
                if (first > last) (first, last) = (last, first);
                DateTime LocalAt(DateTimeOffset instant) => TimeZoneInfo.ConvertTime(instant, zone).DateTime;
                if (LocalAt(first) == local) return first;
                if (LocalAt(last) == local) return last;

                // Midnight is in a forward gap. Find the transition between the two UTC candidates.
                // IANA transitions are second-aligned.
                while (last - first > TimeSpan.FromSeconds(1))
                {
                    var middle = first.AddSeconds((last - first).Ticks / (2 * TimeSpan.TicksPerSecond));
                    if (LocalAt(middle) < local) first = middle;
                    else last = middle;
                }
                return last;
            }
            catch (ArgumentException) { throw new HomeQueryException("report_period_invalid"); }
        }
        if (weekly && new[] { "period", "from", "to", "queue", "page", "limit" }.Any(query.ContainsKey))
            throw new HomeQueryException("home_parameter_invalid");
        var preset = First("period", weekly ? "7d" : periodSummary ? "24h" : "current");
        HomeWindow? period = null;
        var days = preset switch { "current" or "24h" => 1, "7d" => 7, "30d" => 30, "90d" => 90, _ => 0 };
        if (preset == "current")
        {
            if (query.ContainsKey("from") || query.ContainsKey("to")) throw new HomeQueryException("home_period_invalid");
        }
        else if (contract == "v5" && preset == "2h") period = new(now.AddHours(-2), now);
        else if (days > 0) period = new(now.AddDays(-days), now);
        else if (preset == "custom")
        {
            bool calendar = !First("from").Contains('T') && !First("to").Contains('T');
            DateTimeOffset Bound(string key)
            {
                var text = First(key);
                if (calendar && DateOnly.TryParseExact(text, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date))
                    return DayStart(date.ToDateTime(TimeOnly.MinValue), key == "to" ? 1 : 0);
                if (calendar || !(text.EndsWith('Z') || System.Text.RegularExpressions.Regex.IsMatch(text, @"[+-]\d\d:\d\d$"))
                    || !DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.None, out var value))
                    throw new HomeQueryException("report_period_invalid");
                return value.ToUniversalTime();
            }
            period = new(Bound("from"), Bound("to"));
            if (period.From >= period.To) throw new HomeQueryException("report_period_invalid");
            if (period.To - period.From > TimeSpan.FromDays(90)) throw new HomeQueryException("report_period_too_wide");
        }
        else throw new HomeQueryException("report_period_invalid");
        if (periodSummary && (period is null || period.From >= period.To || period.To > now
            || period.To - period.From > TimeSpan.FromDays(contract == "v5" ? 90 : 7)))
            throw new HomeQueryException("report_period_invalid");
        HomeWindow current, previous;
        if (days > 0)
        {
            var end = TimeZoneInfo.ConvertTime(now, zone).Date;
            current = new(DayStart(end, -days), DayStart(end));
            previous = new(DayStart(end, -2 * days), current.From);
        }
        else
        {
            current = period!;
            var duration = current.To - current.From;
            if (current.From - DateTimeOffset.MinValue < duration)
                throw new HomeQueryException("report_period_invalid");
            previous = new(current.From - duration, current.From);
        }
        return new(contract, domain, zoneName, preset, now, period, current, previous, current.To <= now)
        { QueueFilter = filter, QueuePage = page, QueueLimit = limit, Section = section.Length > 0 ? section : null,
            FoldTrend = First("fold") != "false" };
    }

    public Dictionary<string, object?> Filters(string key)
    {
        var filters = new Dictionary<string, object?> { ["tz"] = TimeZone };
        if (Domain.HasValue) filters["domain"] = Domain.Value;
        if (key == "security.problems" && Period is not null)
        { filters["time_from"] = HomeWindow.Iso(Period.From); filters["time_to"] = HomeWindow.Iso(Period.To); }
        return filters;
    }

    public static string Href(string key, IDictionary<string, object?>? filters = null) => "/app/report/" + key
        + (filters is null || filters.Count == 0 ? "" : "?" + string.Join("&", filters.Select(p =>
            Uri.EscapeDataString(p.Key) + "=" + Uri.EscapeDataString(Convert.ToString(p.Value, CultureInfo.InvariantCulture) ?? "").Replace("%20", "+", StringComparison.Ordinal))));
}
