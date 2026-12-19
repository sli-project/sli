using System.Xml.Linq;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

/// <summary>
/// A compact Event Log prefilter from the collection table, with cursor and time bounds.
/// Exact identity and replication-right checks run before an event enters a packet.
/// </summary>
public static class EventQueries
{
    private const int DirectComparisonLimit = 20;
    private const int SelectComparisonBudget = 16;
    private sealed record Clause(string Text, int Comparisons = 1);

    /// <summary>Use exact IDs for optional DC logs and a compact prefilter for Security and DFS Replication.</summary>
    public static string? CatalogFilter(string channel, ChannelProgress progress, EventCatalog catalog,
        IReadOnlySet<int>? firewallSecurity = null)
    {
        var clauses = CatalogClauses(channel, catalog, firewallSecurity);
        return clauses is null ? null : WithAnchor(clauses, progress);
    }

    private static Clause[]? CatalogClauses(string channel, EventCatalog catalog, IReadOnlySet<int>? firewallSecurity)
    {
        if (DcCursor.Optional(channel)) return catalog.EventIds(channel).Select(id => new Clause($"EventID={id}")).ToArray();
        if (channel is not ("Security" or DcCursor.DfsReplication)) return null;
        var groups = new List<List<int>>();
        foreach (var id in catalog.EventIds(channel).Where(id => channel != "Security" || id != 5156 && !DcFirewallAudit.SecurityIds.Contains(id)))
        {
            // Keep 4662 separate so its neighbouring file-access events never widen the DC query.
            // Keep share administration separate from high-volume 5140/5145 access events.
            // An ordinary range must not span an opt-in Firewall event.
            if (groups.Count > 0 && id - groups[^1][^1] <= 16 && id != 4662 && groups[^1][^1] != 4662
                && (id < 5142 || groups[^1][^1] >= 5142) && (id <= 5144 || groups[^1][^1] > 5144)
                && (channel != "Security" || !DcFirewallAudit.SecurityIds.Append(5156).Any(optional => optional > groups[^1][^1] && optional < id)))
                groups[^1].Add(id);
            else groups.Add([id]);
        }
        var terms = groups.Select(group => group.Count == 1
            ? new Clause($"EventID={group[0]}")
            : new Clause($"(EventID >= {group[0]} and EventID <= {group[^1]})", 2)).ToList();
        if (channel == "Security" && firewallSecurity is not null)
            terms.AddRange(DcFirewallAudit.SecurityIds.Where(firewallSecurity.Contains).Select(id => new Clause($"EventID={id}")));
        return terms.ToArray();
    }

    public static string Build(string channel, ChannelProgress progress, EventCatalog catalog, IReadOnlySet<int>? firewallSecurity = null) =>
        Build(progress, CatalogFilter(channel, progress, catalog, firewallSecurity));

    public static string BuildWindows(string channel, ChannelProgress progress, EventCatalog catalog, IReadOnlySet<int>? firewallSecurity = null) =>
        BuildWindows(channel, progress, CatalogClauses(channel, catalog, firewallSecurity),
            channel == "Security" && firewallSecurity?.Contains(5156) == true);

    public static string BuildWorkstation(string channel, ChannelProgress progress, WorkstationPolicy policy)
    {
        int index = Array.IndexOf(policy.RotationChannels, channel);
        if (index < 0) throw new AgentException("agent_workstations_channel_invalid");
        var ids = WorkstationPolicy.FamilyEvents.SelectMany(family => family.Value
            .Where(id => WorkstationPolicy.ChannelEvents[index].Contains(id) && policy.EventEnabled(id, family.Key)));
        if (index == 0)
            ids = ids.Concat(WorkstationFolderAudit.EventIds.Where(policy.FolderAuditEventEnabled));
        var terms = ids.Distinct().Select(id => new Clause($"EventID={id}")).ToArray();
        return BuildWindows(channel, progress, terms);
    }

    private static string BuildWindows(string channel, ChannelProgress progress, Clause[]? clauses, bool adws = false)
    {
        if (clauses is null) return Build(progress, null);
        long? anchor = Anchor(progress);
        var bounds = Bounds(progress);
        int comparisons = clauses.Sum(clause => clause.Comparisons) + bounds.Count + (anchor is null ? 0 : 1);
        if (!adws && comparisons <= DirectComparisonLimit) return Build(progress, WithAnchor(clauses, progress));

        // One native query on one channel. Each selector covers a disjoint
        // set of event IDs, with a separate selector for the seek record.
        var query = new XElement("Query", new XAttribute("Id", 0), new XAttribute("Path", channel));
        void AddSelect(string filter, IEnumerable<string> conditions) =>
            query.Add(new XElement("Select", new XAttribute("Path", channel), Selector(filter, conditions)));
        if (anchor is { } saved) AddSelect($"EventRecordID={saved}", bounds);
        var dataBounds = new List<string>(bounds);
        if (anchor is { } existing) dataBounds.Add($"EventRecordID != {existing}");
        if (adws)
        {
            var system = Selector("EventID=5156", dataBounds);
            query.Add(new XElement("Select", new XAttribute("Path", channel), system[..^1] +
                " and EventData[Data[@Name='Direction']='%%14592' and Data[@Name='Protocol']=6 and Data[@Name='DestPort']=9389]]"));
        }
        var terms = new List<string>();
        int used = dataBounds.Count;
        foreach (var clause in clauses)
        {
            if (used + clause.Comparisons > SelectComparisonBudget)
            {
                AddSelect(string.Join(" or ", terms), dataBounds);
                terms.Clear();
                used = dataBounds.Count;
            }
            terms.Add(clause.Text);
            used += clause.Comparisons;
        }
        if (terms.Count != 0) AddSelect(string.Join(" or ", terms), dataBounds);
        return new XElement("QueryList", query).ToString(SaveOptions.DisableFormatting);
    }

    private static long? Anchor(ChannelProgress progress) => progress.Bookmark.Length > 0 ? progress.RecordId : null;

    private static string WithAnchor(Clause[] clauses, ChannelProgress progress)
    {
        var terms = clauses.Select(clause => clause.Text).ToList();
        // The saved record may no longer pass the current event filter.
        if (Anchor(progress) is { } anchor) terms.Add($"EventRecordID={anchor}");
        return terms.Count > 0 ? string.Join(" or ", terms) : "EventRecordID=0";
    }

    private static List<string> Bounds(ChannelProgress progress)
    {
        bool hasBookmark = progress.Bookmark.Length > 0;
        var bounds = new List<string>();
        if (!hasBookmark && progress.RecordId is { } after) bounds.Add($"EventRecordID > {after}");
        if (!hasBookmark && progress.SinceUtc is not null) bounds.Add($"TimeCreated[@SystemTime >= '{UtcText(progress.SinceUtc)}']");
        if (progress.BeforeUtc is not null) bounds.Add($"TimeCreated[@SystemTime < '{UtcText(progress.BeforeUtc)}']");
        return bounds;
    }

    private static string Selector(string? filter, IEnumerable<string> bounds)
    {
        string[] conditions = filter is null ? bounds.ToArray() : [$"({filter})", .. bounds];
        return conditions.Length == 0 ? "*" : "*[System[" + string.Join(" and ", conditions) + "]]";
    }

    private static string Build(ChannelProgress progress, string? filter) => Selector(filter, Bounds(progress));

    private static string UtcText(string text)
    {
        if (!Iso8601.TryParseUtc(text, out var value)) throw new AgentException("agent_ad_dc_cursor_invalid");
        return Iso8601.Format(value).Replace("+00:00", "Z", StringComparison.Ordinal);
    }
}
