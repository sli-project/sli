using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

/// <summary>
/// A compact Event Log prefilter from the collection table, with cursor and time bounds.
/// Exact identity and replication-right checks run before an event enters a packet.
/// </summary>
public static class EventQueries
{
    /// <summary>Use exact IDs for optional DC logs and a compact prefilter for Security and DFS Replication.</summary>
    public static string? CatalogFilter(string channel, ChannelProgress progress, EventCatalog catalog,
        IReadOnlySet<int>? firewallSecurity = null)
    {
        if (DcCursor.Optional(channel))
        {
            var allowed = catalog.EventIds(channel).Select(id => $"EventID={id}").ToList();
            if (progress.Bookmark.Length > 0 && progress.RecordId is { } saved) allowed.Add($"EventRecordID={saved}");
            return string.Join(" or ", allowed);
        }
        if (channel is not ("Security" or DcCursor.DfsReplication)) return null;
        var groups = new List<List<int>>();
        foreach (var id in catalog.EventIds(channel).Where(id => channel != "Security" || !DcFirewallAudit.SecurityIds.Contains(id)))
        {
            // Keep 4662 separate so its neighbouring file-access events never widen the DC query.
            if (groups.Count > 0 && id - groups[^1][^1] <= 16 && id != 4662 && groups[^1][^1] != 4662) groups[^1].Add(id);
            else groups.Add([id]);
        }
        var terms = groups.Select(group => group.Count == 1
            ? $"EventID={group[0]}"
            : $"(EventID >= {group[0]} and EventID <= {group[^1]})").ToList();
        if (channel == "Security" && firewallSecurity is not null)
            terms.AddRange(DcFirewallAudit.SecurityIds.Where(firewallSecurity.Contains).Select(id => $"EventID={id}"));
        // A pre-upgrade bookmark may point at a filtered-out event: keep that anchor queryable.
        if (progress.Bookmark.Length > 0 && progress.RecordId is { } anchor) terms.Add($"EventRecordID={anchor}");
        return string.Join(" or ", terms);
    }

    public static string Build(string channel, ChannelProgress progress, EventCatalog catalog, IReadOnlySet<int>? firewallSecurity = null) =>
        Build(progress, CatalogFilter(channel, progress, catalog, firewallSecurity));

    public static string BuildWorkstation(string channel, ChannelProgress progress, WorkstationPolicy policy)
    {
        int index = Array.IndexOf(WorkstationPolicy.Channels, channel);
        if (index < 0) throw new AgentException("agent_workstations_channel_invalid");
        var terms = WorkstationPolicy.FamilyEvents.SelectMany(family => family.Value
            .Where(id => WorkstationPolicy.ChannelEvents[index].Contains(id) && policy.EventEnabled(id, family.Key)))
            .Select(id => $"EventID={id}").ToList();
        if (progress.Bookmark.Length > 0 && progress.RecordId is { } anchor) terms.Add($"EventRecordID={anchor}");
        return Build(progress, terms.Count > 0 ? string.Join(" or ", terms) : "EventRecordID=0");
    }

    private static string Build(ChannelProgress progress, string? filter)
    {
        var hasBookmark = progress.Bookmark.Length > 0;
        var after = progress.RecordId;
        var selector = hasBookmark || after is null ? "*" : $"*[System[EventRecordID > {after}]]";
        if (filter is not null)
        {
            var bound = hasBookmark || after is null ? string.Empty : $" and EventRecordID > {after}";
            selector = $"*[System[({filter}){bound}]]";
        }
        var bounds = new List<string>();
        if (progress.SinceUtc is not null && !hasBookmark) bounds.Add($"TimeCreated[@SystemTime >= '{UtcText(progress.SinceUtc)}']");
        if (progress.BeforeUtc is not null) bounds.Add($"TimeCreated[@SystemTime < '{UtcText(progress.BeforeUtc)}']");
        if (bounds.Count == 0) return selector;
        if (after is not null && !hasBookmark) bounds.Add($"EventRecordID > {after}");
        if (filter is not null) bounds.Add($"({filter})");
        return "*[System[" + string.Join(" and ", bounds) + "]]";
    }

    private static string UtcText(string text)
    {
        if (!Iso8601.TryParseUtc(text, out var value)) throw new AgentException("agent_ad_dc_cursor_invalid");
        return Iso8601.Format(value).Replace("+00:00", "Z", StringComparison.Ordinal);
    }
}
