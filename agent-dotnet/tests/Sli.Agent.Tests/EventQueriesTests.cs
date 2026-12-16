using System.Diagnostics.Eventing.Reader;
using System.Text.RegularExpressions;
using System.Text.Json.Nodes;
using System.Xml;
using System.Xml.Linq;
using Sli.Agent.Core;
using Sli.Agent.Tests.Support;
using Xunit;

namespace Sli.Agent.Tests;

/// <summary>Selection must preserve collection and resume bounds as the table changes.</summary>
public class EventQueriesTests
{
    private static readonly EventCatalog Catalog = EventCatalog.Load();

    [Theory]
    [InlineData(null, false)]
    [InlineData(10L, false)]
    [InlineData(10L, true)]
    public void QueryHonorsResumeBounds(long? after, bool bookmark)
    {
        var progress = new ChannelProgress(after, bookmark ? "<BookmarkList/>" : "", "g");
        foreach (var record in new[] { 9, 10, 11 })
        {
            var doc = new XmlDocument();
            doc.LoadXml($"<Event><System><EventID>4624</EventID><EventRecordID>{record}</EventRecordID></System></Event>");
            var selected = doc.SelectNodes(EventQueries.Build("Security", progress, Catalog))!.Count > 0;
            Assert.Equal(bookmark || after is null || record > after, selected);
        }
    }

    [Fact]
    public void WindowsTimePredicatesRespectFirstReadAndHistoryBounds()
    {
        var progress = new ChannelProgress(10, "", "g", "2026-10-07T11:00:00+00:00", "2026-10-07T13:00:00+00:00");
        var query = EventQueries.Build("Security", progress, Catalog);
        Assert.Contains("TimeCreated[@SystemTime >= '2026-10-07T11:00:00Z']", query);
        Assert.Contains("TimeCreated[@SystemTime < '2026-10-07T13:00:00Z']", query);
        query = EventQueries.Build("Security", progress with { Bookmark = "<BookmarkList/>" }, Catalog);
        Assert.DoesNotContain("2026-10-07T11:00:00Z", query);
        Assert.Contains("TimeCreated[@SystemTime < '2026-10-07T13:00:00Z']", query);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public void SecurityFilterCoversEveryCatalogEventAndNoFileAuditNoise(bool firewallPolicy, bool rejectedConnections)
    {
        // Catalog membership alone must never turn on Firewall collection.
        int[] policy = [4954, 4957, 4958, 5027, 5028];
        int[] blocks = [5157];
        int[] optional = [5156, .. policy, .. blocks];
        var selected = new HashSet<int>(firewallPolicy ? policy : []);
        if (rejectedConnections) selected.UnionWith(blocks);
        Assert.All(optional, id => Assert.Contains(id, Catalog.EventIds("Security")));
        var filter = EventQueries.CatalogFilter("Security", ChannelProgress.Start("g"), Catalog,
            selected.Count == 0 ? null : selected)!;
        Assert.All(Catalog.EventIds("Security"), id =>
            Assert.Equal(!optional.Contains(id) || selected.Contains(id), Covers(filter, id)));
        Assert.All(new[] { 4656, 4658, 4659, 4660, 4663, 4664, 4670, 5145 }, id => Assert.False(Covers(filter, id), id.ToString()));
    }

    private static bool Covers(string filter, int id)
    {
        foreach (System.Text.RegularExpressions.Match single in System.Text.RegularExpressions.Regex.Matches(filter, @"EventID=(\d+)"))
            if (int.Parse(single.Groups[1].Value) == id) return true;
        foreach (System.Text.RegularExpressions.Match range in System.Text.RegularExpressions.Regex.Matches(filter, @"EventID >= (\d+) and EventID <= (\d+)"))
            if (int.Parse(range.Groups[1].Value) <= id && id <= int.Parse(range.Groups[2].Value)) return true;
        return false;
    }

    [Fact]
    public void AnchorStaysQueryableWhileABookmarkExists()
    {
        var withBookmark = new ChannelProgress(500, "<BookmarkList/>", "g");
        Assert.Contains("EventRecordID=500", EventQueries.CatalogFilter("Security", withBookmark, Catalog));
        Assert.DoesNotContain("EventRecordID=", EventQueries.CatalogFilter("Security", ChannelProgress.Start("g"), Catalog));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public void Native_security_queries_split_comparisons_and_select_each_matching_record_once(bool policy, bool blocks)
    {
        var chosen = new HashSet<int>(policy ? DcFirewallAudit.PolicyIds : []);
        if (blocks) chosen.UnionWith(DcFirewallAudit.BlockIds);
        var bookmark = new ChannelProgress(20, "<BookmarkList/>", "g");
        var resume = bookmark with { Bookmark = string.Empty };
        var selected = Selectors(bookmark, chosen);
        var recovered = Selectors(resume, chosen);
        var baseline = Selectors(ChannelProgress.Start("g"), chosen);
        var sampleIds = Catalog.EventIds("Security").Concat([4656, 4663, 5156]).Distinct();
        foreach (int id in sampleIds)
        {
            bool expected = id != 5156 && !DcFirewallAudit.SecurityIds.Contains(id) && Catalog.EventIds("Security").Contains(id)
                || chosen.Contains(id);
            Assert.Equal(expected ? 1 : 0, Matches(baseline, id, 19));
            Assert.Equal(1, Matches(selected, id, 20));
            Assert.Equal(expected ? 1 : 0, Matches(selected, id, 21));
            Assert.Equal(0, Matches(recovered, id, 20));
            Assert.Equal(expected ? 1 : 0, Matches(recovered, id, 21));
        }
    }

    [Fact]
    public void Native_query_preserves_first_read_and_history_bounds_in_each_selector()
    {
        const string since = "2026-10-07T11:00:00";
        const string before = "2026-10-07T13:00:00";
        var first = new ChannelProgress(20, "", "g", since + "+00:00", before + "+00:00");
        var all = DcFirewallAudit.SecurityIds.ToHashSet();
        var direct = Selectors(first, all);
        Assert.All(direct, selector =>
        {
            Assert.Contains("EventRecordID > 20", selector.Value);
            Assert.Contains($"@SystemTime >= '{since}Z'", selector.Value);
            Assert.Contains($"@SystemTime < '{before}Z'", selector.Value);
        });
        var bookmark = Selectors(first with { Bookmark = "<BookmarkList/>" }, all);
        Assert.All(bookmark, selector =>
        {
            Assert.DoesNotContain("EventRecordID > 20", selector.Value);
            Assert.DoesNotContain(since, selector.Value);
            Assert.Contains($"@SystemTime < '{before}Z'", selector.Value);
        });
        var recovered = Selectors(first with { SinceUtc = null }, all);
        Assert.All(recovered, selector =>
        {
            Assert.Contains("EventRecordID > 20", selector.Value);
            Assert.DoesNotContain(since, selector.Value);
            Assert.Contains($"@SystemTime < '{before}Z'", selector.Value);
        });
    }

    [Fact]
    public void Workstation_security_explicit_events_use_the_same_native_budget_and_legacy_keeps_its_filter()
    {
        var cursor = new ChannelProgress(31, "<BookmarkList/>", "g");
        var legacy = WorkstationPolicy.Parse(new JsonObject());
        string direct = EventQueries.BuildWorkstation("Security", cursor, legacy);
        Assert.StartsWith("*[System[", direct);
        Assert.DoesNotContain("EventID=4826", direct);
        Assert.DoesNotContain("EventID=4778", direct);
        int[] ids = [1102, 4624, 4625, 4634, 4647, 4688, 4697, 4698, 4699, 4700, 4701, 4702, 4719, 4732, 4733, 6416,
            4826, 5038, 6423, 6424, 4778, 4779];
        var explicitPolicy = WorkstationPolicy.Parse(new JsonObject
        {
            ["allow_event_ids"] = new JsonArray(ids.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray()),
        });
        var selectors = XElement.Parse(EventQueries.BuildWorkstation("Security", cursor, explicitPolicy)).Descendants("Select").ToArray();
        Assert.True(selectors.Length >= 2);
        Assert.All(ids, id => Assert.Equal(1, Matches(selectors, id, 32)));
        Assert.Equal(1, Matches(selectors, 4826, 31));
        Assert.Equal(1, Matches(selectors, 4663, 31));
        Assert.Equal(0, Matches(selectors, 4663, 32));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Native_Windows_query_opens_with_an_impossible_record_id_without_reading_events(bool bookmark)
    {
        if (!OperatingSystem.IsWindows()) return;
        var progress = new ChannelProgress(20, bookmark ? "<BookmarkList/>" : "", "g",
            "2026-10-07T11:00:00+00:00", "2026-10-07T13:00:00+00:00");
        var query = XElement.Parse(EventQueries.BuildWindows("Security", progress, Catalog, DcFirewallAudit.SecurityIds.ToHashSet()));
        query.Element("Query")!.SetAttributeValue("Path", "Application");
        var selectors = query.Descendants("Select").ToArray();
        if (bookmark)
        {
            Assert.Contains("EventRecordID=20", selectors[0].Value);
            Assert.All(selectors.Skip(1), selector => Assert.Contains("EventRecordID != 20", selector.Value));
        }
        foreach (var selector in selectors)
        {
            selector.SetAttributeValue("Path", "Application");
            string xpath = selector.Value;
            Assert.EndsWith("]]", xpath);
            selector.Value = xpath[..^2] + " and EventRecordID=0]]";
        }
        // EventLogReader opens EvtQuery here. The test never calls ReadEvent.
        using var reader = new EventLogReader(new EventLogQuery("Application", PathType.LogName, query.ToString()));
    }

    private static XElement[] Selectors(ChannelProgress progress, IReadOnlySet<int> firewall)
    {
        static int Comparisons(string xpath) =>
            Regex.Count(xpath, @"(?:EventID|EventRecordID|@SystemTime)\s*[!<>=]");

        var query = EventQueries.BuildWindows("Security", progress, Catalog, firewall);
        // A direct XPath is a single selector with its own native comparison limit.
        if (query.StartsWith("*[System[", StringComparison.Ordinal))
        {
            Assert.InRange(Comparisons(query), 1, 20);
            return [new XElement("Select", query)];
        }

        var xml = XElement.Parse(query);
        Assert.Equal("QueryList", xml.Name.LocalName);
        var channel = Assert.Single(xml.Elements("Query"));
        Assert.Equal("Security", channel.Attribute("Path")?.Value);
        var selectors = channel.Elements("Select").ToArray();
        Assert.True(selectors.Length >= 2);
        Assert.All(selectors, selector =>
        {
            Assert.Equal("Security", selector.Attribute("Path")?.Value);
            Assert.InRange(Comparisons(selector.Value), 1, 16);
        });
        return selectors;
    }

    private static int Matches(XElement[] selectors, int id, int record)
    {
        var doc = new XmlDocument();
        doc.LoadXml($"<Event><System><EventID>{id}</EventID><EventRecordID>{record}</EventRecordID></System></Event>");
        return selectors.Count(selector => doc.SelectNodes(selector.Value)!.Count != 0);
    }

    [Fact]
    public void OtherChannelsAreReadUnfiltered()
    {
        Assert.Null(EventQueries.CatalogFilter("System", ChannelProgress.Start("g"), Catalog));
        Assert.Equal("*", EventQueries.Build("Directory Service", ChannelProgress.Start("g"), Catalog));
    }

    [Fact]
    public void CatalogMatchesProviderCaseInsensitively()
    {
        Assert.True(Catalog.Contains("Security", "Microsoft-Windows-Security-Auditing", 4624));
        Assert.True(Catalog.Contains("Security", "MICROSOFT-WINDOWS-SECURITY-AUDITING", 4624));
        Assert.False(Catalog.Contains("Security", "Microsoft-Windows-Security-Auditing", 4656));
        Assert.False(Catalog.Contains("Security", null, 4624));
        Assert.False(Catalog.Contains("Security", "Microsoft-Windows-Security-Auditing", null));
        Assert.False(Catalog.Contains("Security", "Microsoft-Windows-Security-Auditing", long.MaxValue));
        Assert.Contains(1102, Catalog.KnownEventIds);
        Assert.Contains("Microsoft-Windows-PowerShell/Operational", Catalog.Channels);
        Assert.True(Catalog.Contains("Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-PowerShell", 4104));
    }
}
