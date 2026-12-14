using System.Xml.Linq;
using Sli.Agent.Core;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class DcFirewallAuditTests
{
    [Fact]
    public void Security_query_avoids_block_observations_unless_explicitly_selected()
    {
        var catalog = EventCatalog.Load();
        var cursor = ChannelProgress.Start("synthetic");
        var baseline = EventQueries.Build("Security", cursor, catalog);
        Assert.DoesNotContain("5157", baseline);
        Assert.DoesNotContain("4954", baseline);
        var policy = EventQueries.Build("Security", cursor, catalog, new HashSet<int>(DcFirewallAudit.PolicyIds));
        Assert.Contains("EventID=4954", policy);
        Assert.DoesNotContain("5157", policy);
        var blocks = EventQueries.Build("Security", cursor, catalog, new HashSet<int>(DcFirewallAudit.BlockIds));
        Assert.Contains("EventID=5157", blocks);
        Assert.DoesNotContain("EventID=5156", blocks);
        Assert.DoesNotContain("4954", blocks);
    }

    [Theory]
    [InlineData("Security", DcFirewallAudit.SecurityProvider, "0", "6", true)]
    [InlineData("Security", DcFirewallAudit.SecurityProvider, "2", "6", false)]
    [InlineData("Security", DcFirewallAudit.SecurityProvider, "1", "6\u0000", false)]
    [InlineData("System", DcFirewallAudit.SecurityProvider, "0", "6", false)]
    [InlineData("Security", DcFirewallAudit.OperationalProvider, "0", "6", false)]
    public void Only_known_templates_and_typed_firewall_fields_survive(string channel, string provider, string version, string protocol, bool retained)
    {
        XNamespace ns = EventXml.Namespace;
        var eventXml = new XElement(ns + "Event", new XElement(ns + "System",
            new XElement(ns + "Provider", new XAttribute("Name", provider)),
            new XElement(ns + "EventID", 5157), new XElement(ns + "Version", version),
            new XElement(ns + "TimeCreated", new XAttribute("SystemTime", "2026-12-12T12:00:00Z")),
            new XElement(ns + "EventRecordID", 1), new XElement(ns + "Channel", channel)),
            new XElement(ns + "EventData", new XElement(ns + "Data", new XAttribute("Name", "Protocol"), protocol),
                new XElement(ns + "Data", new XAttribute("Name", "Destination"), "198.51.100.87")));
        string? projected = DcFirewallAudit.Minimize(eventXml);
        if (channel == "Security" && provider == DcFirewallAudit.SecurityProvider)
        {
            Assert.NotNull(projected);
            Assert.DoesNotContain("198.51.100.87", projected);
            Assert.Equal(retained, projected.Contains("Protocol", StringComparison.Ordinal));
            Assert.Equal(projected, DcFirewallAudit.Minimize(EventXml.ParseBounded(projected)));
        }
        else Assert.Null(projected);
    }
}
