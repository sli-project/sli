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

    [Fact]
    public void Adws_is_opt_in_and_only_inbound_tcp_to_local_9389_survives_before_buffering()
    {
        var catalog = EventCatalog.Load();
        var cursor = ChannelProgress.Start("synthetic");
        Assert.DoesNotContain(5156, DcAuditPlan.EventIds(DcAuditPlan.CoreGroups));
        Assert.DoesNotContain("5156", EventQueries.BuildWindows("Security", cursor, catalog));
        var query = EventQueries.BuildWindows("Security", cursor, catalog, new HashSet<int> { 5156 });
        Assert.Contains("5156", query);
        Assert.Contains("9389", query);
        Assert.Equal(1, Assert.Single(DcAuditPlan.Requirements([DcAuditPlan.Adws])).Mask);
        Assert.Throws<AgentException>(() => CollectionControl.Parse(System.Text.Json.Nodes.JsonNode.Parse(
            """{"manage_windows_audit":true,"dc_audit_groups":["adws_connections"]}""")));
        var row = XElement.Parse($"""
            <Event xmlns="{EventXml.Namespace}"><System><Provider Name="{DcFirewallAudit.SecurityProvider}"/>
            <EventID>5156</EventID><TimeCreated SystemTime="2026-12-12T12:00:00Z"/><EventRecordID>7</EventRecordID>
            <Channel>Security</Channel></System><EventData>
            <Data Name="Direction">%%14592</Data><Data Name="Protocol">6</Data><Data Name="DestPort">9389</Data>
            <Data Name="SourceAddress">::ffff:192.0.2.14</Data><Data Name="SourcePort">49876</Data>
            <Data Name="Application">Microsoft.ActiveDirectory.WebServices.exe</Data><Data Name="RemoteUserID">private</Data>
            </EventData></Event>
            """);
        var data = row.Descendants(XName.Get("Data", EventXml.Namespace)).ToArray();
        int retained = 0;
        for (int i = 0; i < 100_000; i++)
        {
            data[0].Value = i % 2 == 0 ? "%%14592" : "%%14593";
            data[1].Value = i % 4 < 2 ? "6" : "17";
            data[2].Value = i % 100 < 4 ? "9389" : "389";
            if (DcFirewallAudit.Minimize(row) is not { } reduced) continue;
            Assert.Equal(0, i % 100);
            Assert.DoesNotContain("private", reduced);
            Assert.Contains("192.0.2.14", reduced);
            Assert.Contains("49876", reduced);
            Assert.Contains("Microsoft.ActiveDirectory.WebServices.exe", reduced);
            Assert.Equal(reduced, DcFirewallAudit.Minimize(EventXml.ParseBounded(reduced)));
            retained++;
        }
        Assert.Equal(1000, retained);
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
