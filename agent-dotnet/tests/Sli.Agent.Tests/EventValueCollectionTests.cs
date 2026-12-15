using System.Security;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Agent.Tests.Support;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class EventValueCollectionTests
{
    private const string DefenderChannel = "Microsoft-Windows-Windows Defender/Operational";
    private static readonly EventCatalog Catalog = EventCatalog.Load();
    private static JsonArray Table => JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "event_storage_meanings.json")))!["events"]!.AsArray();

    public static TheoryData<string, string, int, bool, string> Events()
    {
        var cases = new TheoryData<string, string, int, bool, string>();
        foreach (var row in Table)
        {
            string channel = row!["channel"]!.GetValue<string>();
            if (channel == DefenderChannel) continue;
            cases.Add(channel, row["provider"]!.GetValue<string>(), row["event_id"]!.GetValue<int>(),
                row["layer"]!.GetValue<string>() != "not_collected", row["replication_rights"]?[0]?.GetValue<string>() ?? "");
        }
        return cases;
    }

    public static TheoryData<string, int, bool> DefenderEvents()
    {
        var cases = new TheoryData<string, int, bool>();
        foreach (var row in Table)
        {
            if (row!["channel"]!.GetValue<string>() != DefenderChannel) continue;
            cases.Add(row["provider"]!.GetValue<string>(), row["event_id"]!.GetValue<int>(),
                row["layer"]!.GetValue<string>() != "not_collected");
        }
        return cases;
    }

    [Theory]
    [MemberData(nameof(Events))]
    public void CollectsOnlyTableEventsAndAdvancesCursor(string channel, string provider, int id, bool collect, string rights)
    {
        // Opt-in descriptors describe values after their event IDs are selected.
        var allow = DcAuditPlan.ExplicitEventIds.Contains(id) ? new JsonArray(id) : null;
        var sample = Collect(channel, provider, id, rights, allow: allow);
        Assert.Equal(collect ? 1 : 0, sample.Payload["records"]!.AsArray().Count);
        Assert.Equal(collect ? 0 : 1, sample.FilteredCount);
        Assert.Equal(1, DcCursor.Parse(sample.CursorAfter).Progress[channel].RecordId);
    }

    [Theory]
    [MemberData(nameof(DefenderEvents))]
    public void DefenderEventsUseWorkstationsAndAreUnavailableToAdDc(string provider, int id, bool collect)
    {
        var source = CreateSource(DefenderChannel, provider, id, "", "Properties");
        var module = new WorkstationsModule(Helpers.HostId, WorkstationPolicy.Parse(new()), source);
        var sample = module.Collect(null, Helpers.Now, DefenderChannel).Sample!;
        Assert.Equal(collect ? 1 : 0, sample.Payload["records"]!.AsArray().Count);
        Assert.Equal(collect ? 0 : 1, sample.FilteredCount);
        var progress = JsonNode.Parse(sample.CursorAfter.Token)!["channels"]![DefenderChannel]!;
        Assert.Equal(1L, progress["record_id"]!.GetValue<long>());
        Assert.Equal("fixture-bookmark", progress["bookmark"]!.GetValue<string>());

        var denied = Assert.Throws<AgentException>(() => Collect(DefenderChannel, provider, id));
        Assert.Equal("agent_ad_dc_channel_invalid", denied.Code);
    }

    [Theory]
    [InlineData("Security", "Microsoft-Windows-Security-Auditing", 65535)]
    [InlineData("Security", "OtherProvider", 4624)]
    [InlineData("System", "Microsoft-Windows-Security-Auditing", 4624)]
    public void RejectsUnknownIdentities(string channel, string provider, int id)
        => Assert.Empty(Collect(channel, provider, id).Payload["records"]!.AsArray());

    [Theory]
    [InlineData("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2")]
    [InlineData("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2")]
    [InlineData("89e95b76-444d-4c62-991a-0facbeda640c")]
    public void Sends4662WithAnyReplicationRight(string guid)
    {
        var sample = Collect("Security", "Microsoft-Windows-Security-Auditing", 4662, $"%%7688\n{{{guid.ToUpperInvariant()}}}");
        Assert.Single(sample.Payload["records"]!.AsArray());
        Assert.Equal(0, sample.FilteredCount);
    }

    [Theory]
    [InlineData("", "Properties")]
    [InlineData("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "Properties")]
    [InlineData("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "ObjectName")]
    [InlineData("01131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "Properties")]
    public void Drops4662WithoutAnExactReplicationRightInProperties(string value, string field)
    {
        var sample = Collect("Security", "Microsoft-Windows-Security-Auditing", 4662, value, field);
        Assert.Empty(sample.Payload["records"]!.AsArray());
        Assert.Equal(1, sample.FilteredCount);
        Assert.Equal(1, DcCursor.Parse(sample.CursorAfter).Progress["Security"].RecordId);
    }

    [Fact]
    public void Backup_key_4662_preserves_the_read_identity_and_drops_other_access()
    {
        var config = AdDcConfig.Parse(new JsonObject { ["source_name"] = "dc.example.test", ["connect_address"] = "localhost" }, Catalog);
        JsonArray CollectRead(string dn, string mask, string flags = "0x8020000000000000", HashSet<Guid>? keys = null)
        {
            var source = CreateSource("Security", DcDpapiAudit.Provider, 4662, dn, "ObjectName");
            var record = source.Script!["rows"]![0]!;
            record["xml"] = record["xml"]!.ToString().Replace("</System>", $"<Keywords>{flags}</Keywords></System>")
                .Replace("</EventData>", $"<Data Name='ObjectType'>secret</Data><Data Name='AccessMask'>{mask}</Data>"
                    + "<Data Name='SubjectUserName'>operator</Data><Data Name='SubjectLogonId'>0x123</Data></EventData>");
            var packet = new AdDcModule(Helpers.HostId, config, source, Catalog, keys).Collect(null, Helpers.Now, "Security")
                .Sample!.Payload;
            var records = packet["records"]!.AsArray();
            var reported = DcBackupKeyAudit.ReadInventory(packet["context"]!["ad_dc"]![DcBackupKeyAudit.Inventory]);
            if (keys is not null && records.Count > 0) Assert.Equal(dn, $"%{Assert.Single(reported!):B}");
            else Assert.Null(reported);
            return records;
        }
        const string key = "CN=BCKUPKEY_PREFERRED,CN=System,DC=example,DC=test";
        var xml = Assert.Single(CollectRead(key, "0x10"))!["payload"]!["xml"]!.ToString();
        foreach (var value in new[] { key, "secret", "0x10", "operator", "0x123" }) Assert.Contains(value, xml);
        Assert.Single(CollectRead(key, "0x100"));
        var id = Guid.NewGuid();
        Assert.Empty(CollectRead($"%{id:B}", "0x10", keys: []));
        Assert.Single(CollectRead($"%{id:B}", "0x10", keys: [id, Guid.NewGuid()]));
        Assert.Empty(CollectRead($"%{Guid.NewGuid():B}", "0x10", keys: [id]));
        Assert.Empty(CollectRead($"%{id:B}", "0x20", keys: [id]));
        Assert.Empty(CollectRead(key.Replace("BCKUPKEY_", "OTHER_"), "0x10"));
        Assert.Empty(CollectRead(key.Replace("CN=System", "OU=Other,CN=System"), "0x10"));
        Assert.Empty(CollectRead(key, "0x20"));
        Assert.Empty(CollectRead(key, "0x10", "0x8010000000000000"));
    }

    [Fact]
    public void Adws_connection_without_explicit_selection_is_filtered_and_advances_cursor()
    {
        var sample = Collect("Security", DcFirewallAudit.SecurityProvider, 5156);
        Assert.Empty(sample.Payload["records"]!.AsArray());
        Assert.Equal(1, sample.FilteredCount);
        Assert.Equal(1, DcCursor.Parse(sample.CursorAfter).Progress["Security"].RecordId);
    }

    [Fact]
    public void AnOldPolicyCannotEnableNotCollectedEvents()
        => Assert.Empty(Collect("Security", "Microsoft-Windows-Security-Auditing", 4772, allow: new JsonArray(4772)).Payload["records"]!.AsArray());

    [Fact]
    public void Reserved_4773_is_filtered_even_from_an_old_explicit_policy()
    {
        var sample = Collect("Security", "Microsoft-Windows-Security-Auditing", 4773, allow: new JsonArray(4773));
        Assert.Empty(sample.Payload["records"]!.AsArray());
        Assert.Equal(1, sample.FilteredCount);
        Assert.Equal(1, DcCursor.Parse(sample.CursorAfter).Progress["Security"].RecordId);
    }

    [Theory]
    [InlineData(4103)]
    [InlineData(4104)]
    public void CollectsPowerShellTextFromTheSharedTable(int id)
    {
        var sample = Collect("Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-PowerShell", id,
            "<synthetic> ' ; --", id == 4104 ? "ScriptBlockText" : "Payload");
        Assert.Single(sample.Payload["records"]!.AsArray());
        Assert.Equal(0, sample.FilteredCount);
    }

    [Fact]
    public void PolicyMayNarrowTheTable()
        => Assert.Empty(Collect("Security", "Microsoft-Windows-Security-Auditing", 4624, allow: new JsonArray(4625)).Payload["records"]!.AsArray());

    [Theory]
    [InlineData(DcCursor.Laps, "Microsoft-Windows-LAPS", 10031, "AccountName")]
    [InlineData(DcCursor.DnsAudit, "Microsoft-Windows-DNSServer", 515, "RDATA")]
    public void Optional_logs_require_explicit_assignment_and_omit_payload(string channel, string provider, int id, string field)
    {
        const string marker = "omitted-by-policy";
        var legacy = AdDcConfig.Parse(new JsonObject { ["source_name"] = "dc.example.test", ["connect_address"] = "localhost" }, Catalog);
        var module = new AdDcModule(Helpers.HostId, legacy, CreateSource(channel, provider, id, marker, field), Catalog);
        Assert.Equal("agent_ad_dc_channel_invalid", Assert.Throws<AgentException>(() => module.Collect(null, Helpers.Now, channel)).Code);
        var sample = Collect(channel, provider, id, marker, field);
        Assert.Single(sample.Payload["records"]!.AsArray());
        Assert.DoesNotContain(marker, sample.Payload.ToJsonString());
        Assert.DoesNotContain(field, sample.Payload.ToJsonString());
    }

    internal static Sample Collect(string channel, string provider, int id, string value = "", string field = "Properties", JsonArray? allow = null)
    {
        var settings = new JsonObject { ["source_name"] = "dc.example.test", ["connect_address"] = "dc.example.test", ["allow_event_ids"] = allow };
        if (channel == DcCursor.DfsReplication) settings["channels"] = new JsonObject { [channel] = true };
        if (DcCursor.Optional(channel))
            settings["channels"] = new JsonObject(DcCursor.SupportedChannels.Concat(DcCursor.Extensions.Where(name => name == channel)).Select(name =>
                new KeyValuePair<string, JsonNode?>(name, name == channel)));
        var config = AdDcConfig.Parse(settings, Catalog);
        var source = CreateSource(channel, provider, id, value, field);
        return new AdDcModule(Helpers.HostId, config, source, Catalog).Collect(null, Helpers.Now, channel).Sample!;
    }

    private static ScriptedSource CreateSource(string channel, string provider, int id, string value, string field)
    {
        var data = id == 5156 ? """
            <Data Name="Direction">%%14592</Data><Data Name="Protocol">6</Data><Data Name="DestPort">9389</Data>
            <Data Name="SourceAddress">192.0.2.14</Data><Data Name="SourcePort">49876</Data>
            <Data Name="Application">Microsoft.ActiveDirectory.WebServices.exe</Data>
            """ : $"<Data Name=\"{field}\">{SecurityElement.Escape(value)}</Data>";
        return new() { Script = new JsonObject { ["mode"] = "rows", ["rows"] = new JsonArray(new JsonObject {
            ["xml"] = $"""
                <Event xmlns="{EventXml.Namespace}"><System><Provider Name="{provider}"/><EventID>{id}</EventID><Version>0</Version>
                <EventRecordID>1</EventRecordID><Channel>{channel}</Channel><Computer>dc.example.test</Computer>
                <TimeCreated SystemTime="2026-10-07T11:00:00Z"/></System>
                <EventData>{data}</EventData></Event>
                """, ["bookmark"] = "fixture-bookmark" }) } };
    }
}
