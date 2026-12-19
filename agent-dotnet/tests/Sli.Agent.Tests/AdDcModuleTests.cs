using System.Text.Json.Nodes;
using System.Runtime.InteropServices;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Agent.Tests.Support;
using Xunit;

namespace Sli.Agent.Tests;

/// <summary>A scripted Event Log: returns what the scenario says and records how it was asked.</summary>
public sealed class ScriptedSource : IEventLogSource
{
    public JsonObject? Script { get; set; }

    public List<(string Channel, string Cursor, int Limit)> Calls { get; } = [];

    public SourceBatch Read(string channel, ChannelProgress progress, int limit)
    {
        Calls.Add((channel, CanonicalJson.Serialize(progress.ToJson()), limit));
        var mode = Script!["mode"]!.GetValue<string>();
        if (mode == "error") throw new EventLogReadException();
        var rows = Script["rows"]!.AsArray().Select(item => new EventRow(item!["xml"]!.GetValue<string>(), item["bookmark"]!.GetValue<string>())).ToList();
        return new SourceBatch(rows, mode == "recovered");
    }
}

public class AdDcModuleTests
{
    private static readonly EventCatalog Catalog = EventCatalog.Load();

    public static TheoryData<string> Names()
    {
        var data = new TheoryData<string>();
        foreach (var item in Vectors.Load("ad-dc-scenarios.json").AsArray()) data.Add(item!["name"]!.GetValue<string>());
        return data;
    }

    [Theory]
    [MemberData(nameof(Names))]
    public void CaptureMaintainsCursorAndDeliveryContinuity(string name)
    {
        var scenario = Vectors.Load("ad-dc-scenarios.json").AsArray().Single(node => node!["name"]!.GetValue<string>() == name)!.AsObject();
        var settings = scenario["config"]!.DeepClone().AsObject();
        // These vectors exercise the original three streams. Keep their source
        // and backlog scenarios isolated from the newly collected channels.
        settings["channels"] ??= new JsonObject();
        foreach (string extra in DcCursor.Channels.Skip(3)) settings["channels"]![extra] = false;
        var config = AdDcConfig.Parse(settings, Catalog);
        var source = new ScriptedSource();
        var module = new AdDcModule(scenario["host_id"]!.GetValue<string>(), config, source, Catalog);

        var index = 0;
        foreach (var node in scenario["steps"]!.AsArray())
        {
            var step = node!.AsObject();
            index++;
            source.Script = step["reader"]!.AsObject();
            source.Calls.Clear();
            var captured = step["captured"] is JsonObject position
                ? new CapturedPosition(position["generation"]!.GetValue<string>(), Cursor.FromJson(position["cursor_after"]))
                : null;
            var result = module.Collect(captured, Iso8601.ParseUtc(step["now"]!.GetValue<string>()), step["channel_override"]?.GetValue<string>());

            var reads = step["expected_reads"]!.AsArray();
            Assert.True(reads.Count == source.Calls.Count, $"{name} step {index}: reads");
            for (var i = 0; i < reads.Count; i++)
            {
                Assert.Equal(reads[i]!["channel"]!.GetValue<string>(), source.Calls[i].Channel);
                Assert.Equal(CanonicalJson.Serialize(reads[i]!["cursor"]), source.Calls[i].Cursor);
                Assert.Equal(reads[i]!["limit"]!.GetValue<int>(), source.Calls[i].Limit);
            }
            var expected = step["expected"]?.AsObject();
            if (expected is null)
            {
                Assert.Null(result.Sample);
                continue;
            }
            var sample = result.Sample!;
            Assert.Equal(expected["module_id"]!.GetValue<string>(), sample.ModuleId);
            Assert.Equal(expected["source_instance_id"]!.GetValue<string>(), sample.SourceInstanceId);
            Assert.Equal(expected["channel"]!.GetValue<string>(), sample.Channel);
            Assert.Equal(expected["generation"]!.GetValue<string>(), sample.Generation);
            Assert.Equal(CanonicalJson.Serialize(expected["cursor_before"]), CanonicalJson.Serialize(sample.CursorBefore.ToJson()));
            var expectedAfter = expected["cursor_after"]!.DeepClone();
            var channel = sample.Payload["header"]!["channel"]!.GetValue<string>();
            var expectedState = JsonNode.Parse(expectedAfter["token"]!.GetValue<string>())!;
            expectedState["next"] = (DcCursor.Channels.ToList().IndexOf(channel) + 1) % DcCursor.Channels.Count;
            expectedAfter["token"] = CanonicalJson.Serialize(expectedState);
            Assert.Equal(CanonicalJson.Serialize(expectedAfter), CanonicalJson.Serialize(sample.CursorAfter.ToJson()));
            // Keep the existing backlog/error/reset inputs; assert the new collection behaviour.
            var priorRecords = JsonNode.Parse(expected["payload_canonical"]!.GetValue<string>())!["records"]!.AsArray();
            var removed = priorRecords.Count(record => record!["payload"]!["event_id"]!.GetValue<int>() is 6013 or 1162);
            Assert.Equal(priorRecords.Count - removed, sample.Payload["records"]!.AsArray().Count);
            Assert.DoesNotContain(sample.Payload["records"]!.AsArray(), record => record!["payload"]!["event_id"]!.GetValue<int>() is 6013 or 1162);
            Assert.Equal(expected["module_version"]!.GetValue<string>(), sample.ModuleVersion);
            Assert.Equal(expected["policy_revision"]!.GetValue<string>(), sample.PolicyRevision);
            Assert.Equal(removed > 0 ? "filtered" : expected["continuity_state"]!.GetValue<string>(), sample.ContinuityState);
            Assert.Equal(expected["filtered_count"]!.GetValue<long>() + removed, sample.FilteredCount);
            Assert.Equal(expected["lost_count"]?.GetValue<long>(), sample.LostCount);
            Assert.Equal(expected["catch_up_channel"]?.GetValue<string>(), result.CatchUpChannel);
        }
    }

    private static AdDcModule Module(IEventLogSource source, JsonObject? extra = null)
    {
        var config = new JsonObject { ["source_name"] = "fixture-dc", ["connect_address"] = "fixture-endpoint", ["channels"] = new JsonObject { ["Security"] = true, ["System"] = false, ["Directory Service"] = false } };
        foreach (var (key, value) in extra ?? []) config[key] = value?.DeepClone();
        return new AdDcModule(Helpers.HostId, AdDcConfig.Parse(config, Catalog), source, Catalog);
    }

    [Fact]
    public void CoreLogonsCollectServiceTicketRequestsAndExcludeReservedFailureCode()
    {
        const string provider = "Microsoft-Windows-Security-Auditing";
        var ids = DcAuditPlan.EventIds(DcAuditPlan.CoreGroups);
        Assert.DoesNotContain(5140, ids);
        Assert.DoesNotContain(5145, ids);
        Assert.Contains(4769, ids);
        Assert.True(Catalog.Contains("Security", provider, 4769));
        Assert.DoesNotContain(4773, ids);
        Assert.False(Catalog.Contains("Security", provider, 4773));
    }

    [Theory]
    [InlineData(5142)]
    [InlineData(5143)]
    [InlineData(5144)]
    [InlineData(4907)]
    [InlineData(4634)]
    public void RaisedCorePolicyDeliversSecurityEvent(int eventId)
    {
        var ids = DcAuditPlan.EventIds(DcAuditPlan.CoreGroups);
        Assert.InRange(ids.Length, 1, 512);
        var settings = new JsonObject
        {
            ["policy_revision"] = "7",
            ["channels"] = System.Text.Json.JsonSerializer.SerializeToNode(DcCursor.Channels.ToDictionary(
                channel => channel, DcAuditPlan.Channels(DcAuditPlan.CoreGroups).Contains)),
            ["allow_event_ids"] = System.Text.Json.JsonSerializer.SerializeToNode(ids),
        };
        string xml = $"""
            <Event xmlns="{EventXml.Namespace}"><System><Provider Name="Microsoft-Windows-Security-Auditing"/>
            <EventID>{eventId}</EventID><EventRecordID>27</EventRecordID>
            <TimeCreated SystemTime="{Iso8601.Format(Helpers.Now.AddMinutes(-1))}"/><Channel>Security</Channel>
            <Computer>dc.example.test</Computer></System></Event>
            """;
        var source = new ScriptedSource { Script = new JsonObject { ["mode"] = "ok",
            ["rows"] = new JsonArray(new JsonObject { ["xml"] = xml, ["bookmark"] = "bookmark-27" }) } };
        var sample = Module(source, settings).Collect(null, Helpers.Now, "Security").Sample!;
        Assert.Equal(0, sample.FilteredCount);
        Assert.Equal(eventId, Assert.Single(sample.Payload["records"]!.AsArray())!["payload"]!["event_id"]!.GetValue<int>());
    }

    [Fact]
    public void ShareChangesCrossTheBookmarkWithoutAdmittingFileAccess()
    {
        var source = new ScriptedSource();
        var module = Module(source, new JsonObject
        {
            ["allow_event_ids"] = System.Text.Json.JsonSerializer.SerializeToNode(DcAuditPlan.EventIds(DcAuditPlan.CoreGroups)),
            ["batch_size"] = 2,
        });
        CapturedPosition? cursor = null;
        int record = 0;
        var received = new List<int>();
        foreach (var batch in new[] { new[] { 5140, 5142 }, new[] { 5143, 5144 }, new[] { 5145 } })
        {
            var rows = new JsonArray();
            foreach (int code in batch)
            {
                record++;
                rows.Add(new JsonObject
                {
                    ["bookmark"] = $"bookmark-{record}",
                    ["xml"] = $"""
                        <Event xmlns="{EventXml.Namespace}"><System><Provider Name="Microsoft-Windows-Security-Auditing"/>
                        <EventID>{code}</EventID><EventRecordID>{record}</EventRecordID>
                        <TimeCreated SystemTime="{Iso8601.Format(Helpers.Now.AddMinutes(-1))}"/>
                        <Channel>Security</Channel><Computer>dc.example.test</Computer></System></Event>
                        """
                });
            }
            source.Script = new JsonObject { ["mode"] = "ok", ["rows"] = rows };
            var sample = module.Collect(cursor, Helpers.Now, "Security").Sample!;
            received.AddRange(sample.Payload["records"]!.AsArray().Select(row => row!["payload"]!["event_id"]!.GetValue<int>()));
            cursor = new(sample.Generation, sample.CursorAfter);
        }
        Assert.Equal([5142, 5143, 5144], received);
        Assert.Contains("bookmark-2", source.Calls[1].Cursor);
        Assert.Contains("bookmark-4", source.Calls[2].Cursor);
    }

    [Fact]
    public void Adws_buffer_excludes_unselected_unrelated_and_private_fields()
    {
        JsonObject Connection(int record, int port) => new() {
            ["bookmark"] = $"bookmark-{record}",
            ["xml"] = $"""
                <Event xmlns="{EventXml.Namespace}"><System><Provider Name="{DcFirewallAudit.SecurityProvider}"/>
                <EventID>5156</EventID><EventRecordID>{record}</EventRecordID>
                <TimeCreated SystemTime="{Iso8601.Format(Helpers.Now.AddMinutes(-1))}"/>
                <Channel>Security</Channel><Computer>dc.example.test</Computer></System>
                <EventData><Data Name="Direction">%%14592</Data><Data Name="Protocol">6</Data>
                <Data Name="DestPort">{port}</Data><Data Name="SourceAddress">192.0.2.44</Data>
                <Data Name="SourcePort">50001</Data><Data Name="Application">Microsoft.ActiveDirectory.WebServices.exe</Data>
                <Data Name="RemoteUserID">private</Data></EventData></Event>
                """
        };
        var source = new ScriptedSource { Script = new JsonObject {
            ["mode"] = "ok", ["rows"] = new JsonArray(Connection(1, 389), Connection(2, 9389))
        }};
        Assert.Empty(Module(source).Collect(null, Helpers.Now, "Security").Sample!.Payload["records"]!.AsArray());
        var settings = new JsonObject { ["allow_event_ids"] = new JsonArray(5156) };
        var sample = Module(source, settings).Collect(null, Helpers.Now, "Security").Sample!;
        Assert.Equal(1, sample.FilteredCount);
        var payload = Assert.Single(sample.Payload["records"]!.AsArray())!["payload"]!;
        Assert.Equal(2, payload["record_id"]!.GetValue<long>());
        Assert.DoesNotContain("private", sample.Payload.ToJsonString());
        Assert.Contains("192.0.2.44", payload["xml"]!.ToString());
    }

    [Fact]
    public void LdapCollectionRequiresAnExplicitFilterAndMinimizesTheSignedRecords()
    {
        var at = Helpers.Now.AddMinutes(-1);
        string[] payloads = [
            "<EventData><Data>[::ffff:192.0.2.15]:52000</Data><Data>TEST\\secret-principal</Data><Data>0</Data></EventData>",
            "<EventData><Data Name='ClientIpAddress'>198.51.100.8</Data><Data>Name-or-token</Data></EventData>",
            "<UserData><Details>private-text</Details></UserData>",
            "<RenderingInfo><Message>untrusted name</Message></RenderingInfo>",
        ];
        var rows = new JsonArray();
        for (int i = 0; i < DcLdapAudit.EventIds.Length; i++)
        {
            int number = i + 1;
            string xml = $"""
                <Event xmlns="{EventXml.Namespace}"><System><Provider Name="{DcLdapAudit.Provider}"/>
                <EventID>{DcLdapAudit.EventIds[i]}</EventID><EventRecordID>{number}</EventRecordID>
                <TimeCreated SystemTime="{Iso8601.Format(at)}"/><Channel>{DcLdapAudit.Channel}</Channel><Computer>fixture-dc</Computer>
                <Security UserID="S-1-5-18"/></System>{payloads[i]}</Event>
                """;
            rows.Add(new JsonObject { ["xml"] = xml, ["bookmark"] = $"bookmark-{number}" });
        }
        var source = new ScriptedSource { Script = new JsonObject { ["mode"] = "ok", ["rows"] = rows } };
        var settings = new JsonObject { ["channels"] = new JsonObject { ["Security"] = false, ["System"] = false, [DcLdapAudit.Channel] = true } };
        var omitted = Module(source, settings).Collect(null, Helpers.Now, DcLdapAudit.Channel).Sample!;
        Assert.Empty(omitted.Payload["records"]!.AsArray());
        Assert.Equal(4, omitted.FilteredCount);

        settings["allow_event_ids"] = new JsonArray(DcLdapAudit.EventIds.Select(code => (JsonNode?)JsonValue.Create(code)).ToArray());
        var admitted = Module(source, settings).Collect(null, Helpers.Now, DcLdapAudit.Channel).Sample!;
        var captured = admitted.Payload["records"]!.AsArray().Select(item => item!["payload"]!).ToArray();
        Assert.Equal(DcLdapAudit.EventIds, captured.Select(item => item["event_id"]!.GetValue<int>()));
        foreach (var row in captured)
        {
            string xml = row["xml"]!.GetValue<string>();
            foreach (string marker in new[] { "secret-principal", "198.51.100.8", "private-text", "untrusted name", "S-1-5-18" })
                Assert.DoesNotContain(marker, xml);
            Assert.Equal(xml, DcLdapAudit.Minimize(EventXml.ParseBounded(xml)));
        }
        Assert.Equal(("192.0.2.15", "0"), DcLdapAudit.Observe(EventXml.ParseBounded(captured[0]["xml"]!.GetValue<string>())));
        Assert.All(captured.Skip(1), row => Assert.Equal((null, null), DcLdapAudit.Observe(EventXml.ParseBounded(row["xml"]!.GetValue<string>()))));
    }

    [Theory]
    [InlineData("2001:db8::1:1234", null)]
    [InlineData("[2001:db8::1]:1234", "2001:db8::1")]
    [InlineData("192.0.2.4:1234", "192.0.2.4")]
    [InlineData("192.0.2.4:0", null)]
    [InlineData("localhost:1234", null)]
    [InlineData("0xc0000204:1234", null)]
    public void LdapClientAttributionRequiresAnUnambiguousNativeEndpoint(string value, string? expected)
    {
        var xml = EventXml.ParseBounded($"""
            <Event xmlns="{EventXml.Namespace}"><System><EventID>2889</EventID></System>
            <EventData><Data>{value}</Data><Data>name</Data><Data>1</Data></EventData></Event>
            """);
        Assert.Equal((expected, "1"), DcLdapAudit.Observe(xml));
    }

    [Fact]
    public void ThreeChannelPolicyWrapsAfterDirectoryService()
    {
        var source = new ScriptedSource { Script = new JsonObject { ["mode"] = "ok", ["rows"] = new JsonArray() } };
        var channels = new JsonObject { ["Security"] = true, ["System"] = true, ["Directory Service"] = true };
        var module = Module(source, new JsonObject { ["channels"] = channels });

        var security = module.Collect(null, Helpers.Now).Sample!;
        var system = module.Collect(new CapturedPosition(security.Generation, security.CursorAfter), Helpers.Now).Sample!;
        var directory = module.Collect(new CapturedPosition(system.Generation, system.CursorAfter), Helpers.Now).Sample!;

        Assert.Equal(new[] { "Security", "System", "Directory Service" }, source.Calls.Select(call => call.Channel));
        Assert.Equal(0, DcCursor.Parse(directory.CursorAfter).Next);
        Assert.True(JsonNode.DeepEquals(channels, directory.Payload["context"]!["ad_dc"]!["channels"]));
    }

    [Theory]
    [InlineData("Directory Service")]
    [InlineData("DNS Server")]
    public void NarrowingChannelsPreservesTheSavedCursorAndContinuesWithSecurity(string previousChannel)
    {
        var source = new ScriptedSource { Script = new JsonObject { ["mode"] = "ok", ["rows"] = new JsonArray() } };
        var extended = Module(source, new JsonObject { ["channels"] = new JsonObject() });
        var last = extended.Collect(null, Helpers.Now, previousChannel).Sample!;
        source.Calls.Clear();

        var next = Module(source).Collect(new CapturedPosition(last.Generation, last.CursorAfter), Helpers.Now).Sample!;

        Assert.Equal("Security", Assert.Single(source.Calls).Channel);
        Assert.Equal(last.CursorAfter, next.CursorBefore);
        var saved = DcCursor.Parse(last.CursorAfter);
        Assert.Equal(saved.Progress[previousChannel], DcCursor.Parse(next.CursorAfter).Progress[previousChannel]);
        Assert.False(next.Payload["context"]!["ad_dc"]!["channels"]!["DNS Server"]!.GetValue<bool>());
    }

    [Theory]
    [InlineData("Администратор", false)]
    [InlineData("fixture-🌐", false)]
    [InlineData("Администратор", true)]
    [InlineData(null, false)]
    public void AccountNamesSurviveTheWindowsRenderAndPacketRoundTrip(string? name, bool bom)
    {
        // D800 followed by '<' is an invalid UTF-16LE sequence in the native render.
        string renderedName = name ?? new string(MemoryMarshal.Cast<byte, char>(new byte[] { 0x00, 0xd8 }));
        string xml = (bom ? "\uFEFF" : "") + $"""
            <Event xmlns="{EventXml.Namespace}"><System><Provider Name="Microsoft-Windows-Security-Auditing"/>
            <EventID>4625</EventID><EventRecordID>1</EventRecordID><TimeCreated SystemTime="{Iso8601.Format(Helpers.Now)}"/>
            <Channel>Security</Channel><Computer>dc.example.test</Computer></System>
            <EventData><Data Name="TargetUserName">{renderedName}</Data></EventData></Event>
            """;
        var source = new ScriptedSource { Script = new JsonObject { ["mode"] = "rows",
            ["rows"] = new JsonArray(new JsonObject { ["xml"] = xml, ["bookmark"] = "fixture-bookmark" }) } };
        var sample = Module(source).Collect(null, Helpers.Now).Sample!;
        var packet = JsonNode.Parse(CanonicalJson.ToBytes(sample.Payload));
        var row = Assert.Single(packet!["records"]!.AsArray())!["payload"]!.AsObject();
        var expected = name ?? "\uFFFD";
        Assert.Equal(expected, (string?)Assert.Single(row["properties"]!.AsArray()));
        Assert.Equal(expected, EventXml.ParseBounded((string)row["xml"]!).Descendants()
            .Single(element => (string?)element.Attribute("Name") == "TargetUserName").Value);
    }

    [Fact]
    public void CapturesSecurityLogFullOnlyFromTheEventlogProvider()
    {
        const string provider = "Microsoft-Windows-Eventlog";
        var source = new ScriptedSource { Script = new JsonObject { ["mode"] = "rows", ["rows"] = new JsonArray(
            Row(1104, 1, provider, "FileIsFull"),
            Row(1104, 2, "Microsoft-Windows-Security-Auditing", "FileIsFull"),
            Row(1102, 3, provider, "LogFileCleared")) } };
        var sample = Module(source).Collect(null, Helpers.Now).Sample!;
        var events = sample.Payload["records"]!.AsArray().Select(record => record!["payload"]!["event_id"]!.GetValue<int>());
        Assert.Equal([1104, 1102], events.ToArray());
        Assert.Equal(1, sample.FilteredCount);

        static JsonObject Row(int id, long record, string provider, string element) => new() {
            ["bookmark"] = $"bookmark-{record}",
            ["xml"] = $"""
                <Event xmlns="{EventXml.Namespace}"><System><Provider Name="{provider}"/><EventID>{id}</EventID>
                <TimeCreated SystemTime="{Iso8601.Format(Helpers.Now)}"/><EventRecordID>{record}</EventRecordID>
                <Channel>Security</Channel><Computer>dc.example.test</Computer></System>
                <UserData><{element} xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog"/></UserData></Event>
                """
        };
    }

    [Fact]
    public void NoEnabledChannelMeansNoPacket()
    {
        var module = Module(new ScriptedSource(), new JsonObject { ["channels"] = new JsonObject(
            DcCursor.Channels.Select(c => KeyValuePair.Create<string,JsonNode?>(c,JsonValue.Create(false)))) });
        Assert.Null(module.Collect(null, Helpers.Now).Sample);
    }

    [Fact]
    public void ACursorOfAnotherHostIsRefused()
    {
        var module = Module(new ScriptedSource { Script = new JsonObject { ["mode"] = "rows", ["rows"] = new JsonArray() } });
        var other = new CapturedPosition("someone-else", Cursor.Start("bookmark"));
        Assert.Equal("agent_ad_dc_cursor_invalid", Assert.Throws<AgentException>(() => module.Collect(other, Helpers.Now)).Code);
    }

    [Fact]
    public void ACatchUpOnADisabledChannelIsRefused()
    {
        var module = Module(new ScriptedSource { Script = new JsonObject { ["mode"] = "rows", ["rows"] = new JsonArray() } });
        Assert.Equal("agent_ad_dc_channel_invalid", Assert.Throws<AgentException>(() => module.Collect(null, Helpers.Now, "System")).Code);
    }

    [Fact]
    public void RecordIdsMustGrowAndBookmarksMustExist()
    {
        static JsonObject Rows(params (long Id, string Bookmark)[] rows) => new()
        {
            ["mode"] = "rows",
            ["rows"] = new JsonArray(rows.Select(row => (JsonNode?)new JsonObject { ["xml"] = Xml(row.Id), ["bookmark"] = row.Bookmark }).ToArray()),
        };
        var source = new ScriptedSource { Script = Rows((5, "b5"), (5, "b5")) };
        Assert.Equal("agent_ad_dc_range_invalid", Assert.Throws<AgentException>(() => Module(source).Collect(null, Helpers.Now)).Code);
        source.Script = Rows((5, string.Empty));
        Assert.Equal("agent_ad_dc_range_invalid", Assert.Throws<AgentException>(() => Module(source).Collect(null, Helpers.Now)).Code);
    }

    [Fact]
    public void TheChannelInsideTheEventMustBeTheOneRead()
    {
        var source = new ScriptedSource
        {
            Script = new JsonObject
            {
                ["mode"] = "rows",
                ["rows"] = new JsonArray(new JsonObject { ["xml"] = Xml(5, channel: "System"), ["bookmark"] = "b5" }),
            },
        };
        Assert.Equal("agent_ad_dc_channel_invalid", Assert.Throws<AgentException>(() => Module(source).Collect(null, Helpers.Now)).Code);
    }

    [Fact]
    public void MalformedEventIsCountedOnceWithoutLosingEitherNeighbour()
    {
        var log = new OrderedLog((963, Xml(963)), (964, "<Event><EventID>4739</EventID>private-fragment"), (965, Xml(965)), (966, Xml(966)));
        var module = Module(log, new JsonObject { ["batch_size"] = 3 });
        var first = module.Collect(null, Helpers.Now).Sample!;
        Assert.Equal([963L, 965L], first.Payload["records"]!.AsArray().Select(r => r!["record_id"]!.GetValue<long>()).ToArray());
        Assert.Equal(1, first.FilteredCount);
        var context = first.Payload["context"]!["ad_dc"]!;
        Assert.Equal(1, context["filtered_count"]!.GetValue<long>());
        var marker = Assert.Single(context["malformed_records"]!.AsArray());
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse("""{"channel":"Security","record_id":964,"reason":"malformed"}"""), marker));
        Assert.DoesNotContain("private-fragment", CanonicalJson.Serialize(first.Payload));
        Assert.Equal("b965", DcCursor.Parse(first.CursorAfter).Progress["Security"].Bookmark);

        var second = module.Collect(new(Helpers.HostId, first.CursorAfter), Helpers.Now).Sample!;
        Assert.Equal(966, Assert.Single(second.Payload["records"]!.AsArray())!["record_id"]!.GetValue<long>());
        Assert.Equal(0, second.FilteredCount);
    }

    [Fact]
    public void SkippedRowsShareTheMarkerLimitAndResumeAtTheFirstUnreportedRow()
    {
        var rows = Enumerable.Range(1, AdDcConfig.MaxOversizedMarkers + 1)
            .Select(i => ((long)i, i == 1 ? Xml(i, filler: new string('x', 45000)) : "<broken")).ToArray();
        var module = Module(new OrderedLog(rows), new JsonObject { ["batch_size"] = rows.Length });
        var result = module.Collect(null, Helpers.Now);
        var first = result.Sample!;
        Assert.Equal("Security", result.CatchUpChannel);
        Assert.Equal(AdDcConfig.MaxOversizedMarkers, first.FilteredCount);
        Assert.Equal(AdDcConfig.MaxOversizedMarkers - 1, first.Payload["context"]!["ad_dc"]!["malformed_records"]!.AsArray().Count);
        Assert.True(CanonicalJson.Length(first.Payload) <= AdDcConfig.MaxPayloadBytes);
        var position = DcCursor.Parse(first.CursorAfter).Progress["Security"];
        Assert.Equal(AdDcConfig.MaxOversizedMarkers, position.RecordId);
        Assert.Equal("b" + position.RecordId, position.Bookmark);
        var second = module.Collect(new(Helpers.HostId, first.CursorAfter), Helpers.Now).Sample!;
        Assert.Equal(1, second.FilteredCount);
        Assert.Equal("b" + rows.Length, DcCursor.Parse(second.CursorAfter).Progress["Security"].Bookmark);
    }

    [Fact]
    public void NativeBookmarkSuppliesTheIdWhenTheBodyAndNativeIdAreUnavailable()
    {
        const string bookmark = "<BookmarkList><Bookmark Channel='Security' RecordId='964' IsCurrent='true'/></BookmarkList>";
        var source = new ScriptedSource
        {
            Script = new JsonObject { ["mode"] = "rows", ["rows"] = new JsonArray(new JsonObject { ["xml"] = "<broken", ["bookmark"] = bookmark }) },
        };
        var sample = Module(source).Collect(null, Helpers.Now).Sample!;
        var position = DcCursor.Parse(sample.CursorAfter).Progress["Security"];
        Assert.Equal(964, position.RecordId);
        Assert.Equal(bookmark, position.Bookmark);
        Assert.Equal(1, sample.FilteredCount);
    }

    [Fact]
    public void OpaqueBookmarkResumesBeforeTheNextIdWithoutSigningAnInvalidCursor()
    {
        var source = new ScriptedSource
        {
            Script = new JsonObject { ["mode"] = "rows", ["rows"] = new JsonArray(new JsonObject { ["xml"] = "<broken", ["bookmark"] = "opaque" }) },
        };
        var module = Module(source);
        var first = module.Collect(null, Helpers.Now).Sample!;
        Assert.Null(DcCursor.Parse(first.CursorAfter).Progress["Security"].RecordId);
        source.Script["rows"] = new JsonArray(new JsonObject { ["xml"] = Xml(965), ["bookmark"] = "b965" });
        var next = module.Collect(new(Helpers.HostId, first.CursorAfter), Helpers.Now).Sample!;
        Assert.Equal("opaque", JsonNode.Parse(source.Calls[^1].Cursor)!["bookmark"]!.GetValue<string>());
        Assert.Equal(1, next.FilteredCount);
        Assert.Null(Assert.Single(next.Payload["context"]!["ad_dc"]!["malformed_records"]!.AsArray())!["record_id"]);
        Assert.Equal("b965", DcCursor.Parse(next.CursorAfter).Progress["Security"].Bookmark);
    }

    [Fact]
    public void DeferredMarkerCannotBlockAnEventThatOnlyFitsAlone()
    {
        var small = Module(new OrderedLog((2, Xml(2)))).Collect(null, Helpers.Now).Sample!;
        var remaining = AdDcConfig.MaxRecordBytes - CanonicalJson.Length(small.Payload["records"]![0]!);
        // The filler appears in both the XML and the parsed property.
        var full = Xml(2, filler: new string('x', remaining / 2));
        var source = new ScriptedSource
        {
            Script = new JsonObject { ["mode"] = "rows", ["rows"] = new JsonArray(new JsonObject { ["xml"] = "<broken", ["bookmark"] = "opaque" }) },
        };
        var module = Module(source);
        var first = module.Collect(null, Helpers.Now).Sample!;
        source.Script["rows"] = new JsonArray(new JsonObject { ["xml"] = full, ["bookmark"] = "b2" });
        var next = module.Collect(new(Helpers.HostId, first.CursorAfter), Helpers.Now).Sample!;
        Assert.Single(next.Payload["records"]!.AsArray());
        Assert.Equal("b2", DcCursor.Parse(next.CursorAfter).Progress["Security"].Bookmark);
        Assert.Equal(0, next.FilteredCount);
        source.Script["rows"] = new JsonArray(new JsonObject { ["xml"] = Xml(3), ["bookmark"] = "b3" });
        var last = module.Collect(new(Helpers.HostId, next.CursorAfter), Helpers.Now).Sample!;
        Assert.Equal(1, last.FilteredCount);
        Assert.Single(last.Payload["context"]!["ad_dc"]!["malformed_records"]!.AsArray());
    }

    [Fact]
    public void MalformedRowsDoNotBypassRangeBookmarkOrChannelChecks()
    {
        var regressed = Module(new OrderedLog((5, Xml(5)), (4, "<broken")));
        Assert.Equal("agent_ad_dc_range_invalid", Assert.Throws<AgentException>(() => regressed.Collect(null, Helpers.Now)).Code);
        var repeated = Module(new OrderedLog((5, "<broken"), (5, Xml(5))));
        Assert.Equal("agent_ad_dc_range_invalid", Assert.Throws<AgentException>(() => repeated.Collect(null, Helpers.Now)).Code);
        var wrong = Module(new OrderedLog((5, "<broken"), (6, Xml(6, "System"))));
        Assert.Equal("agent_ad_dc_channel_invalid", Assert.Throws<AgentException>(() => wrong.Collect(null, Helpers.Now)).Code);
        var missing = new ScriptedSource
        {
            Script = new JsonObject { ["mode"] = "rows", ["rows"] = new JsonArray(new JsonObject { ["xml"] = "<broken", ["bookmark"] = "" }) },
        };
        Assert.Equal("agent_ad_dc_range_invalid", Assert.Throws<AgentException>(() => Module(missing).Collect(null, Helpers.Now)).Code);
    }

    [Fact]
    public void AReadBeyondTheBatchSizeIsRefused()
    {
        var rows = new JsonArray(Enumerable.Range(1, 3).Select(i => (JsonNode?)new JsonObject { ["xml"] = Xml(i), ["bookmark"] = "b" + i }).ToArray());
        var source = new ScriptedSource { Script = new JsonObject { ["mode"] = "rows", ["rows"] = rows } };
        var module = Module(source, new JsonObject { ["batch_size"] = 2 });
        Assert.Equal("agent_ad_dc_range_invalid", Assert.Throws<AgentException>(() => module.Collect(null, Helpers.Now)).Code);
    }

    /// <summary>A log that honours the cursor: only records after the saved record id, in order.</summary>
    private sealed class OrderedLog(params (long Id, string Xml)[] records) : IEventLogSource
    {
        public SourceBatch Read(string channel, ChannelProgress progress, int limit) =>
            new(records.Where(r => progress.RecordId is not { } after || r.Id > after).Take(limit).Select(r => new EventRow(r.Xml, "b" + r.Id, r.Id)).ToList());
    }

    [Fact]
    public void AnEventOverTheWireBudgetIsReportedAsAMarkerAndTheCursorMovesPast()
    {
        var huge = Xml(1, filler: new string('x', 45 * 1024));
        var log = new OrderedLog((1, huge));
        var sample = Module(log).Collect(null, Helpers.Now).Sample!;

        Assert.Equal(1, DcCursor.Parse(sample.CursorAfter).Progress["Security"].RecordId);
        Assert.Empty(sample.Payload["records"]!.AsArray());
        Assert.Equal("gap", sample.ContinuityState);
        Assert.Null(sample.LostCount);
        Assert.Equal(1, sample.FilteredCount);
        var marker = Assert.Single(sample.Payload["context"]!["ad_dc"]!["oversized_records"]!.AsArray())!.AsObject();
        Assert.Equal(["channel", "record_id", "time_created", "event_id", "size", "reason"], marker.Select(p => p.Key).ToArray());
        Assert.Equal(1, marker["record_id"]!.GetValue<int>());
        Assert.Equal(4624, marker["event_id"]!.GetValue<int>());
        Assert.True(marker["size"]!.GetValue<int>() > AdDcConfig.MaxRecordBytes);
        Assert.Equal("agent_ad_dc_event_size_limit", marker["reason"]!.GetValue<string>());
        Assert.True(CanonicalJson.Length(sample.Payload) <= AdDcConfig.MaxPayloadBytes);
    }

    [Fact]
    public void TheNextCycleCollectsTheEventsBehindAnOversizedOneInOrder()
    {
        var huge = Xml(2, filler: new string('x', 45 * 1024));
        var log = new OrderedLog((1, Xml(1)), (2, huge), (3, Xml(3)), (4, Xml(4)));
        var module = Module(log);

        var first = module.Collect(null, Helpers.Now).Sample!;
        // One read: the normal event, the marker for the oversized one and the events after it, in record order.
        Assert.Equal([1L, 3L, 4L], first.Payload["records"]!.AsArray().Select(r => r!["record_id"]!.GetValue<long>()).ToArray());
        Assert.Equal(2, first.Payload["context"]!["ad_dc"]!["oversized_records"]![0]!["record_id"]!.GetValue<long>());
        Assert.Equal(4, DcCursor.Parse(first.CursorAfter).Progress["Security"].RecordId);

        var second = module.Collect(new CapturedPosition(Helpers.HostId, first.CursorAfter), Helpers.Now).Sample!;
        Assert.Empty(second.Payload["records"]!.AsArray());
        Assert.Equal("not_proven", second.ContinuityState);
    }

    [Fact]
    public void AnOversizedEventInTheMiddleOfASmallBatchDoesNotStopLaterBatches()
    {
        var huge = Xml(2, filler: new string('x', 45 * 1024));
        var log = new OrderedLog((1, Xml(1)), (2, huge), (3, Xml(3)));
        var module = Module(log, new JsonObject { ["batch_size"] = 2 });

        var first = module.Collect(null, Helpers.Now).Sample!;
        Assert.Equal([1L], first.Payload["records"]!.AsArray().Select(r => r!["record_id"]!.GetValue<long>()).ToArray());
        var second = module.Collect(new CapturedPosition(Helpers.HostId, first.CursorAfter), Helpers.Now).Sample!;
        Assert.Equal([3L], second.Payload["records"]!.AsArray().Select(r => r!["record_id"]!.GetValue<long>()).ToArray());
        Assert.Equal("gap", first.ContinuityState);
        Assert.Equal("not_proven", second.ContinuityState);
    }

    [Fact]
    public void TheCursorSurvivesAJsonRoundTripThroughTheQueue()
    {
        var source = new ScriptedSource { Script = new JsonObject { ["mode"] = "rows", ["rows"] = new JsonArray(new JsonObject { ["xml"] = Xml(7), ["bookmark"] = "<BookmarkList/>" }) } };
        var first = Module(source).Collect(null, Helpers.Now).Sample!;
        var restored = DcCursor.Parse(Cursor.FromJson(JsonNode.Parse(first.CursorAfter.ToJson().ToJsonString())));
        Assert.Equal(7, restored.Progress["Security"].RecordId);
        Assert.Equal(1, restored.Next);
    }

    internal static string Xml(long recordId, string channel = "Security", string filler = "") =>
        $"<Event xmlns='{EventXml.Namespace}'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4624</EventID><EventRecordID>{recordId}</EventRecordID>"
        + $"<Channel>{channel}</Channel><Computer>dc1.example.test</Computer><TimeCreated SystemTime='2026-10-07T00:00:00Z'/></System><EventData><Data Name='A'>{filler}</Data></EventData></Event>";
}
