using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Agent.Tests.Support;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class WorkstationsModuleTests
{
    [Fact]
    public void JournalQueriesRespectProtectionSelectionAndExclusions()
    {
        foreach (var log in WorkstationAppControl.JournalLogs.Append(
            new WorkstationAppControl.Log("defender", WorkstationDefender.Channel, WorkstationDefender.Provider, WorkstationPolicy.DefenderIds)))
        foreach (var id in log.Ids)
        {
            var config = new JsonObject { ["allow_event_ids"] = new JsonArray(id) };
            bool Selected()
            {
                var policy = WorkstationPolicy.Parse(config);
                return policy.EnabledChannels.Contains(log.Channel) && EventQueries.BuildWorkstation(log.Channel,
                    new ChannelProgress(31, "<BookmarkList/>", "g"), policy).Contains($"EventID={id}", StringComparison.Ordinal);
            }
            Assert.True(Selected());
            config["families"] = new JsonObject { ["protection"] = false };
            Assert.False(Selected());
            config.Remove("families");
            config["deny_event_ids"] = new JsonArray(id);
            Assert.False(Selected());
        }
    }

    [Fact]
    public void ApplicationBookmarksSurviveDeselectionWithoutReadingExcludedChannels()
    {
        var config = new JsonObject { ["allow_event_ids"] = new JsonArray(8003) };
        var log = WorkstationAppControl.JournalLogs.Single(item => item.Ids.Contains(8003));
        var selected = new WorkstationsModule(Helpers.HostId, WorkstationPolicy.Parse(config),
            new RowsSource([Native(8003, 12, log.Channel, log.Provider, ("FilePath", "sample.exe"))]));
        var sample = selected.Collect(null, Helpers.Now, log.Channel).Sample!;
        Assert.Single(sample.Payload["records"]!.AsArray());
        config["allow_event_ids"] = new JsonArray(4624);
        var source = new RecordingSource();
        var changed = new WorkstationsModule(Helpers.HostId, WorkstationPolicy.Parse(config), source);
        var next = changed.Collect(new CapturedPosition(sample.Generation, sample.CursorAfter), Helpers.Now).Sample!;
        Assert.Equal(["Security"], source.Channels);
        Assert.Equal("bookmark-12", JsonNode.Parse(next.CursorAfter.Token)!["channels"]![log.Channel]!["bookmark"]!.ToString());
    }

    private sealed class PagedLog(EventRow[] rows) : IEventLogSource
    {
        public SourceBatch Read(string channel, ChannelProgress progress, int limit) =>
            new(rows.Skip((int)(progress.RecordId ?? 0)).Take(limit).ToList());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    public void AdminEventsSurviveBatchBoundaryAndExcludeNeighbours(int index)
    {
        int[] ids = index == 0 ? [4697,4698,4699,4700,4701,4702,4720,4722,4725,4726,4781] : [5001,5004,5007,5010,5012];
        int[] neighbours = index == 0 ? [4696,4703,4721,4723,4724,4727,4780,4782] : [5000,5002,5005,5006,5008,5009,5011,5013];
        var policy = WorkstationPolicy.Parse(new JsonObject
        {
            ["allow_event_ids"] = System.Text.Json.JsonSerializer.SerializeToNode(ids), ["batch_size"] = 3
        });
        var channel = WorkstationPolicy.Channels[index];
        var selector = EventQueries.BuildWorkstation(channel, new ChannelProgress(null, "", "g"), policy);
        foreach (int id in ids) Assert.Contains($"EventID={id}", selector);
        foreach (int id in neighbours) Assert.DoesNotContain($"EventID={id}", selector);
        var rows = ids.Take(3).Concat(neighbours).Concat(ids.Skip(3)).Select((id, i) =>
            Native(id, i + 1, channel, WorkstationPolicy.Providers[index])).ToArray();
        var module = new WorkstationsModule(Helpers.HostId, policy, new PagedLog(rows));
        CapturedPosition? cursor = null;
        var actual = new List<int>();
        for (int i = 0; i < rows.Length; i += 3)
        {
            var sample = module.Collect(cursor, Helpers.Now, channel).Sample!;
            actual.AddRange(sample.Payload["records"]!.AsArray().Select(row => row!["payload"]!["event_id"]!.GetValue<int>()));
            cursor = new(sample.Generation, sample.CursorAfter);
        }
        Assert.Equal(ids, actual);
    }

    private sealed class RetrySource(long oldest, bool empty = false) : IEventLogSource
    {
        public SourceBatch Read(string channel, ChannelProgress progress, int limit)
        {
            var first = new JournalBoundary(oldest, Helpers.Now.AddMinutes(-1), Helpers.Now.AddDays(-1));
            var loss = JournalBoundary.Confirm(progress, () => first, () => false);
            return new(empty ? [] : [Native(4624, Math.Max(900, oldest), channel, "Microsoft-Windows-Security-Auditing")],
                BookmarkRecovered: true, Loss: loss);
        }
    }

    [Theory]
    [InlineData(90, true, false)]
    [InlineData(101, true, false)]
    [InlineData(120, true, true)]
    [InlineData(120, false, false)]
    public void FilteredAnchorSurvivesRestartAndOnlyOverwriteReports(long oldest, bool supported, bool confirmed)
    {
        var policy = WorkstationPolicy.Parse(new());
        var utc = Iso8601.Format(Helpers.Now.AddMinutes(-8));
        var row = Native(1102, 100, "Security", "Microsoft-Windows-Security-Auditing") with { RecordUtc = utc };
        var initial = new WorkstationsModule(Helpers.HostId, policy, new RowsSource([row]), journalLoss: supported)
            .Collect(null, Helpers.Now, "Security").Sample!;
        Assert.Equal(1, initial.FilteredCount);
        Assert.Equal(supported, initial.CursorAfter.Token.Contains("record_utc", StringComparison.Ordinal));
        var resumed = new WorkstationsModule(Helpers.HostId, policy, new RetrySource(oldest, confirmed), journalLoss: true)
            .Collect(new CapturedPosition(initial.Generation, initial.CursorAfter), Helpers.Now, "Security").Sample!;
        var gap = resumed.Payload["context"]!["workstations"]![JournalBoundary.Capability];
        Assert.Equal(confirmed, gap is not null);
        if (!confirmed) return;
        Assert.Equal(utc, gap!["anchor_utc"]!.ToString());
        Assert.Equal("120", gap["first_id"]!.ToString());
        Assert.Null(resumed.LostCount);
        Assert.Empty(resumed.Payload["records"]!.AsArray());
    }

    [Fact]
    public void SilentJumpRequiresStableUnfilteredRecordsInTheSameLog()
    {
        var anchor = new ChannelProgress(1, "bookmark-1", "g", RecordUtc: Iso8601.Format(Helpers.Now.AddMinutes(-8)));
        var first = new JournalBoundary(141, Helpers.Now, Helpers.Now.AddDays(-1));
        Assert.Equal(first, JournalBoundary.Confirm(anchor, () => first, () => false));
        Assert.Null(JournalBoundary.Confirm(anchor, () => null, () => false));
        Assert.Null(JournalBoundary.Confirm(anchor, () => first, () => true));
        Assert.Null(JournalBoundary.Confirm(anchor, () => first with { Created = Helpers.Now }, () => false));
        Assert.Null(JournalBoundary.Confirm(anchor, () => first with { Id = 1 }, () => false));
        int calls = 0;
        Assert.Null(JournalBoundary.Confirm(anchor, () => first with { Id = 141 + calls++ }, () => false));
        for (int i = 0; i < 507; i++)
        {
            long skipped = i == 506 ? 58732 : 192;
            Assert.Null(JournalBoundary.Confirm(anchor, () => first with { Id = 2 }, () => false));
            Assert.NotNull(JournalBoundary.Confirm(anchor, () => first with { Id = 2 + skipped }, () => false));
        }
    }

    private sealed class RowsSource(List<EventRow> rows) : IEventLogSource
    {
        public SourceBatch Read(string channel, ChannelProgress progress, int limit) => new(rows.Take(limit).ToList());
    }

    private sealed class RecordingSource : IEventLogSource
    {
        public List<string> Channels { get; } = [];

        public SourceBatch Read(string channel, ChannelProgress progress, int limit)
        {
            Channels.Add(channel);
            return new SourceBatch([]);
        }
    }

    [Fact]
    public void CollectionSkipsChannelsExcludedByTheWorkstationPolicy()
    {
        var policy = WorkstationPolicy.Parse(new JsonObject
        {
            ["allow_event_ids"] = new JsonArray(1102, 4624, 4625, 4698, 4732, 4733, 5001, 5010, 5012, 7036, 7040, 7045),
            ["families"] = new JsonObject { ["processes"] = false, ["usb"] = false },
        });
        var source = new RecordingSource();
        var module = new WorkstationsModule(Helpers.HostId, policy, source);
        CapturedPosition? position = null;
        for (var i = 0; i < 4; i++)
        {
            var sample = module.Collect(position, Helpers.Now).Sample!;
            position = new CapturedPosition(sample.Generation, sample.CursorAfter);
        }

        Assert.Equal(["Security", "System", "Microsoft-Windows-Windows Defender/Operational", "Security"], source.Channels);
    }

    [Fact]
    public void ProtectionSnapshotSurvivesWhenItsEventsAreFilteredOut()
    {
        var policy = WorkstationPolicy.Parse(new JsonObject
        {
            ["allow_event_ids"] = new JsonArray(4624),
            ["families"] = new JsonObject { ["processes"] = false, ["usb"] = false },
        });
        var source = new RecordingSource();
        var module = new WorkstationsModule(Helpers.HostId, policy, source);
        var security = module.Collect(null, Helpers.Now).Sample!;
        var protection = module.Collect(new CapturedPosition(security.Generation, security.CursorAfter), Helpers.Now).Sample!;

        Assert.Equal(["Security", "Microsoft-Windows-Windows Defender/Operational"], source.Channels);
        Assert.NotNull(protection.Payload["context"]?["workstations"]?["protection_state"]);
    }

    private static EventRow Native(int id, long recordId, string channel, string provider, params (string, string)[] fields)
    {
        System.Xml.Linq.XNamespace ns = EventXml.Namespace;
        var root = new System.Xml.Linq.XElement(ns + "Event",
            new System.Xml.Linq.XElement(ns + "System", new System.Xml.Linq.XElement(ns + "Provider", new System.Xml.Linq.XAttribute("Name", provider)),
                new System.Xml.Linq.XElement(ns + "EventID", id), new System.Xml.Linq.XElement(ns + "EventRecordID", recordId),
                new System.Xml.Linq.XElement(ns + "Channel", channel)),
            new System.Xml.Linq.XElement(ns + "EventData", fields.Select(f => new System.Xml.Linq.XElement(ns + "Data", new System.Xml.Linq.XAttribute("Name", f.Item1), f.Item2))));
        return new(root.ToString(), "bookmark-" + recordId);
    }

    [Fact]
    public void MalformedRecordDoesNotBlockTheNextWorkstationEvent()
    {
        var sample = CollectSecurity(new EventRow("<private-fragment", "bookmark-1", 1),
            Native(4624, 2, "Security", WorkstationPolicy.Providers[0]));
        Assert.Equal(1, sample.FilteredCount);
        var marker = Assert.Single(sample.Payload["context"]!["workstations"]!["malformed_records"]!.AsArray())!;
        Assert.Equal("malformed", marker["reason"]!.GetValue<string>());
        Assert.Equal(1L, marker["record_id"]!.GetValue<long>());
        Assert.Equal(2L, Assert.Single(sample.Payload["records"]!.AsArray())!["record_id"]!.GetValue<long>());
        Assert.Equal("bookmark-2", JsonNode.Parse(sample.CursorAfter.Token)!["channels"]!["Security"]!["bookmark"]!.GetValue<string>());
        Assert.DoesNotContain("private-fragment", sample.Payload.ToJsonString());
    }

    [Fact]
    public void OversizedRecordDoesNotBlockFollowingRecord()
    {
        var sample = CollectSecurity(
            Native(4624, 1, "Security", WorkstationPolicy.Providers[0], ("Fixture", new string('x', 44 * 1024))),
            Native(4624, 2, "Security", WorkstationPolicy.Providers[0]));

        var marker = Assert.Single(sample.Payload["context"]!["workstations"]!["oversized_records"]!.AsArray())!.AsObject();
        Assert.Equal("Security", marker["channel"]!.GetValue<string>());
        Assert.Equal(1L, marker["record_id"]!.GetValue<long>());
        Assert.Equal(4624, marker["event_id"]!.GetValue<int>());
        Assert.Null(marker["time_created"]);
        Assert.True(marker["size"]!.GetValue<int>() > 40 * 1024);
        Assert.False(marker.ContainsKey("payload"));
        Assert.Equal(2, Assert.Single(sample.Payload["records"]!.AsArray())!["record_id"]!.GetValue<int>());
        Assert.Equal("bookmark-2", JsonNode.Parse(sample.CursorAfter.Token)!["channels"]!["Security"]!["bookmark"]!.GetValue<string>());
        Assert.Equal("gap", sample.ContinuityState);
        Assert.Equal(1L, sample.FilteredCount);
        Assert.Null(sample.LostCount);
    }

    [Fact]
    public void RecordAtTheByteBudgetIsSentWhole()
    {
        EventRow Row(string value) => Native(4624, 1, "Security", WorkstationPolicy.Providers[0], ("Fixture", value));
        var baseline = CollectSecurity(Row("x"));
        // Both the XML and the parsed properties contain the field.
        int extraBytes = 40 * 1024 - CanonicalJson.Length(baseline.Payload["records"]!);
        string filler = new('x', extraBytes / 2 + 1);
        var raw = Row(filler);
        if (extraBytes % 2 != 0)
            raw = raw with { Xml = raw.Xml + " " };
        var sample = CollectSecurity(raw);

        Assert.Equal(40 * 1024, CanonicalJson.Length(sample.Payload["records"]!));
        Assert.Equal(raw.Xml, Assert.Single(sample.Payload["records"]!.AsArray())!["payload"]!["xml"]!.GetValue<string>());
        Assert.Equal("not_proven", sample.ContinuityState);
    }

    private static Sample CollectSecurity(params EventRow[] rows) =>
        new WorkstationsModule(Helpers.HostId, WorkstationPolicy.Parse(new()), new RowsSource(rows.ToList()))
            .Collect(null, Helpers.Now).Sample!;

    [Theory]
    [InlineData(7036)]
    [InlineData(7040)]
    public void OnlyProtectionServicesAndExactPolicyNamesAreCollected(int id)
    {
        var source = new RowsSource([
            Native(id, 1, "System", "Service Control Manager", ("param1", "Spooler")),
            Native(id, 2, "System", "Service Control Manager", ("param1", "SLI Agent .NET")),
            Native(id, 3, "System", "Service Control Manager", ("param1", "Fixture Backup")),
            Native(id, 4, "System", "Service Control Manager", ("param1", "WinDefend-extra"))]);
        var policy = WorkstationPolicy.Parse(new JsonObject { ["protected_services"] = new JsonArray("Fixture Backup") });
        var sample = new WorkstationsModule(Helpers.HostId, policy, source).Collect(null, Helpers.Now, "System").Sample!;
        Assert.Equal(2, sample.Payload["records"]!.AsArray().Count);
        Assert.Equal(2, sample.FilteredCount);
        Assert.Equal("1.1.0", sample.ModuleVersion);
    }

    [Fact]
    public void SecurityLogClearUsesItsNativeEventlogProvider()
    {
        var source = new RowsSource([Native(1102, 1, "Security", "Microsoft-Windows-Eventlog"),
            Native(1102, 2, "Security", "Microsoft-Windows-Security-Auditing")]);
        var sample = new WorkstationsModule(Helpers.HostId, WorkstationPolicy.Parse(new()), source).Collect(null, Helpers.Now).Sample!;
        Assert.Single(sample.Payload["records"]!.AsArray());
        Assert.Equal(1, sample.FilteredCount);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void NativeProcessCommandLineIsCollectedOnlyWhenEnabledAndBoundedBeforeSigning(bool includeCommand)
    {
        const string provider = "Microsoft-Windows-Security-Auditing";
        string original = "<&" + new string('界', 700);
        string expected = includeCommand ? original[..342] : "";
        var policy = WorkstationPolicy.Parse(new JsonObject { ["allow_event_ids"] = new JsonArray(4688, 6416) });
        var source = new RowsSource([
            Native(4688, 1, "Security", provider, ("CommandLine", original)),
            Native(6416, 2, "Security", provider, ("DeviceId", @"USBSTOR\Fixture")),
        ]);
        var collector = new WorkstationsModule(Helpers.HostId, policy, source, includeProcessCommandLine: includeCommand);
        var sample = collector.Collect(null, Helpers.Now).Sample!;
        var rows = sample.Payload["records"]!.AsArray();
        Assert.Equal(2, rows.Count);
        var process = rows[0]!["payload"]!;
        string xml = process["xml"]!.GetValue<string>();
        System.Xml.Linq.XNamespace ns = EventXml.Namespace;
        Assert.Equal(expected, Assert.Single(EventXml.ParseBounded(xml).Descendants(ns + "Data")).Value);
        Assert.Equal(includeCommand ? expected : null, process["properties"]![0]?.GetValue<string>());
        Assert.Equal(includeCommand, xml.Contains("&lt;&amp;", StringComparison.Ordinal));
        Assert.Equal(6416, rows[1]!["payload"]!["event_id"]!.GetValue<int>());
    }

    [Fact]
    public void WindowsProcessSignatureEvidenceBindsTheMeasuredFileToTheEmittedEvent()
    {
        if (!OperatingSystem.IsWindows()) return;
        var folder = Directory.CreateTempSubdirectory("sli-workstation-signature-");
        try
        {
            string path = Path.Combine(folder.FullName, "fixture.exe");
            File.Copy(typeof(WorkstationsModuleTests).Assembly.Location, path);
            const string provider = "Microsoft-Windows-Security-Auditing";
            var raw = Native(4688, 1, "Security", provider, ("NewProcessName", path), ("CommandLine", "fixture.exe"));
            var root = EventXml.ParseBounded(raw.Xml);
            System.Xml.Linq.XNamespace ns = EventXml.Namespace;
            var now = DateTimeOffset.UtcNow.AddSeconds(1);
            root.Element(ns + "System")!.Add(new System.Xml.Linq.XElement(ns + "TimeCreated",
                new System.Xml.Linq.XAttribute("SystemTime", now.ToString("O", System.Globalization.CultureInfo.InvariantCulture))));
            var source = new RowsSource([raw with { Xml = root.ToString() }]);
            var sample = new WorkstationsModule(Helpers.HostId, WorkstationPolicy.Parse(new()), source, collectExecutableEvidence: true)
                .Collect(null, now).Sample!;
            var capsule = Assert.Single(sample.Payload["context"]!["workstations"]!["process_signatures"]!.AsArray())!;
            Assert.Equal(1L, capsule["record_id"]!.GetValue<long>());
            Assert.Equal(path, capsule["path"]!.GetValue<string>());
            Assert.Equal("unsigned", capsule["measurement"]!["status"]!.GetValue<string>());
            Assert.Null(capsule["measurement"]!["signer_sha256"]);
            string finalXml = sample.Payload["records"]![0]!["payload"]!["xml"]!.GetValue<string>();
            Assert.Equal(Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(finalXml))),
                capsule["source_sha256"]!.GetValue<string>());
        }
        finally
        {
            File.Delete(Path.Combine(folder.FullName, "fixture.exe"));
            folder.Delete();
        }
    }

    [Fact]
    public void WorkstationNativeFilterIncludesAssignedEventsAndKeepsTheSavedAnchor()
    {
        var policy = WorkstationPolicy.Parse(new JsonObject { ["allow_event_ids"] = new JsonArray(4624, 4688, 6416) });
        var query = EventQueries.BuildWorkstation("Security", new ChannelProgress(31, "saved", Helpers.HostId), policy);
        Assert.Contains("EventID=4624", query);
        Assert.Contains("EventID=4688", query);
        Assert.Contains("EventID=6416", query);
        Assert.Contains("EventRecordID=31", query);
        Assert.DoesNotContain("EventID=4625", query);
    }

    [Fact]
    public void ScriptQuotaCannotBeRaisedAndSurvivesRestart()
    {
        var channel = WorkstationPolicy.Channels[6];
        var policy = WorkstationPolicy.Parse(new JsonObject { ["rate_limits"] = new JsonObject { ["4104"] = 1000 } });
        var first = new WorkstationsModule(Helpers.HostId, policy, new RowsSource(Enumerable.Range(1, 12)
            .Select(i => Native(4104, i, channel, "Microsoft-Windows-PowerShell", ("ScriptBlockText", "fixture"))).ToList()))
            .Collect(null, Helpers.Now, channel).Sample!;
        Assert.Equal(10, first.Payload["records"]!.AsArray().Count);
        Assert.Equal(2, first.LostCount);
        var second = new WorkstationsModule(Helpers.HostId, policy, new RowsSource([Native(4104, 13, channel, "Microsoft-Windows-PowerShell", ("ScriptBlockText", "fixture"))]))
            .Collect(new(first.Generation, first.CursorAfter), Helpers.Now, channel).Sample!;
        Assert.Empty(second.Payload["records"]!.AsArray());
        Assert.Equal(1, second.LostCount);
        Assert.Equal("gap", second.ContinuityState);
    }

    [Theory]
    [InlineData("x")]
    [InlineData("Я")]
    [InlineData("😀")]
    [InlineData("<&\"")]
    public void LongScriptIsTruncatedInXmlAndProperties(string token)
    {
        var channel = WorkstationPolicy.Channels[6];
        var text = string.Concat(Enumerable.Repeat(token, 30000));
        var source = new RowsSource([Native(4104, 1, channel, "Microsoft-Windows-PowerShell", ("ScriptBlockText", text))]);
        var sample = new WorkstationsModule(Helpers.HostId, WorkstationPolicy.Parse(new()), source).Collect(null, Helpers.Now, channel).Sample!;
        var row = sample.Payload["records"]![0]!["payload"]!;
        System.Xml.Linq.XNamespace ns = EventXml.Namespace;
        var data = EventXml.ParseBounded(row["xml"]!.GetValue<string>()).Descendants(ns + "Data").ToDictionary(e => e.Attribute("Name")!.Value, e => e.Value);
        Assert.True(System.Text.Encoding.UTF8.GetByteCount(data["ScriptBlockText"]) <= 8192);
        Assert.StartsWith(data["ScriptBlockText"], text, StringComparison.Ordinal);
        Assert.Equal("true", data["ScriptBlockTextTruncated"]);
        Assert.Equal(data["ScriptBlockText"], row["properties"]![0]!.GetValue<string>());
        Assert.True(CanonicalJson.ToBytes(sample.Payload).Length < 44 * 1024);
    }

    public static TheoryData<string> Names()
    {
        var data = new TheoryData<string>();
        foreach (var item in Vectors.Load("workstations-scenarios.json").AsArray()) data.Add(item!["name"]!.GetValue<string>());
        return data;
    }

    [Theory]
    [MemberData(nameof(Names))]
    public void ReproducesThePythonWorkstationCollector(string name)
    {
        var scenario = Vectors.Load("workstations-scenarios.json").AsArray().Single(item => item!["name"]!.GetValue<string>() == name)!;
        var source = new ScriptedSource();
        var module = new WorkstationsModule(scenario["host_id"]!.GetValue<string>(), WorkstationPolicy.Parse(scenario["config"]!.AsObject()), source);
        CapturedPosition? position = null;
        foreach (var step in scenario["steps"]!.AsArray())
        {
            source.Script = step!["reader"]!.AsObject();
            var result = module.Collect(position, Iso8601.ParseUtc(step["now"]!.GetValue<string>()));
            var sample = result.Sample!;
            Assert.Equal(step["payload_canonical"]!.GetValue<string>(), CanonicalJson.Serialize(sample.Payload));
            Assert.Equal(CanonicalJson.Serialize(step["cursor_before"]), CanonicalJson.Serialize(sample.CursorBefore.ToJson()));
            Assert.Equal(CanonicalJson.Serialize(step["cursor_after"]), CanonicalJson.Serialize(sample.CursorAfter.ToJson()));
            Assert.Equal(step["continuity_state"]!.GetValue<string>(), sample.ContinuityState);
            Assert.Equal(step["filtered_count"]!.GetValue<long>(), sample.FilteredCount);
            Assert.Equal(step["lost_count"]?.GetValue<long>(), sample.LostCount);
            Assert.Equal(step["catch_up_channel"]?.GetValue<string>(), result.CatchUpChannel);
            position = new(sample.Generation, sample.CursorAfter);
        }
    }
}
