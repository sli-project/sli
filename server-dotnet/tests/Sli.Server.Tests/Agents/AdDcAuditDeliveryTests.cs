using System.Text.Json.Nodes;
using System.Xml.Linq;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Ingress;
using Sli.Server.Storage.Direct;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class AdDcAuditDeliveryTests
{
    private const string Source = "fixture-dc.example.test";
    private const string Host = "6f1c2d3e-4a5b-4c6d-8e7f-0a1b2c3d4e5f";
    private const string Audit = "Microsoft-Windows-Security-Auditing";
    private const string EventLog = "Microsoft-Windows-Eventlog";
    private const string Sid = "S-1-5-21-100000001-200000002-300000003-1001";
    private static readonly XNamespace Event = EventXml.Namespace;
    private static readonly XNamespace Log = "http://manifests.microsoft.com/win/2004/08/windows/eventlog";
    private static readonly DateTimeOffset Now = new(2026, 12, 13, 12, 0, 0, TimeSpan.Zero);

    [Theory]
    [InlineData(2095, "Directory Service", "Microsoft-Windows-ActiveDirectory_DomainService", null, null)]
    [InlineData(1988, "Directory Service", "Microsoft-Windows-ActiveDirectory_DomainService", null, null)]
    [InlineData(2042, "Directory Service", "Microsoft-Windows-ActiveDirectory_DomainService", null, null)]
    [InlineData(2087, "Directory Service", "Microsoft-Windows-ActiveDirectory_DomainService", null, null)]
    [InlineData(2088, "Directory Service", "Microsoft-Windows-ActiveDirectory_DomainService", null, null)]
    [InlineData(4012, "DFS Replication", "DFSR", null, null)]
    [InlineData(2213, "DFS Replication", "DFSR", null, null)]
    [InlineData(4602, "DFS Replication", "DFSR", null, null)]
    [InlineData(4604, "DFS Replication", "DFSR", null, null)]
    [InlineData(4930, "Security", Audit, "StatusCode", "0")]
    [InlineData(104, "System", EventLog, "Channel", "Application")]
    [InlineData(104, "System", EventLog, "Channel", "Security")]
    [InlineData(1104, "Security", EventLog, null, null)]
    [InlineData(1108, "Security", EventLog, "PublisherID", Audit)]
    [InlineData(4612, "Security", Audit, "AuditsDiscarded", "17")]
    [InlineData(4616, "Security", Audit, "PreviousTime", "2026-12-13T11:25:00Z")]
    [InlineData(4621, "Security", Audit, "CrashOnAuditFailValue", "2")]
    [InlineData(4702, "Security", Audit, "TaskName", @"\ReportInventory")]
    [InlineData(4704, "Security", Audit, "PrivilegeList", "SeBackupPrivilege")]
    [InlineData(4705, "Security", Audit, "TargetSid", Sid)]
    [InlineData(4794, "Security", Audit, "Status", "0x0")]
    [InlineData(4865, "Security", Audit, "ForestRoot", "forest.example.test")]
    [InlineData(4866, "Security", Audit, "DnsName", "old.forest.example.test")]
    [InlineData(4867, "Security", Audit, "TopLevelName", "forest.example.test")]
    [InlineData(4906, "Security", Audit, "CrashOnAuditFailValue", "0")]
    [InlineData(4907, "Security", Audit, "ObjectName", @"\REGISTRY\MACHINE\Example")]
    [InlineData(4912, "Security", Audit, "TargetUserSid", Sid)]
    [InlineData(1102, "Security", EventLog, "channel", "Security")]
    [InlineData(4104, "Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-PowerShell", "ScriptBlockText", "Get-Date")]
    [InlineData(140, "Microsoft-Windows-TaskScheduler/Operational", "Microsoft-Windows-TaskScheduler", "TaskName", "ReportInventory")]
    [InlineData(4016, "DNS Server", "Microsoft-Windows-DNS-Server-Service", "ErrorCode", "1460")]
    public void AgentAndServerPreserveTheAdmittedNativeEvent(int id, string channel, string provider, string? field, string? value)
    {
        var xml = Native(id, channel, provider, 1, field, value);
        var wrongProvider = Native(id, channel, "Fixture-Incorrect-Provider", 2, field, value);
        var rows = Receive(channel, xml, wrongProvider);
        var native = Assert.IsType<JsonObject>(Assert.Single(rows));
        Assert.Equal(xml, native["xml"]!.GetValue<string>());
        var direct = Direct4624Projection.Create(native);
        Assert.Equal(id, direct.EventKind);
        Assert.Equal(channel, direct.Channel);
        Assert.Equal(provider, direct.Provider);
        var compact = Assert.IsType<ShortEventRow>(ShortEventRow.Create(500, 7, native, direct, 17));
        Assert.Equal(id == 4104 ? "summary" : "fact", compact.Layer);
        if (id is 4602 or 4604)
        {
            var scope = new PasswordScope(Guid.Empty.ToString(), AdDcModule.ModuleId, "dc", "v1", "");
            var observation = new DetectionRow(new DetectionRef(scope, "core_event", "500", new string('a', 64)),
                Now, id, Source, new JsonObject()) { Channel = channel, Provider = provider };
            Assert.Null(DcAuditEvents.Match(observation));
        }
        if (field is not null) Assert.Equal(value, compact.Fields[field]);
        if (id == 4702) {
            Assert.Contains("ReportInventory.exe", direct.Data["TaskContentNew"]);
            Assert.Equal("ReportInventory.exe", compact.Fields["task_command"]);
        }
        if (id == 4616) {
            Assert.Equal("2026-12-13T11:27:00Z", compact.Fields["NewTime"]);
            Assert.Equal(Sid, compact.Fields["SubjectUserSid"]);
            Assert.Equal("ClockService.exe", compact.Fields["ProcessName"]);
        }
    }

    [Fact]
    public void Legacy_controller_read_and_filtered_checkpoint_both_pass_ingress()
    {
        var logon = EventXml.ParseBounded(Native(4624, "Security", Audit, 1, "TargetLogonId", "0x3e7"));
        foreach (var (name, value) in new[] { ("TargetUserName", "fixture-dc$"), ("TargetUserSid", Sid),
            ("TargetDomainName", "EXAMPLE"), ("LogonType", "5"), ("IpAddress", "-") })
            logon.Element(Event + "EventData")!.Add(new XElement(Event + "Data", new XAttribute("Name", name), value));
        var root = EventXml.ParseBounded(Native(4662, "Security", Audit, 2, "ObjectName",
            "CN=BCKUPKEY_PREFERRED,CN=System,DC=example,DC=test"));
        foreach (var (name, value) in new[] { ("SubjectUserName", "fixture-dc$"), ("SubjectUserSid", Sid),
            ("SubjectDomainName", "EXAMPLE"), ("SubjectLogonId", "0x3e7"), ("ObjectType", "secret"), ("AccessMask", "0x10") })
            root.Element(Event + "EventData")!.Add(new XElement(Event + "Data", new XAttribute("Name", name), value));
        var source = new FixedSource(_ => [root.ToString(SaveOptions.DisableFormatting)]);
        var catalog = EventCatalog.Load();
        var config = new JsonObject { ["source_name"] = Source, ["connect_address"] = Source, ["allow_event_ids"] = new JsonArray(4662) };
        var policy = AgentAdDcValidator.NormalizePolicy(config, false);
        Sample Capture(LocalController? dc, DcLogonSessions? sessions = null) => new AdDcModule(Host,
            AdDcConfig.Parse(config, catalog), source, catalog, localController: () => dc, sessions: sessions)
            .Collect(null, Now, "Security").Sample!;
        var legacy = Capture(null);
        Assert.Single(AgentAdDcValidator.Validate(Bind(legacy, 1), legacy.Payload, policy, Source));
        var controller = new LocalController(Sid, Source, "EXAMPLE");
        var unconfirmed = Capture(controller);
        Assert.Single(AgentAdDcValidator.Validate(Bind(unconfirmed, 1), unconfirmed.Payload, policy, Source));
        var current = Capture(controller, new DcLogonSessions((_, _, _, _) => logon.ToString(SaveOptions.DisableFormatting)));
        Assert.Empty(AgentAdDcValidator.Validate(Bind(current, 1), current.Payload, policy, Source));
        Assert.Equal(1, current.FilteredCount);
        Assert.Equal(2, DcCursor.Parse(current.CursorAfter).Progress["Security"].RecordId);
    }

    [Fact]
    public void Backup_key_guid_matches_only_after_discovery_and_survives_packet_revalidation()
    {
        var key = Guid.NewGuid();
        string Read(Guid id, int record)
        {
            var root = EventXml.ParseBounded(Native(4662, "Security", Audit, record, "ObjectName", $"%{id:B}"));
            var data = root.Element(Event + "EventData")!;
            foreach (var (name, value) in new[] { ("SubjectUserName", "operator"), ("ObjectType", "secret"),
                ("AccessMask", "0x110"), ("BackupKeyGuid", id.ToString("D")) })
                data.Add(new XElement(Event + "Data", new XAttribute("Name", name), value));
            return root.ToString(SaveOptions.DisableFormatting);
        }
        var other = Guid.NewGuid();
        var source = new FixedSource(_ => [Read(key, 1), Read(other, 2)]);
        var catalog = EventCatalog.Load();
        var config = new JsonObject { ["source_name"] = Source, ["connect_address"] = Source, ["allow_event_ids"] = new JsonArray(4662) };
        var policy = AgentAdDcValidator.NormalizePolicy(config, false);
        Sample Capture(HashSet<Guid> keys) => new AdDcModule(Host, AdDcConfig.Parse(config, catalog), source, catalog, keys)
            .Collect(null, Now, "Security").Sample!;
        Assert.Empty(Capture([]).Payload["records"]!.AsArray());
        var sample = Capture([key]);
        Assert.Single(AgentAdDcValidator.Validate(Bind(sample, 1), sample.Payload, policy, Source));
        var row = Assert.IsType<JsonObject>(Assert.Single(AgentAdDcValidator.RevalidateAdmitted(Bind(sample, 1), sample.Payload, Source)));
        var context = sample.Payload["context"]!["ad_dc"]!;
        var keys = DcBackupKeyAudit.ReadInventory(context[DcBackupKeyAudit.Inventory]);
        var projection = Direct4624Projection.Create(row);
        Assert.Null(ShortEventRow.Create(500, 7, row, projection));
        var compact = Assert.IsType<ShortEventRow>(ShortEventRow.Create(500, 7, row, projection, backupKeys: keys));
        var fields = System.Text.Json.JsonSerializer.SerializeToNode(compact.Fields)!.AsObject();
        fields["SubjectUserName"] = "operator";
        var scope = new PasswordScope(Guid.Empty.ToString(), AdDcModule.ModuleId, "dc", "v1", "");
        var detected = new DetectionRow(new DetectionRef(scope, "core_event", "500", new string('a', 64)),
            Now, 4662, Source, fields) { Channel = "Security", Provider = Audit };
        Assert.Equal(DcAuditEvents.BackupKey, DcAuditEvents.Match(detected)?.Rule);
        fields["ObjectName"] = $"%{other:B}";
        Assert.Null(DcAuditEvents.Match(detected));
        context[DcBackupKeyAudit.Inventory] = DcBackupKeyAudit.Report([other]);
        Assert.Throws<ProtocolException>(() => AgentAdDcValidator.Validate(Bind(sample, 1), sample.Payload, policy, Source));
    }

    [Fact]
    public void Host_integrity_requires_explicit_live_collection_and_discards_private_data_on_both_profiles()
    {
        const string hidden = "hidden-native-integrity-fixture";
        const string classId = "45fa8d6b-f2b7-4642-ae40-2475f0c90350";
        string NativeIntegrity(int id, int record, string provider = Audit)
        {
            var root = EventXml.ParseBounded(Native(id, "Security", provider, record, "FileName", hidden));
            root.Element(Event + "System")!.Add(new XElement(Event + "Version", 0),
                new XElement(Event + "Security", new XAttribute("UserID", Sid)));
            var data = root.Element(Event + "EventData")!;
            foreach (var (key, value) in new[] { ("SubjectUserName", hidden), ("DeviceId", hidden), ("TestSigning", "%%1843"),
                ("KernelDebug", "%%1842"), ("ClassId", classId), ("HypervisorDebug", hidden) })
                data.Add(new XElement(Event + "Data", new XAttribute("Name", key), value));
            return root.ToString(SaveOptions.DisableFormatting);
        }

        var ids = new JsonArray(HostIntegrityAudit.EventIds.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
        var raw = HostIntegrityAudit.EventIds.Select((id, i) => NativeIntegrity(id, i + 1))
            .Append(NativeIntegrity(4826, 5, "Synthetic-Wrong-Provider")).ToArray();
        var source = new FixedSource(_ => raw);
        var catalog = EventCatalog.Load();
        var config = new JsonObject { ["source_name"] = Source, ["connect_address"] = Source };
        Sample Capture() => new AdDcModule(Host, AdDcConfig.Parse(config, catalog), source, catalog).Collect(null, Now, "Security").Sample!;
        Assert.Empty(Capture().Payload["records"]!.AsArray());

        config["allow_event_ids"] = ids.DeepClone();
        var signed = AgentAdDcValidator.NormalizePolicy(config, false);
        var history = config.DeepClone().AsObject();
        history["history_before_utc"] = "2026-12-13T12:00:00Z";
        Assert.Throws<ArgumentException>(() => AgentAdDcValidator.NormalizePolicy(history, true));
        var saved = Capture();
        Assert.Equal(1, saved.FilteredCount);
        var accepted = AgentAdDcValidator.Validate(Bind(saved, 1), saved.Payload, signed, Source);
        Assert.Equal(HostIntegrityAudit.EventIds.Length, AgentAdDcValidator.RevalidateAdmitted(Bind(saved, 1), saved.Payload, Source).Count);
        Assert.DoesNotContain(hidden, saved.Payload.ToJsonString());
        Assert.DoesNotContain(Sid, saved.Payload.ToJsonString());
        foreach (var row in accepted.OfType<JsonObject>())
        {
            var projected = Direct4624Projection.Create(row);
            var compact = Assert.IsType<ShortEventRow>(ShortEventRow.Create(500, 7, row, projected, 17));
            Assert.Null(compact.Actor);
            Assert.Null(compact.Target);
            if (projected.EventKind == 4826) Assert.Equal("%%1843", compact.Fields["TestSigning"]);
            if (projected.EventKind == 5038) Assert.Empty(compact.Fields);
            if (projected.EventKind is 6423 or 6424) Assert.Equal(classId, compact.Fields["ClassId"]);
        }
        saved.Payload["records"]![0]!["payload"] = EventXml.Parse(raw[0], Source, Source, "Security");
        Assert.Throws<ProtocolException>(() => AgentAdDcValidator.Validate(Bind(saved, 1), saved.Payload, signed, Source));

        var ordinary = new WorkstationsModule(Host, WorkstationPolicy.Parse(new JsonObject()), source).Collect(null, Now, "Security").Sample!;
        Assert.Empty(ordinary.Payload["records"]!.AsArray());
        var workstationPolicy = WorkstationPolicy.Parse(new JsonObject { ["allow_event_ids"] = ids });
        var station = new WorkstationsModule(Host, workstationPolicy, source).Collect(null, Now, "Security").Sample!;
        var workstationRows = new JsonArray(station.Payload["records"]!.AsArray().Select(item => item!["payload"]!.DeepClone()).ToArray());
        var context = station.Payload["context"]!["workstations"]!.AsObject();
        Assert.Equal(HostIntegrityAudit.EventIds.Length, workstationRows.Count);
        Assert.DoesNotContain(hidden, station.Payload.ToJsonString());
        AgentWorkstationEvidence.Validate(workstationRows, context, workstationPolicy, "Security", WorkstationsModule.ModuleVersion, Iso8601.Format(Now));
        workstationRows[0] = EventXml.Parse(raw[0], Host, "localhost", "Security");
        Assert.Throws<ArgumentException>(() => AgentWorkstationEvidence.Validate(workstationRows, context, workstationPolicy, "Security",
            WorkstationsModule.ModuleVersion, Iso8601.Format(Now)));
    }

    [Fact]
    public void Dpapi_keeps_only_system_metadata_and_rejects_extra_data_or_missing_opt_in()
    {
        var raw = Enumerable.Range(1, 4).Select(i =>
        {
            var root = EventXml.ParseBounded(Native(i == 1 ? 4692 : 4693, "Security", i == 4 ? "Other" : Audit, i, "Example", "hidden-marker"));
            root.Element(Event + "System")!.Add(new XElement(Event + "Version", i == 3 ? 1 : 0),
                new XElement(Event + "Security", new XAttribute("UserID", Sid)));
            return root.ToString(SaveOptions.DisableFormatting);
        }).ToArray();
        var source = new FixedSource(_ => raw);
        var catalog = EventCatalog.Load();
        var config = new JsonObject { ["source_name"] = Source, ["connect_address"] = Source };
        Sample Capture() => new AdDcModule(Host, AdDcConfig.Parse(config, catalog), source, catalog)
            .Collect(null, Now, "Security").Sample!;
        var legacy = AgentAdDcValidator.NormalizePolicy(config, false);
        Assert.Empty(Capture().Payload["records"]!.AsArray());
        config["allow_event_ids"] = new JsonArray(4692,4693);
        var policy = AgentAdDcValidator.NormalizePolicy(config, false);
        var history = config.DeepClone().AsObject();
        history["history_before_utc"] = "2026-12-13T12:00:00Z";
        Assert.Throws<ArgumentException>(() => AgentAdDcValidator.NormalizePolicy(history, true));
        var sample = Capture();
        Assert.Equal(2, sample.FilteredCount);
        Assert.DoesNotContain("hidden-marker", sample.Payload.ToJsonString());
        Assert.DoesNotContain(Sid, sample.Payload.ToJsonString());
        var rows = AgentAdDcValidator.Validate(Bind(sample, 1), sample.Payload, policy, Source);
        Assert.Equal(2, rows.Count);
        Assert.Equal(2, AgentAdDcValidator.RevalidateAdmitted(Bind(sample, 1), sample.Payload, Source).Count);
        foreach (var row in rows.OfType<JsonObject>())
        {
            Assert.Null(row["user_id"]);
            Assert.Null(row["machine_name"]);
            Assert.Empty(row["properties"]!.AsArray());
            Assert.Equal(DcDpapiAudit.Success, row["keywords"]!.ToString());
            var projection = Direct4624Projection.Create(row);
            var compact = Assert.IsType<ShortEventRow>(ShortEventRow.Create(500, 7, row, projection, 17));
            Assert.Empty(compact.Fields);
            Assert.Null(compact.Actor);
            Assert.Null(compact.Target);
        }
        Assert.Throws<ProtocolException>(() => AgentAdDcValidator.Validate(Bind(sample, 1), sample.Payload, legacy, Source));
        Assert.Throws<ProtocolException>(() => AgentAdDcValidator.Validate(Bind(sample, 1), sample.Payload, null, Source));
        sample.Payload["records"]![0]!["payload"] = EventXml.Parse(raw[0], Source, Source, "Security");
        Assert.Throws<ProtocolException>(() => AgentAdDcValidator.Validate(Bind(sample, 1), sample.Payload, policy, Source));
        Assert.Throws<ProtocolException>(() => AgentAdDcValidator.RevalidateAdmitted(Bind(sample, 1), sample.Payload, Source));
    }

    [Fact]
    public void Kerberos_certificate_events_require_opt_in_and_admission_rejects_the_unreduced_body()
    {
        const string channel = DcKerberosCertificateAudit.Channel;
        const string provider = DcKerberosCertificateAudit.Provider;
        const string privateMarker = "private-certificate-fixture";
        var ids = DcKerberosCertificateAudit.EventIds;
        var raw = ids.Select((id, offset) =>
        {
            var xml = EventXml.ParseBounded(Native(id, channel, provider, offset + 1, "CertificateThumbprint", privateMarker));
            xml.Element(Event + "System")!.Add(new XElement(Event + "Level", id == 39 ? 3 : 2),
                new XElement(Event + "Security", new XAttribute("UserID", Sid)));
            xml.Element(Event + "EventData")!.Add(new XElement(Event + "Data", new XAttribute("Name", "CertificateSubject"), privateMarker));
            return xml.ToString(SaveOptions.DisableFormatting);
        }).ToArray();
        var ordinary = new JsonObject
        {
            ["source_name"] = Source, ["connect_address"] = Source,
            ["channels"] = new JsonObject { ["Security"] = false, [channel] = true, ["Directory Service"] = false },
        };
        var selected = ordinary.DeepClone().AsObject();
        selected["allow_event_ids"] = new JsonArray(ids.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
        var source = new FixedSource(_ => [.. raw, Native(41, channel, "Microsoft-Windows-Kernel-Power", 4, null, null),
            Native(41, channel, "Kdcsvc", 5, null, null)]);
        var catalog = EventCatalog.Load();
        Sample Capture(JsonObject policy) => new AdDcModule(Host, AdDcConfig.Parse(policy, catalog), source, catalog)
            .Collect(null, Now, channel).Sample!;
        var omitted = Capture(ordinary);
        Assert.Empty(omitted.Payload["records"]!.AsArray());
        Assert.Equal(5, omitted.FilteredCount);
        var sample = Capture(selected);
        Assert.DoesNotContain(privateMarker, sample.Payload.ToJsonString());
        Assert.DoesNotContain(Sid, sample.Payload.ToJsonString());
        Assert.Equal(2, sample.FilteredCount);
        var signedPolicy = AgentAdDcValidator.NormalizePolicy(selected, false);
        var rows = AgentAdDcValidator.Validate(Bind(sample, 1), sample.Payload, signedPolicy, Source);
        Assert.Equal(ids, rows.Select(row => row!["event_id"]!.GetValue<int>()));
        Assert.Equal(ids.Length, AgentAdDcValidator.RevalidateAdmitted(Bind(sample, 1), sample.Payload, Source).Count);
        foreach (var row in rows.OfType<JsonObject>())
        {
            var projection = Direct4624Projection.Create(row);
            var compact = Assert.IsType<ShortEventRow>(ShortEventRow.Create(500, 7, row, projection, 17));
            Assert.Empty(projection.Data);
            Assert.Null(compact.Actor);
            Assert.Equal(projection.EventKind == 39 ? "3" : "2", Assert.Single(compact.Fields).Value);
        }
        var unrestrictedPolicy = AgentAdDcValidator.NormalizePolicy(ordinary, false);
        Assert.Throws<ProtocolException>(() => AgentAdDcValidator.Validate(Bind(sample, 1), sample.Payload, unrestrictedPolicy, Source));
        Assert.Throws<ProtocolException>(() => AgentAdDcValidator.Validate(Bind(sample, 1), sample.Payload, null, Source));
        sample.Payload["records"]![0]!["payload"] = EventXml.Parse(raw[0], Source, Source, channel);
        Assert.Throws<ProtocolException>(() => AgentAdDcValidator.Validate(Bind(sample, 1), sample.Payload, signedPolicy, Source));
        Assert.Throws<ProtocolException>(() => AgentAdDcValidator.RevalidateAdmitted(Bind(sample, 1), sample.Payload, Source));
    }

    [Fact]
    public void DefaultDcPolicyRotatesThroughAllSixChannelsAndTheServerAcceptsTheirRecords()
    {
        var events = new (string Channel, int Id, string Provider)[] {
            ("Security", 1104, EventLog), ("System", 104, EventLog),
            ("Directory Service", 2887, "Microsoft-Windows-ActiveDirectory_DomainService"),
            ("Microsoft-Windows-PowerShell/Operational", 4104, "Microsoft-Windows-PowerShell"),
            ("Microsoft-Windows-TaskScheduler/Operational", 140, "Microsoft-Windows-TaskScheduler"),
            ("DNS Server", 4016, "Microsoft-Windows-DNS-Server-Service")
        };
        var records = events.ToDictionary(item => item.Channel, item => Native(item.Id, item.Channel, item.Provider, 1, null, null));
        var settings = new JsonObject { ["source_name"] = Source, ["connect_address"] = Source };
        var catalog = EventCatalog.Load();
        var config = AdDcConfig.Parse(settings, catalog);
        Assert.Equal(events.Select(item => item.Channel), config.RotationChannels);
        Assert.All(config.Channels.Values, value => Assert.True(value));

        var module = new AdDcModule(Host, config, new FixedSource(channel => [records[channel]]), catalog);
        var policy = AgentAdDcValidator.NormalizePolicy(settings, false);
        CapturedPosition? previous = null;
        long sequence = 1;
        foreach (var item in events)
        {
            var sample = module.Collect(previous, Now).Sample!;
            Assert.Equal("ad-dc", sample.Channel);
            Assert.Equal(item.Channel, sample.Payload["header"]!["channel"]!.GetValue<string>());
            var row = Assert.IsType<JsonObject>(Assert.Single(AgentAdDcValidator.Validate(Bind(sample, sequence++), sample.Payload, policy, Source)));
            Assert.Equal(item.Id, row["event_id"]!.GetValue<int>());
            previous = new CapturedPosition(sample.Generation, sample.CursorAfter);
        }
    }

    [Fact]
    public void LogClearDoesNotTreatAnEventDataOrForeignUserDataChannelAsTheClearedLog()
    {
        var xml = XElement.Parse(Native(104, "System", EventLog, 1, "Channel", "Application"));
        xml.Element(Event + "UserData")!.ReplaceNodes(new XElement(XName.Get("LogFileCleared", "urn:untrusted"),
            new XElement(XName.Get("Channel", "urn:untrusted"), "Application")));
        var native = Assert.IsType<JsonObject>(Assert.Single(Receive("System", xml.ToString(SaveOptions.DisableFormatting))));
        var compact = Assert.IsType<ShortEventRow>(ShortEventRow.Create(500, 7, native, Direct4624Projection.Create(native), 17));
        Assert.Null(compact.Fields["Channel"]);
    }

    [Fact]
    public void Existing_dc_policy_can_exclude_replication_events_without_resetting_its_cursor()
    {
        const string directory = "Directory Service";
        var settings = new JsonObject {
            ["source_name"] = Source, ["connect_address"] = Source,
            ["channels"] = new JsonObject { ["Security"] = false, ["System"] = false, [directory] = true },
            ["allow_event_ids"] = new JsonArray(2887)
        };
        var catalog = EventCatalog.Load();
        var config = AdDcConfig.Parse(settings, catalog);
        Assert.Equal(3, config.RotationChannels.Count);
        var rows = new[] { 2095, 2887 }.Select((id, i) =>
            Native(id, directory, "Microsoft-Windows-ActiveDirectory_DomainService", i + 1, null, null)).ToArray();
        var sample = new AdDcModule(Host, config, new FixedSource(_ => rows), catalog).Collect(null, Now).Sample!;
        Assert.Equal(1, (long)sample.FilteredCount);
        var received = AgentAdDcValidator.Validate(Bind(sample, 1), sample.Payload,
            AgentAdDcValidator.NormalizePolicy(settings, false), Source);
        Assert.Equal(2887, Assert.Single(received)!["event_id"]!.GetValue<int>());
        Assert.Equal(2L, DcCursor.Parse(sample.CursorAfter).Progress[directory].RecordId);
    }

    [Fact]
    public void Dfs_must_be_selected_and_its_cursor_survives_narrowing()
    {
        const string dfs = DcCursor.DfsReplication;
        var catalog = EventCatalog.Load();
        var ordinary = new JsonObject { ["source_name"] = Source, ["connect_address"] = Source };
        Assert.DoesNotContain(dfs, AdDcConfig.Parse(ordinary, catalog).RotationChannels);
        var settings = ordinary.DeepClone().AsObject();
        settings["channels"] = new JsonObject(DcCursor.DfsChannels.Select(name =>
            KeyValuePair.Create<string, JsonNode?>(name, JsonValue.Create(name is "DNS Server" or dfs))));
        var source = new FixedSource(name => [name switch {
            dfs => Native(4012, dfs, "DFSR", 1, "Folder", "SYSVOL Share"),
            "DNS Server" => Native(4016, name, "Microsoft-Windows-DNS-Server-Service", 1, null, null),
            _ => Native(4930, name, Audit, 1, "StatusCode", "0")
        }]);
        var module = new AdDcModule(Host, AdDcConfig.Parse(settings, catalog), source, catalog);
        var dns = module.Collect(null, Now).Sample!;
        var policy = AgentAdDcValidator.NormalizePolicy(settings, false);
        Assert.Single(AgentAdDcValidator.Validate(Bind(dns, 1), dns.Payload, policy, Source));
        Assert.Equal(6, DcCursor.Parse(dns.CursorAfter).Next);
        var sample = module.Collect(new CapturedPosition(dns.Generation, dns.CursorAfter), Now).Sample!;
        var received = AgentAdDcValidator.Validate(Bind(sample, 2), sample.Payload, policy, Source);
        var native = Assert.IsType<JsonObject>(Assert.Single(received));
        var compact = ShortEventRow.Create(51, 1, native, Direct4624Projection.Create(native), 2)!;
        Assert.Equal("true", compact.Fields["Sysvol"]);
        var six = AgentAdDcValidator.NormalizePolicy(ordinary, false);
        Assert.Throws<ProtocolException>(() => AgentAdDcValidator.Validate(Bind(sample, 2), sample.Payload, six, Source));
        var narrowed = new AdDcModule(Host, AdDcConfig.Parse(six, catalog), source, catalog)
            .Collect(new CapturedPosition(sample.Generation, sample.CursorAfter), Now).Sample!;
        Assert.Single(AgentAdDcValidator.Validate(Bind(narrowed, 3), narrowed.Payload, six, Source));
        Assert.Equal("Security", narrowed.Payload["header"]!["channel"]!.GetValue<string>());
        Assert.Equal(1L, DcCursor.Parse(narrowed.CursorAfter).Progress[dfs].RecordId);
    }

    [Theory]
    [InlineData(10031)] [InlineData(10043)] [InlineData(10044)]
    [InlineData(513)] [InlineData(514)] [InlineData(515)] [InlineData(516)]
    [InlineData(517)] [InlineData(518)] [InlineData(519)] [InlineData(520)]
    public void Optional_logs_only_send_minimal_source_fields(int id)
    {
        bool laps = id > 10000;
        string channel = laps ? DcCursor.Laps : DcCursor.DnsAudit;
        string provider = laps ? "Microsoft-Windows-LAPS" : "Microsoft-Windows-DNSServer";
        var native = XElement.Parse(Native(id, channel, provider, 1, laps ? "Password" : "RDATA", "PRIVATE-FIXTURE"));
        var fields = native.Element(Event + "EventData")!;
        fields.Add(new XElement(Event+"Data", new XAttribute("Name", "Zone"), "example.test"),
            new XElement(Event+"Data", new XAttribute("Name","Type"), "1"),
            new XElement(Event+"Data", new XAttribute("Name","AccountName"), "PRIVATE-FIXTURE"));
        var row = Assert.Single(Receive(channel, native.ToString(SaveOptions.DisableFormatting),
            Native(id, channel, "Other", 2, null, null)))!.AsObject();
        Assert.DoesNotContain("PRIVATE-FIXTURE", row.ToJsonString());
        var compact = Assert.IsType<ShortEventRow>(ShortEventRow.Create(500, 7, row, Direct4624Projection.Create(row), 17));
        Assert.Equal(id, compact.Kind);
        Assert.DoesNotContain("PRIVATE-FIXTURE", compact.Method);
        Assert.Null(compact.Actor);
        if (laps) Assert.Empty(compact.Fields);
        else Assert.Equal("example.test", compact.Fields["Zone"]);
    }

    [Fact]
    public void Nine_channel_cursor_survives_narrowing_and_both_queues_reject_unreduced_payloads()
    {
        var catalog = EventCatalog.Load();
        var config = new JsonObject {
            ["source_name"] = Source, ["connect_address"] = Source,
            ["channels"] = new JsonObject(DcCursor.SupportedChannels.Select(name =>
                KeyValuePair.Create<string, JsonNode?>(name, JsonValue.Create(DcCursor.Optional(name)))))
        };
        var source = new FixedSource(name => [name switch {
            DcCursor.Laps => Native(10044,name,"Microsoft-Windows-LAPS",1,"Password","PRIVATE-FIXTURE"),
            DcCursor.DnsAudit => Native(519,name,"Microsoft-Windows-DNSServer",1,"RDATA","PRIVATE-FIXTURE"),
            _ => Native(4930,name,Audit,1,"StatusCode","0")
        }]);
        var module = new AdDcModule(Host, AdDcConfig.Parse(config, catalog), source, catalog);
        var policy = AgentAdDcValidator.NormalizePolicy(config, false);
        var first = module.Collect(null, Now).Sample!;
        Assert.DoesNotContain("PRIVATE-FIXTURE",first.Payload.ToJsonString());
        Assert.Equal(8, DcCursor.Parse(first.CursorAfter).Next);
        Assert.Single(AgentAdDcValidator.Validate(Bind(first,1), first.Payload, policy, Source));
        Assert.Single(AgentAdDcValidator.RevalidateAdmitted(Bind(first,1), first.Payload, Source));
        Assert.Throws<ProtocolException>(() => AgentAdDcValidator.Validate(Bind(first,1), first.Payload, null, Source));
        var next = module.Collect(new CapturedPosition(first.Generation, first.CursorAfter), Now).Sample!;
        Assert.DoesNotContain("PRIVATE-FIXTURE",next.Payload.ToJsonString());
        Assert.Single(AgentAdDcValidator.Validate(Bind(next,2), next.Payload, policy, Source));
        var prior = config.DeepClone().AsObject();
        prior["channels"] = new JsonObject(DcCursor.DfsChannels.Select(name =>
            KeyValuePair.Create<string, JsonNode?>(name, JsonValue.Create(name == "Security"))));
        var older = AgentAdDcValidator.NormalizePolicy(prior, false);
        Assert.Throws<ProtocolException>(() => AgentAdDcValidator.Validate(Bind(next,2), next.Payload, older, Source));
        var narrowed = new AdDcModule(Host, AdDcConfig.Parse(prior,catalog), source, catalog)
            .Collect(new CapturedPosition(next.Generation, next.CursorAfter), Now).Sample!;
        Assert.Single(AgentAdDcValidator.Validate(Bind(narrowed,3), narrowed.Payload, older, Source));
        Assert.Equal(1L, DcCursor.Parse(narrowed.CursorAfter).Progress[DcCursor.DnsAudit].RecordId);
        var raw = Native(10044, DcCursor.Laps, "Microsoft-Windows-LAPS", 1, "Password", "PRIVATE-FIXTURE");
        first.Payload["records"]![0]!["payload"] = EventXml.Parse(raw, Source, Source, DcCursor.Laps);
        Assert.Throws<ProtocolException>(() => AgentAdDcValidator.Validate(Bind(first,1), first.Payload, policy, Source));
        Assert.Throws<ProtocolException>(() => AgentAdDcValidator.RevalidateAdmitted(Bind(first,1), first.Payload, Source));
    }

    [Fact]
    public void Ntlm_audits_are_admitted_by_provider_and_8004_preserves_the_account_and_both_hosts()
    {
        const string ntlm = "Microsoft-Windows-NTLM", netlogon = "Microsoft-Windows-Security-Netlogon";
        var catalog = EventCatalog.Load();
        var settings = new JsonObject {
            ["source_name"] = Source, ["connect_address"] = Source,
            ["channels"] = new JsonObject { ["Security"] = false, ["System"] = false,
                ["Directory Service"] = false, [DcCursor.Ntlm] = true },
            ["allow_event_ids"] = new JsonArray(8001, 8002, 8003, 8004)
        };
        string[] events = [
            Native(8001, DcCursor.Ntlm, ntlm, 1, "ProcessName", "private-fixture"),
            Native(8002, DcCursor.Ntlm, ntlm, 2, null, null),
            Native(8003, DcCursor.Ntlm, ntlm, 3, null, null),
            $"""
            <Event xmlns="{Event}">
              <System>
                <Provider Name="{netlogon}"/><EventID>8004</EventID><Version>0</Version>
                <TimeCreated SystemTime="2026-12-13T11:30:00Z"/><EventRecordID>4</EventRecordID>
                <Channel>{DcCursor.Ntlm}</Channel><Computer>{Source}</Computer>
              </System>
              <EventData>
                <Data Name="SChannelName">\\files.example.test</Data>
                <Data Name="UserName">svc-backup</Data><Data Name="DomainName">EXAMPLE</Data>
                <Data Name="WorkstationName">client</Data><Data Name="SChannelType">2</Data>
                <Data Name="Other">private-fixture</Data>
              </EventData>
            </Event>
            """,
            Native(8004, DcCursor.Ntlm, ntlm, 5, null, null)
        ];
        var sample = new AdDcModule(Host, AdDcConfig.Parse(settings, catalog), new FixedSource(_ => events), catalog)
            .Collect(null, Now).Sample!;
        Assert.DoesNotContain("private-fixture", sample.Payload.ToJsonString());
        var envelope = Bind(sample, 1);
        var rows = AgentAdDcValidator.Validate(envelope, sample.Payload, AgentAdDcValidator.NormalizePolicy(settings, false), Source);
        Assert.Equal([8001, 8002, 8003, 8004], rows.Select(row => row!["event_id"]!.GetValue<int>()));
        var native = AgentAdDcValidator.RevalidateAdmitted(envelope, sample.Payload, Source)[3]!.AsObject();
        var projection = Direct4624Projection.Create(native);
        var compact = Assert.IsType<ShortEventRow>(ShortEventRow.Create(500, 7, native, projection, 17));
        Assert.Equal("fact", compact.Layer);
        Assert.Equal(@"EXAMPLE\svc-backup", compact.Target);
        Assert.Equal("client", compact.Source);
        Assert.Equal(Source, compact.Computer);
        Assert.Equal("files.example.test", compact.Fields["SChannelName"]);
        Assert.Equal("2", compact.Fields["SChannelType"]);
        var method = JsonNode.Parse(compact.Method)!;
        Assert.Equal("svc-backup", method["$principals"]!["TargetUserName"]!.ToString());
        Assert.Equal("EXAMPLE", method["$principals"]!["TargetDomainName"]!.ToString());
        Assert.Equal("server:files.example.test", method["$target_server"]!.ToString());
    }

    [Theory]
    [InlineData(3)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(9)]
    public void Ntlm_is_a_named_extension_and_only_v0_typed_metadata_is_signed(int size)
    {
        var settings = new JsonObject {
            ["source_name"] = Source, ["connect_address"] = Source,
            ["channels"] = new JsonObject(DcCursor.SupportedChannels.Take(size).Select(name =>
                KeyValuePair.Create<string, JsonNode?>(name, JsonValue.Create(false)))) { [DcCursor.Ntlm] = true }
        };
        var events = new List<string>();
        string Raw(int id, string provider, int version, params (string Name, string Value)[] fields)
        {
            var root = XElement.Parse(Native(id, DcCursor.Ntlm, provider, events.Count + 1, "UserName", "private-fixture"));
            root.Element(Event + "System")!.Add(new XElement(Event + "Version", version));
            foreach (var item in fields) root.Element(Event + "EventData")!.Add(
                new XElement(Event + "Data", new XAttribute("Name", item.Name), item.Value));
            return root.ToString(SaveOptions.DisableFormatting);
        }
        const string ntlm = "Microsoft-Windows-NTLM", netlogon = "Microsoft-Windows-Security-Netlogon";
        events.Add(Raw(8004, netlogon, 0, ("SChannelName","peer"), ("WorkstationName","claimed"), ("NegotiatedFlags","0"),
            ("UserName","duplicate"), ("SChannelType","-1")));
        events.Add(Raw(4023, ntlm, 0, ("RemoteClientMachine","reported"), ("NegotiatedFlags","0xe2888215")));
        events.Add(Raw(4022, ntlm, 0, ("NegotiatedFlags","32768")));
        events.Add(Raw(4030, netlogon, 0, ("AccountMachine","client"), ("ServerName","target")));
        events.Add(Raw(4031, netlogon, 0, ("NegotiatedFlags","0xXYZ")));
        events.Add(Raw(4032, netlogon, 0, ("NegotiatedFlags","0"), ("NegotiatedFlags","16")));
        events.Add(Raw(4033, netlogon, 1, ("NegotiatedFlags","0"), ("AccountMachine","private-fixture")));
        events.Add(Raw(8001, netlogon, 0));
        events.Add(Raw(8004, ntlm, 0));
        events.Add(Raw(4022, netlogon, 0));

        var catalog = EventCatalog.Load();
        var module = new AdDcModule(Host, AdDcConfig.Parse(settings, catalog), new FixedSource(_ => events.ToArray()), catalog);
        var sample = module.Collect(null, Now).Sample!;
        var bound = Bind(sample, 1) with { RecordCount = 7 };
        var policy = AgentAdDcValidator.NormalizePolicy(settings, false);
        var rows = AgentAdDcValidator.Validate(bound, sample.Payload, policy, Source);
        Assert.Equal(7, rows.Count);
        Assert.Equal(3, (int)sample.FilteredCount);
        Assert.DoesNotContain("private-fixture", sample.Payload.ToJsonString());
        Assert.DoesNotContain("UserName", rows[0]!.ToJsonString());
        Assert.DoesNotContain("SChannelType", rows[0]!.ToJsonString());
        Assert.Contains("peer", rows[0]!.ToJsonString());
        Assert.Contains("claimed", rows[0]!.ToJsonString());
        Assert.Contains("0xE2888215", rows[1]!.ToJsonString());
        Assert.Contains("0x00008000", rows[2]!.ToJsonString());
        Assert.Contains("target", rows[3]!.ToJsonString());
        foreach (int index in new[] { 0, 3, 4, 5, 6 }) Assert.DoesNotContain("NegotiatedFlags", rows[index]!.ToJsonString());
        Assert.Equal(size + 1, sample.Payload["context"]!["ad_dc"]!["channels"]!.AsObject().Count);
        Assert.Equal(10, DcCursor.Parse(sample.CursorAfter).Progress[DcCursor.Ntlm].RecordId);
        Assert.Throws<ProtocolException>(() => AgentAdDcValidator.Validate(bound, sample.Payload, null, Source));
        Assert.Equal(7, AgentAdDcValidator.RevalidateAdmitted(bound, sample.Payload, Source).Count);
        sample.Payload["records"]![0]!["payload"] = EventXml.Parse(events[0], Source, Source, DcCursor.Ntlm);
        Assert.Throws<ProtocolException>(() => AgentAdDcValidator.RevalidateAdmitted(bound, sample.Payload, Source));
    }

    [Theory]
    [InlineData(DcCursor.AuthenticationPolicy, "Microsoft-Windows-Kerberos-Key-Distribution-Center")]
    [InlineData(DcCursor.SmbAudit, "Microsoft-Windows-SMBServer")]
    public void Read_only_extensions_are_admitted_by_exact_identity_and_external_payload_is_removed(string channel, string provider)
    {
        int[] ids = channel == DcCursor.AuthenticationPolicy ? DcAuditPlan.AuthenticationPolicyEvents : DcAuditPlan.SmbAuditEvents;
        var settings = new JsonObject {
            ["source_name"] = Source, ["connect_address"] = Source,
            ["channels"] = new JsonObject { ["Security"] = false, ["System"] = false, ["Directory Service"] = false, [channel] = true },
            ["allow_event_ids"] = new JsonArray(4624)
        };
        var samples = ids.Select((id, index) => Native(id, channel, provider, index + 1, "TargetUserName", "private-fixture")).ToList();
        string raw = samples[0];
        samples.Add(Native(ids[0], channel, "Wrong-Provider", samples.Count + 1, null, null));
        samples.Add(Native(9999, channel, provider, samples.Count + 1, null, null));
        var catalog = EventCatalog.Load();
        var policy = AgentAdDcValidator.NormalizePolicy(settings, false);
        var module = new AdDcModule(Host, AdDcConfig.Parse(settings, catalog), new FixedSource(_ => samples.ToArray()), catalog);
        var observed = module.Collect(null, Now).Sample!;
        var envelope = Bind(observed, 1) with { RecordCount = ids.Length };
        Assert.Equal(2, (int)observed.FilteredCount);
        Assert.DoesNotContain("private-fixture", observed.Payload.ToJsonString());
        var rows = AgentAdDcValidator.Validate(envelope, observed.Payload, policy, Source);
        Assert.Equal(ids, rows.Select(row => row!["event_id"]!.GetValue<int>()));
        Assert.Equal(rows.Count, AgentAdDcValidator.RevalidateAdmitted(envelope, observed.Payload, Source).Count);
        Assert.All(rows, node =>
        {
            var row = node!.AsObject();
            var direct = Direct4624Projection.Create(row);
            var compact = Assert.IsType<ShortEventRow>(ShortEventRow.Create(500, 7, row, direct, 17));
            Assert.Equal(provider, direct.Provider);
            Assert.Equal(channel, direct.Channel);
            Assert.Null(compact.Actor);
            Assert.Empty(compact.Fields);
        });
        Assert.Null(DcOptionalEvent.Project(raw, channel == DcCursor.SmbAudit ? "Microsoft-Windows-SMBServer/Operational" : "Security"));
        observed.Payload["records"]![0]!["payload"] = EventXml.Parse(raw, Source, Source, channel);
        Assert.Throws<ProtocolException>(() => AgentAdDcValidator.Validate(envelope, observed.Payload, policy, Source));
        Assert.Throws<ProtocolException>(() => AgentAdDcValidator.RevalidateAdmitted(envelope, observed.Payload, Source));
    }

    [Theory]
    [InlineData(3)] [InlineData(6)] [InlineData(7)] [InlineData(9)]
    public void Adding_removing_or_reordering_extension_keys_keeps_positions_by_channel(int size)
    {
        var catalog = EventCatalog.Load();
        var source = new FixedSource(name => name switch {
            DcCursor.AuthenticationPolicy => [Native(105, name, "Microsoft-Windows-Kerberos-Key-Distribution-Center", 1, null, null)],
            DcCursor.SmbAudit => [Native(3000, name, "Microsoft-Windows-SMBServer", 1, null, null)],
            DcCursor.Ntlm => [Native(8004, name, "Microsoft-Windows-Security-Netlogon", 1, null, null)],
            DcCursor.PrintAdmin => [Native(808, name, "Microsoft-Windows-PrintService", 1, "DriverName", "private-driver")],
            DcFirewallAudit.Channel => [Native(2004, name, DcFirewallAudit.OperationalProvider, 1, "RuleName", "private-rule")],
            _ => throw new InvalidOperationException("Only explicit extension channels may be read")
        });
        JsonObject Config(params string[] extras) => new() {
            ["source_name"] = Source, ["connect_address"] = Source,
            ["channels"] = new JsonObject(DcCursor.SupportedChannels.Take(size).Select(name =>
                KeyValuePair.Create<string, JsonNode?>(name, JsonValue.Create(false)))
                .Concat(extras.Select(name => KeyValuePair.Create<string, JsonNode?>(name, JsonValue.Create(true))))),
            ["allow_event_ids"] = extras.Contains(DcFirewallAudit.Channel) ? new JsonArray(2004)
                : extras.Contains(DcCursor.PrintAdmin) ? new JsonArray(316, 808) : null,
        };
        Sample Step(JsonObject config, Sample? previous, string expectedChannel, int expectedNext)
        {
            var parsed = AdDcConfig.Parse(config, catalog);
            var module = new AdDcModule(Host, parsed, source, catalog);
            var sample = module.Collect(previous is null ? null : new CapturedPosition(previous.Generation, previous.CursorAfter), Now).Sample!;
            Assert.Equal(expectedChannel, sample.Payload["header"]!["channel"]!.ToString());
            Assert.Equal(expectedNext, DcCursor.Parse(sample.CursorAfter).Next);
            Assert.Single(AgentAdDcValidator.Validate(Bind(sample, 1), sample.Payload, AgentAdDcValidator.NormalizePolicy(config, false), Source));
            return sample;
        }
        var ntlm = Step(Config(DcCursor.Ntlm), null, DcCursor.Ntlm, 0);
        var kerb = Step(Config(DcCursor.AuthenticationPolicy), ntlm, DcCursor.AuthenticationPolicy, 11);
        var smb = Step(Config(DcCursor.SmbAudit, DcCursor.AuthenticationPolicy), kerb, DcCursor.SmbAudit, 0);
        Assert.Equal(new[] { DcCursor.Ntlm, DcCursor.AuthenticationPolicy, DcCursor.SmbAudit }.Order(), DcCursor.Parse(smb.CursorAfter).Progress.Keys.Order());
        var firewall = Step(Config(DcFirewallAudit.Channel), smb, DcFirewallAudit.Channel, 0);
        var print = Step(Config(DcCursor.PrintAdmin), firewall, DcCursor.PrintAdmin, 0);
        Assert.DoesNotContain("private-driver", print.Payload.ToJsonString());
        var cursor = DcCursor.Parse(print.CursorAfter);
        Assert.Equal(DcCursor.Extensions.Order(), cursor.Progress.Keys.Order());
        Assert.All(cursor.Progress.Values, progress => Assert.Equal(1, progress.RecordId));
        Assert.DoesNotContain("private-rule", firewall.Payload.ToJsonString());
    }

    [Fact]
    public void Firewall_security_block_is_reduced_before_spool_ingress_and_short_storage()
    {
        const string provider = DcFirewallAudit.SecurityProvider;
        var xml = EventXml.ParseBounded(Native(5157, "Security", provider, 1, "SourceAddress", "198.51.100.87"));
        XElement Field(string name, string value) => new(Event + "Data", new XAttribute("Name", name), value);
        xml.Element(Event + "System")!.Add(new XElement(Event + "Version", "1"));
        xml.Element(Event + "EventData")!.Add(Field("Direction", "%%14592"), Field("Protocol", "6"),
            Field("Application", @"C:\Synthetic\private.exe"), Field("RemoteUserID", "S-1-5-21-11-22-33-4444"));
        string native = xml.ToString(SaveOptions.DisableFormatting);
        var settings = new JsonObject { ["source_name"] = Source, ["connect_address"] = Source, ["allow_event_ids"] = new JsonArray(5157) };
        var catalog = EventCatalog.Load();
        var dc = new AdDcModule(Host, AdDcConfig.Parse(settings, catalog), new FixedSource(_ => [native]), catalog);
        var sample = dc.Collect(null, Now).Sample!;
        var envelope = Bind(sample, 1);
        var normalized = AgentAdDcValidator.NormalizePolicy(settings, false);
        var record = Assert.IsType<JsonObject>(Assert.Single(AgentAdDcValidator.Validate(envelope, sample.Payload, normalized, Source)));
        Assert.DoesNotContain("198.51.100.87", record.ToJsonString());
        Assert.DoesNotContain("private.exe", record.ToJsonString());
        Assert.DoesNotContain("S-1-5-21", record.ToJsonString());
        var projected = Assert.IsType<ShortEventRow>(ShortEventRow.Create(501, 7, record, Direct4624Projection.Create(record), 44));
        Assert.Equal("%%14592", projected.Fields["Direction"]);
        Assert.Equal("6", projected.Fields["Protocol"]);
        Assert.Null(projected.Actor);
        Assert.Null(projected.Source);
        Assert.Single(AgentAdDcValidator.RevalidateAdmitted(envelope, sample.Payload, Source));
        sample.Payload["records"]![0]!["payload"] = EventXml.Parse(native, Source, Source, "Security");
        Assert.Throws<ProtocolException>(() => AgentAdDcValidator.RevalidateAdmitted(envelope, sample.Payload, Source));
        settings.Remove("allow_event_ids");
        var legacy = new AdDcModule(Host, AdDcConfig.Parse(settings, catalog), new FixedSource(_ => [native]), catalog);
        Assert.Empty(legacy.Collect(null, Now).Sample!.Payload["records"]!.AsArray());
    }

    private static JsonArray Receive(string channel, params string[] native)
    {
        var settings = new JsonObject {
            ["source_name"] = Source, ["connect_address"] = Source,
            ["channels"] = new JsonObject(DcCursor.SupportedChannels.Select(name => KeyValuePair.Create<string, JsonNode?>(name, JsonValue.Create(name == channel))))
        };
        var catalog = EventCatalog.Load();
        var sample = new AdDcModule(Host, AdDcConfig.Parse(settings, catalog), new FixedSource(_ => native), catalog).Collect(null, Now).Sample!;
        Assert.Equal(native.Length - 1, (long)sample.FilteredCount);
        return AgentAdDcValidator.Validate(Bind(sample, 1), sample.Payload, AgentAdDcValidator.NormalizePolicy(settings, false), Source);
    }

    private static Envelope Bind(Sample sample, long sequence)
    {
        var packet = sample.Payload;
        return new Envelope("00000000-0000-4000-8000-000000000001", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Host,
            sample.ModuleId, sample.ModuleVersion, sample.PolicyRevision, sample.Channel, sample.Generation, sequence,
            sample.CursorBefore, sample.CursorAfter, CollectionPacket.Contract, Packets.Digest(packet), packet["records"]!.AsArray().Count,
            CanonicalJson.Length(packet),
            packet["header"]!["observed_at_utc"]!.GetValue<string>(), sample.ContinuityState, sample.FilteredCount, sample.LostCount);
    }

    private static string Native(int id, string channel, string provider, int record, string? field, string? value)
    {
        XElement Named(string name, string? data) => new(Event + "Data", new XAttribute("Name", name), data);
        var data = new XElement(Event + "EventData");
        XElement? userData = id switch {
            104 => new(Event + "UserData", new XElement(Log + "LogFileCleared", new XElement(Log + "Channel", value))),
            1108 => new(Event + "UserData", new XElement(Log + "ProcessingErrorData", new XElement(Log + "PublisherID", value))),
            _ => null
        };
        if (id == 104) data.Add(Named("Channel", "Security"));
        else if (field is not null && userData is null) data.Add(Named(field, value));
        if (id == 4702) data.Add(Named("TaskContentNew",
            "<Task xmlns='http://schemas.microsoft.com/windows/2004/02/mit/task'><Actions><Exec><Command>ReportInventory.exe</Command></Exec></Actions></Task>"));
        if (id == 4616) data.Add(Named("NewTime", "2026-12-13T11:27:00Z"), Named("ProcessName", "ClockService.exe"), Named("SubjectUserSid", Sid));
        return new XElement(Event + "Event", new XElement(Event + "System",
            new XElement(Event + "Provider", new XAttribute("Name", provider)), new XElement(Event + "EventID", id),
            new XElement(Event + "EventRecordID", record), new XElement(Event + "Channel", channel),
            new XElement(Event + "TimeCreated", new XAttribute("SystemTime", "2026-12-13T11:30:00Z")),
            new XElement(Event + "Keywords", "0x8020000000000000"), new XElement(Event + "Computer", Source)), data, userData)
            .ToString(SaveOptions.DisableFormatting);
    }

    private sealed class FixedSource(Func<string, string[]> rows) : IEventLogSource
    {
        public SourceBatch Read(string channel, ChannelProgress progress, int limit) =>
            new(rows(channel).Take(limit).Select((xml, index) => new EventRow(xml, $"fixture-{index + 1}")).ToArray());
    }
}
