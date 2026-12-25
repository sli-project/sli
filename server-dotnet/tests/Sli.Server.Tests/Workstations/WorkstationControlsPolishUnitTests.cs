using System.Text.Json.Nodes;
using System.Xml.Linq;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Diagnostics;
using Sli.Server.Agents.Ingress;
using Sli.Server.Storage.Direct;
using Sli.Server.Workstations;
using Xunit;

namespace Sli.Server.Tests.Workstations;

public sealed class WorkstationControlsPolishUnitTests(ITestOutputHelper output)
{
    [Fact]
    public void Repeated_wildcards_handle_long_near_misses_for_categories_and_exceptions()
    {
        var matcher = new WorkstationUnwantedSoftwareMatcher.Request();
        string[] patterns = ["*a*a*a*a*a*b"];
        var prefix = new string('a', 1024);
        var names = Enumerable.Range(0, 10_000).Select(i => prefix + i).ToArray();
        Assert.Equal(patterns[0], matcher.FindMatch(patterns, prefix + "b", null));
        foreach (int count in new[] { 2500, 5000, 10000 })
        {
            var timer = System.Diagnostics.Stopwatch.StartNew();
            for (int i = 0; i < count; i++)
            {
                Assert.Null(matcher.FindMatch(patterns, names[i], null));
                Assert.False(matcher.MatchesException(patterns[0], "other", names[i], null));
            }
            timer.Stop();
            output.WriteLine($"{count} names, category and exception: {timer.Elapsed.TotalMilliseconds:F2} ms");
        }
    }

    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-12-18T12:00:00Z");

    [Theory]
    [InlineData("AnyDesk|RustDesk|TeamViewer|Ammyy Admin|AeroAdmin|ScreenConnect|DWService")]
    [InlineData("ngrok|frp|cloudflared|Tor Browser|Psiphon|SoftEther VPN|Tailscale|Happ")]
    [InlineData("Mimikatz|SharpHound|Rubeus|LaZagne|Nmap|Masscan|Process Hacker|PCHunter")]
    [InlineData("ChatGPT Desktop|Claude Desktop|Ollama|LM Studio|Cursor|Windsurf|Jan|GPT4All|DeepSeek Desktop|ChatGPT|Claude")]
    [InlineData("MegaSync|Dropbox|rclone|Telegram Portable|Google Drive|Telegram Desktop")]
    [InlineData("uTorrent|qBittorrent|BitTorrent|XMRig|NiceHash")]
    [InlineData(@"*\AppData\*|*\Temp\*.exe")]
    public void Default_templates_keep_the_original_hit_for_names_and_paths(string templates)
    {
        var patterns = templates.Split('|');
        foreach (var pattern in patterns)
        {
            var sample = pattern switch
            {
                @"*\AppData\*" => @"C:\AppData\tool.dll",
                @"*\Temp\*.exe" => @"C:\Temp\tool.EXE",
                _ => pattern.ToLowerInvariant() + ".exe"
            };
            Assert.Equal(pattern, WorkstationUnwantedSoftwareMatcher.FindMatch(patterns, sample, null));
            Assert.Equal(pattern, WorkstationUnwantedSoftwareMatcher.FindMatch(patterns, "tool", @"C:\Tools\" + sample));
        }
        Assert.Null(WorkstationUnwantedSoftwareMatcher.FindMatch(patterns, "Trojan Remover", @"C:\Temp\tool.dll"));
    }

    [Theory]
    [InlineData("Jan client", true)]
    [InlineData("Run JAN now", true)]
    [InlineData("Trojan Jan.exe", true)]
    [InlineData("Jan2 Trojan", false)]
    [InlineData("Trojan", false)]
    public void Words_require_both_borders_at_any_occurrence(string name, bool expected)
    {
        Assert.Equal(expected, WorkstationUnwantedSoftwareMatcher.Matches("Jan", name, null));
    }

    [Fact]
    public void Globs_are_anchored_and_only_globs_match_entry_ids()
    {
        string[] patterns = ["tool?***.exe", "*.exe"];
        Assert.Equal(patterns[0], WorkstationUnwantedSoftwareMatcher.FindMatch(patterns, null, null, "tool1.exe"));
        Assert.False(WorkstationUnwantedSoftwareMatcher.Matches("tool", null, null, "tool"));
        Assert.False(WorkstationUnwantedSoftwareMatcher.Matches(patterns[0], "mytool1.exe", "tool1.exe.old"));
        Assert.False(WorkstationUnwantedSoftwareMatcher.Matches(patterns[0], "tool.exe", null));
        Assert.True(WorkstationUnwantedSoftwareMatcher.MatchesException(patterns[0], "other", null, null, "tool1.exe"));
        Assert.True(WorkstationUnwantedSoftwareMatcher.MatchesException(" µTorrent ", "μTorrent", null, null));
    }

    [Theory]
    [InlineData(4625, 2, "station", null)]
    [InlineData(4624, 2, "192.0.2.8", null)]
    [InlineData(4625, 3, "STATION", null)]
    [InlineData(4624, 3, "127.0.0.1", null)]
    [InlineData(4625, 3, "::1", null)]
    [InlineData(4624, 3, "192.0.2.7", null)]
    [InlineData(4625, 3, "-", null)]
    [InlineData(4624, 3, "192.0.2.8", "network")]
    [InlineData(4625, 3, "other", "network_failed")]
    [InlineData(4624, 10, null, "rdp")]
    [InlineData(4625, 10, "other", "rdp_failed")]
    public void Only_remote_logons_enter_sessions(int kind, int type, string? source, string? expected)
    {
        var item = new JsonObject
        {
            ["event_kind"] = kind, ["station_id"] = "one", ["source"] = source,
            ["outcome"] = new JsonObject { ["LogonType"] = type }, ["time_created_utc"] = Ws.Stamp(Now)
        };
        var stations = new Dictionary<string, JsonObject>
        {
            ["one"] = new() { ["host_name"] = "station.example.test", ["ip_address"] = "192.0.2.7" }
        };
        var sessions = WorkstationControlsReader.BuildRemoteSessions([item], stations, Now);
        if (expected is null) Assert.Empty(sessions);
        else Assert.Equal(expected, Assert.Single(sessions).Text("kind"));
    }

    [Fact]
    public void Remote_management_requires_a_known_process_not_just_a_matching_folder()
    {
        static JsonObject Launch(string path) => new()
        {
            ["event_kind"] = 4688, ["station_id"] = "one", ["time_created_utc"] = Ws.Stamp(Now),
            ["fields"] = new JsonObject { ["NewProcessName"] = path }
        };
        var sessions = WorkstationControlsReader.BuildRemoteSessions(
            [Launch(@"C:\AnyDesk\helper.exe"), Launch(@"C:\Tools\AnyDesk.exe")], new(), Now);
        Assert.Equal("rmm", Assert.Single(sessions).Text("kind"));
    }

    [Theory]
    [InlineData(null, "medium")]
    [InlineData("unknown", "medium")]
    [InlineData("signed", "medium")]
    [InlineData("Valid", "medium")]
    [InlineData("Unsigned", "high")]
    [InlineData("invalid", "high")]
    public void Profile_path_alone_never_proves_signature_failure(string? signature, string severity) =>
        Assert.Equal(severity, WorkstationControlsReader.ProfileSeverity(signature));

    private static JsonObject BaseAgent(long revision = 3) => new()
    {
        ["id"] = Guid.NewGuid().ToString("D"),
        ["policy_revision"] = revision,
        ["collection_policy"] = new JsonObject
        {
            ["manage_windows_audit"] = true,
            ["audit_process_command_line"] = true,
        },
        ["assigned_modules"] = new JsonArray
        {
            new JsonObject
            {
                ["module_id"] = "sli.workstations",
                ["enabled"] = true,
                ["config"] = new JsonObject(),
            },
        },
    };

    private static JsonObject BaseAuditPayload(long revision = 3, JsonNode? folderTargets = null)
    {
        var families = new JsonObject();
        foreach (string key in new[] { "logons", "processes", "local_admins", "protection", "usb" })
        {
            var req = new JsonArray(WindowsAuditManager.Families[key].Select(spec => (JsonNode)new JsonObject
            {
                ["subcategory"] = spec.Name,
                ["guid"] = spec.Guid,
                ["success"] = (spec.Mask & 1) != 0,
                ["failure"] = (spec.Mask & 2) != 0,
                ["actual_success"] = (spec.Mask & 1) != 0,
                ["actual_failure"] = (spec.Mask & 2) != 0,
            }).ToArray());
            string[] channels = key == "protection"
                ? [WorkstationPolicy.Channels[1], WorkstationPolicy.Channels[2], WorkstationPolicy.Channels[3]]
                : key == "usb"
                    ? [WorkstationPolicy.Channels[4], WorkstationPolicy.Channels[5]]
                    : [];
            families[key] = new JsonObject
            {
                ["state"] = "ok",
                ["required"] = req,
                ["non_security_channels"] = new JsonArray(channels.Select(c => (JsonNode?)JsonValue.Create(c)).ToArray()),
            };
        }

        var audit = new JsonObject
        {
            ["policy_revision"] = revision,
            ["management_state"] = "applied",
            ["command_line_enabled"] = true,
            ["families"] = families,
        };
        if (folderTargets is not null)
            audit[WorkstationFolderAudit.ReportKey] = folderTargets;
        return new JsonObject { ["windows_audit"] = audit };
    }

    [Fact]
    public void WindowsAuditReport_accepts_agent_wire_and_spec_folder_audit_targets()
    {
        var id1 = Guid.NewGuid().ToString("D");
        var id2 = Guid.NewGuid().ToString("D");
        var id3 = Guid.NewGuid().ToString("D");
        var body = BaseAuditPayload(folderTargets: new JsonArray
        {
            new JsonObject
            {
                ["target_id"] = id1,
                ["path"] = @"C:\Finance\Отчёты",
                ["status"] = "active",
                ["detail"] = "SACL applied",
            },
            new JsonObject
            {
                ["target_id"] = id2,
                ["local_path"] = @"D:\Confidential",
                ["status"] = "applied",
                ["status_detail"] = "OK",
                ["updated_at_utc"] = "2026-12-18T11:55:00Z",
            },
            new JsonObject
            {
                ["target_id"] = id3,
                ["path"] = @"C:\Missing",
                ["status"] = "path_not_found",
                ["error"] = "Directory does not exist",
            },
        });

        var change = AgentWindowsAuditReport.Prepare(BaseAgent(), body, Now);
        Assert.True(change.Write);
        var stored = change.State[WorkstationFolderAudit.ReportKey]!.AsArray();
        Assert.Equal(3, stored.Count);
        Assert.Equal("active", stored[0]!["status"]!.GetValue<string>());
        Assert.Equal("applied", stored[1]!["status"]!.GetValue<string>());
        Assert.Equal("path_not_found", stored[2]!["status"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("invalid_not_array")]
    [InlineData("bad_status")]
    [InlineData("bad_guid")]
    [InlineData("too_many")]
    [InlineData("future_timestamp")]
    public void WindowsAuditReport_rejects_malformed_folder_audit_targets(string mode)
    {
        var id = Guid.NewGuid().ToString("D");
        JsonNode malformed = mode switch
        {
            "invalid_not_array" => new JsonObject(),
            "bad_status" => new JsonArray { new JsonObject { ["target_id"] = id, ["path"] = @"C:\A", ["status"] = "rootkit" } },
            "bad_guid" => new JsonArray { new JsonObject { ["target_id"] = "bad target id!", ["path"] = @"C:\A", ["status"] = "active" } },
            "too_many" => new JsonArray(Enumerable.Range(0, 33).Select(i => (JsonNode)new JsonObject
            {
                ["target_id"] = Guid.NewGuid().ToString("D"),
                ["path"] = $@"C:\Dir{i}",
                ["status"] = "active",
            }).ToArray()),
            "future_timestamp" => new JsonArray
            {
                new JsonObject
                {
                    ["target_id"] = id,
                    ["local_path"] = @"C:\A",
                    ["status"] = "applied",
                    ["updated_at_utc"] = "2026-12-18T13:00:00Z",
                },
            },
            _ => throw new ArgumentOutOfRangeException(nameof(mode)),
        };

        var ex = Assert.Throws<AgentControlException>(() =>
            AgentWindowsAuditReport.Prepare(BaseAgent(), BaseAuditPayload(folderTargets: malformed), Now));
        Assert.Equal("invalid_agent_windows_audit_report", ex.Message);
    }

    [Fact]
    public void EventStorageMeaning_has_fact_layer_and_ten_fields_for_folder_audit_events()
    {
        var current = EventStorageMeaning.Current;
        string[] expectedFields =
        [
            "ObjectName", "ObjectType", "SubjectUserName", "SubjectDomainName",
            "AccessMask", "AccessList", "ProcessName", "HandleId", "OldSd", "NewSd",
        ];

        XNamespace ns = EventXml.Namespace;
        foreach (int id in new[] { 4660, 4663, 4670 })
        {
            var def = Assert.Single(current.Events, e =>
                e.EventId == id && e.Channel == "Security" && e.Provider == "Microsoft-Windows-Security-Auditing");
            // Keep "not_collected" in the shared AD DC catalog so AdDcModule ignores folder audit noise.
            Assert.Equal("not_collected", def.Layer);
            Assert.Equal(expectedFields, def.Fields.Select(f => f.Name).ToArray());

            var xml = new XElement(ns + "Event",
                new XElement(ns + "System",
                    new XElement(ns + "Provider", new XAttribute("Name", "Microsoft-Windows-Security-Auditing")),
                    new XElement(ns + "EventID", id),
                    new XElement(ns + "EventRecordID", 17),
                    new XElement(ns + "TimeCreated", new XAttribute("SystemTime", "2026-12-18T12:00:00Z")),
                    new XElement(ns + "Keywords", "0x8020000000000000"),
                    new XElement(ns + "Channel", "Security"),
                    new XElement(ns + "Computer", "ws-01.example.test")),
                new XElement(ns + "EventData",
                    new XElement(ns + "Data", new XAttribute("Name", "ObjectName"), @"C:\Confidential\secret.docx"),
                    new XElement(ns + "Data", new XAttribute("Name", "HandleId"), "0x42"),
                    new XElement(ns + "Data", new XAttribute("Name", "ProcessName"), @"C:\Windows\System32\notepad.exe")));
            var parsed = EventXml.Parse(xml.ToString(SaveOptions.DisableFormatting), "ws-01.example.test", "ws-01.example.test", "Security");
            var projection = Direct4624Projection.Create(parsed);

            Assert.Null(ShortEventRow.Create(1, 7, parsed, projection, workstation: false));
            var wsRow = Assert.IsType<ShortEventRow>(ShortEventRow.Create(1, 7, parsed, projection, workstation: true));
            Assert.Equal("fact", wsRow.Layer);
            Assert.Equal(@"C:\Confidential\secret.docx", wsRow.Fields["ObjectName"]);
            Assert.Equal("0x42", wsRow.Fields["HandleId"]);
            Assert.Equal(@"C:\Windows\System32\notepad.exe", wsRow.Fields["ProcessName"]);
            foreach (string key in expectedFields)
                Assert.True(wsRow.Fields.ContainsKey(key));
        }
    }

    [Fact]
    public void UnwantedSoftwareMatcher_normalizes_micro_and_mu_signs()
    {
        Assert.True(WorkstationUnwantedSoftwareMatcher.Matches("uTorrent", "\u00B5Torrent 3.6", @"C:\Users\alice\AppData\Roaming\uTorrent\uTorrent.exe"));
        Assert.True(WorkstationUnwantedSoftwareMatcher.Matches("uTorrent", "\u03BCTorrent", null));
        Assert.True(WorkstationUnwantedSoftwareMatcher.MatchesException("uTorrent", "\u00B5Torrent", "\u00B5Torrent", null));
    }

    [Fact]
    public void WorkstationEvidence_admits_4663_4670_and_correlated_4660_only_when_folder_audit_active()
    {
        var policyWithFolder = WorkstationPolicy.Parse(new JsonObject
        {
            ["policy_revision"] = "1",
            ["allow_event_ids"] = new JsonArray(4688, 4624),
            ["rate_limits"] = new JsonObject { ["4688"] = 500, ["4624"] = 500, ["4104"] = 500 },
            [WorkstationFolderAudit.ReportKey] = new JsonArray
            {
                new JsonObject
                {
                    ["target_id"] = Guid.NewGuid().ToString("D"),
                    ["path"] = @"C:\Data\Finance",
                    ["recursive"] = true,
                    ["audit_read"] = true,
                    ["audit_write_delete"] = true,
                    ["audit_permissions"] = true,
                    ["audit_denials"] = true,
                },
            },
        });

        var policyWithoutFolder = WorkstationPolicy.Parse(new JsonObject
        {
            ["policy_revision"] = "1",
            ["allow_event_ids"] = new JsonArray(4688, 4624),
            ["rate_limits"] = new JsonObject { ["4688"] = 500, ["4624"] = 500, ["4104"] = 500 },
        });

        static JsonObject Row(long recordId, int eventId, string extraData)
        {
            string xml = $"""
                <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                  <System>
                    <Provider Name="Microsoft-Windows-Security-Auditing" />
                    <EventID>{eventId}</EventID>
                    <Version>0</Version>
                    <Level>0</Level>
                    <Task>12800</Task>
                    <Opcode>0</Opcode>
                    <Keywords>0x8020000000000000</Keywords>
                    <TimeCreated SystemTime="2026-12-18T12:00:00.0000000Z" />
                    <EventRecordID>{recordId}</EventRecordID>
                    <Correlation />
                    <Execution ProcessID="4" ThreadID="10" />
                    <Channel>Security</Channel>
                    <Computer>USER-ПК</Computer>
                    <Security />
                  </System>
                  <EventData>{extraData}</EventData>
                </Event>
                """;
            return EventXml.Parse(xml, "USER-ПК", "USER-ПК", "Security");
        }

        var rows = new JsonArray
        {
            Row(10, 4663, """
                <Data Name="SubjectUserSid">S-1-5-21-1-2-3-1001</Data>
                <Data Name="SubjectUserName">ivan</Data>
                <Data Name="SubjectDomainName">CORP</Data>
                <Data Name="ObjectName">C:\Data\Finance\budget.xlsx</Data>
                <Data Name="HandleId">0x1a4</Data>
                <Data Name="ProcessId">0x55</Data>
                <Data Name="ProcessName">C:\Windows\explorer.exe</Data>
                <Data Name="AccessMask">0x10000</Data>
                <Data Name="AccessList">%%1537</Data>
                """),
            Row(11, 4660, """
                <Data Name="SubjectUserSid">S-1-5-21-1-2-3-1001</Data>
                <Data Name="SubjectUserName">ivan</Data>
                <Data Name="SubjectDomainName">CORP</Data>
                <Data Name="HandleId">0x1a4</Data>
                <Data Name="ProcessId">0x55</Data>
                <Data Name="ProcessName">C:\Windows\explorer.exe</Data>
                """),
            Row(12, 4670, """
                <Data Name="SubjectUserSid">S-1-5-21-1-2-3-1001</Data>
                <Data Name="SubjectUserName">ivan</Data>
                <Data Name="SubjectDomainName">CORP</Data>
                <Data Name="ObjectName">C:\Data\Finance\budget.xlsx</Data>
                <Data Name="HandleId">0x1a5</Data>
                <Data Name="ProcessId">0x55</Data>
                <Data Name="ProcessName">C:\Windows\explorer.exe</Data>
                """),
        };

        AgentWorkstationEvidence.Validate(rows, new JsonObject(), policyWithFolder, "Security", WorkstationsModule.ModuleVersion, "2026-12-18T12:00:00Z");

        Assert.Throws<ArgumentException>(() =>
            AgentWorkstationEvidence.Validate(rows, new JsonObject(), policyWithoutFolder, "Security", WorkstationsModule.ModuleVersion, "2026-12-18T12:00:00Z"));
    }

    [Fact]
    public void WorkstationValidator_allows_optional_folder_rate_in_state_and_rejects_negative()
    {
        var host = Guid.NewGuid();
        string hostId = host.ToString("D");
        var targetId = Guid.NewGuid().ToString("D");
        var observed = DateTimeOffset.Parse("2026-12-18T12:00:00Z");
        var policy = WorkstationPolicy.Parse(new JsonObject
        {
            ["policy_revision"] = "1",
            ["allow_event_ids"] = new JsonArray(4688),
            ["rate_limits"] = new JsonObject { ["4688"] = 500, ["4104"] = 500 },
            ["rate_window_seconds"] = 60,
            [WorkstationFolderAudit.ReportKey] = new JsonArray
            {
                new JsonObject
                {
                    ["target_id"] = targetId,
                    ["path"] = @"C:\Data\Finance",
                    ["recursive"] = true,
                    ["audit_read"] = true,
                    ["audit_write_delete"] = true,
                    ["audit_permissions"] = true,
                    ["audit_denials"] = true,
                },
            },
        });

        string xml = """
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
              <System>
                <Provider Name="Microsoft-Windows-Security-Auditing" />
                <EventID>4663</EventID>
                <Version>0</Version>
                <Level>0</Level>
                <Task>12800</Task>
                <Opcode>0</Opcode>
                <Keywords>0x8020000000000000</Keywords>
                <TimeCreated SystemTime="2026-12-18T12:00:00.0000000Z" />
                <EventRecordID>10</EventRecordID>
                <Correlation />
                <Execution ProcessID="4" ThreadID="10" />
                <Channel>Security</Channel>
                <Computer>HOST1</Computer>
                <Security />
              </System>
              <EventData>
                <Data Name="SubjectUserSid">S-1-5-21-1-2-3-1001</Data>
                <Data Name="ObjectName">C:\Data\Finance\doc.txt</Data>
                <Data Name="HandleId">0x1</Data>
                <Data Name="ProcessId">0x2</Data>
                <Data Name="AccessMask">0x1</Data>
                <Data Name="AccessList">%%4416</Data>
              </EventData>
            </Event>
            """;
        var row = EventXml.Parse(xml, hostId, hostId, "Security");
        var context = new JsonObject
        {
            ["workstations"] = new JsonObject
            {
                ["policy_revision"] = "1",
                ["filtered_count"] = 0,
                ["dropped_count"] = 0,
                ["dropped_by_event_id"] = new JsonObject(),
                ["channel_reset"] = false,
                ["rate_window_seconds"] = 60,
                ["read_error"] = null,
            },
        };
        var packet = CollectionPacket.Make(
            hostId,
            "Security",
            hostId,
            new JsonObject { ["after_record_id"] = null, ["last_record_id"] = 10 },
            [new PacketRecord("event_xml", 10, row)],
            "not_proven",
            context,
            observed);

        long window = (long)(observed - DateTimeOffset.UnixEpoch).TotalSeconds / 60;
        var before = new Cursor("bookmark", CanonicalJson.Serialize(new JsonObject
        {
            ["next"] = 0,
            ["rate"] = new JsonObject { ["window"] = window, ["counts"] = new JsonObject() },
            ["folder_rate"] = new JsonObject { ["window"] = window, ["counts"] = new JsonObject() },
            ["channels"] = new JsonObject(),
        }));
        var after = new Cursor("bookmark", CanonicalJson.Serialize(new JsonObject
        {
            ["next"] = 1,
            ["rate"] = new JsonObject { ["window"] = window, ["counts"] = new JsonObject() },
            ["folder_rate"] = new JsonObject { ["window"] = window, ["counts"] = new JsonObject { [targetId] = 1 } },
            ["channels"] = new JsonObject
            {
                ["Security"] = new JsonObject { ["record_id"] = 10, ["bookmark"] = "b", ["generation"] = hostId },
            },
        }));

        var env = new Envelope(
            Guid.NewGuid().ToString("D"),
            hostId,
            hostId,
            "sli.workstations",
            WorkstationsModule.ModuleVersion,
            "1",
            "workstations",
            hostId,
            1,
            before,
            after,
            CollectionPacket.Contract,
            Packets.Digest(packet),
            1,
            CanonicalJson.Length(packet),
            Iso8601.Format(observed),
            "not_proven",
            0,
            0);

        var validated = AgentWorkstationValidator.Validate(env, packet, policy, host);
        Assert.Single(validated);

        var badAfter = new Cursor("bookmark", CanonicalJson.Serialize(new JsonObject
        {
            ["next"] = 1,
            ["rate"] = new JsonObject { ["window"] = window, ["counts"] = new JsonObject() },
            ["folder_rate"] = new JsonObject { ["window"] = window, ["counts"] = new JsonObject { [targetId] = -1 } },
            ["channels"] = new JsonObject
            {
                ["Security"] = new JsonObject { ["record_id"] = 10, ["bookmark"] = "b", ["generation"] = hostId },
            },
        }));
        var badEnv = env with { CursorAfter = badAfter };
        Assert.Throws<ProtocolException>(() => AgentWorkstationValidator.Validate(badEnv, packet, policy, host));
    }
}
