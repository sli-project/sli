using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Agent.Tests.Support;
using Sli.Agent.Windows;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class WorkstationAppControlTests : IDisposable
{
    private readonly string directory = Helpers.TempDirectory();
    private readonly string agent = Guid.NewGuid().ToString();
    private readonly string source = Guid.NewGuid().ToString();
    private readonly string lease = Guid.NewGuid().ToString();
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-12-01T10:00:00Z");
    private readonly Journal journal = new();
    public void Dispose() => Directory.Delete(directory, true);

    private sealed class Journal : WorkstationAppControl.IJournal
    {
        public bool Enabled = true;
        public bool FailWrite;
        public bool Denied;
        public string Owner = "ok";
        public bool? EnhancedLogging = true;
        public int? Version;
        public int[]? Supported;
        public int Reads, Checks, Writes;
        public IEnumerable<WorkstationAppControl.Entry> Entries = [];
        public WorkstationAppControl.Check Inspect(WorkstationAppControl.Log log)
        {
            Checks++;
            if (Denied) throw new UnauthorizedAccessException();
            return new(Enabled, Owner, Supported ?? log.Ids, EnhancedLogging, Version);
        }
        public void Change(WorkstationAppControl.Log log, bool expected, bool enabled, int? version)
        {
            Writes++;
            if (expected != Enabled || expected == enabled) throw new InvalidDataException();
            Enabled = enabled;
            if (FailWrite) throw new IOException();
        }
        public IEnumerable<WorkstationAppControl.Entry> Read(WorkstationAppControl.Log log, int[] ids, DateTimeOffset start, DateTimeOffset end)
        {
            Reads++;
            return Entries;
        }
    }

    private JsonObject Request(string command, int log = 2)
    {
        var definition = WorkstationAppControl.Logs[log];
        return new JsonObject
        {
            ["agent_id"] = agent, ["source_id"] = source, ["revision"] = 42, ["challenge"] = Guid.NewGuid().ToString(),
            ["log"] = definition.Key, ["command"] = command, ["issued_at"] = Iso8601.Format(Now.AddSeconds(-10)),
            ["client_at"] = Iso8601.Format(Now.AddSeconds(-10)), ["from_utc"] = Iso8601.Format(Now.AddDays(-2)), ["lease"] = lease,
            ["event_ids"] = command is "read" or "enable"
                ? new JsonArray(definition.Ids.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray()) : new JsonArray(),
        };
    }

    private JsonObject? Observe(JsonObject request, JsonObject? config = null)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var packet = WorkstationAppControl.Collect(request, agent, source, 42, Now.AddSeconds(-10), Now, WorkstationPolicy.Parse(config ?? new JsonObject()),
            new EcdsaPacketSigner(key), journal, new PhysicalDurableFiles(), directory);
        if (packet is null) return null;
        var report = packet[WorkstationAppControl.Report]!.AsObject();
        Assert.True(key.VerifyData(CanonicalJson.ToBytes(report), Convert.FromBase64String(packet["signature"]!.ToString()),
            HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        return report["observation"]!.AsObject();
    }

    private static readonly int Outlook = Array.FindIndex(WorkstationAppControl.Logs, log => log.Key == WorkstationOutlookNtlm.Key);

    private JsonObject Smb(string command, int? version = null)
    {
        var request = Request(command, Array.FindIndex(WorkstationAppControl.Logs, log => log.Key == WorkstationSmbClient.Key));
        request["event_version"] = version;
        return request;
    }

    [Fact]
    public void Smb_requires_one_rejection_definition_and_a_version_bound_to_the_decision()
    {
        const string channel = WorkstationSmbClient.Channel;
        Assert.Equal(0, WorkstationSmbClient.ManifestVersion([(31017, "Microsoft-Windows-SmbClient/Security", 0, 2)]));
        Assert.Equal(7, WorkstationSmbClient.ManifestVersion([(31017, channel, 7, 2), (31022, channel, 0, 3)]));
        Assert.Null(WorkstationSmbClient.ManifestVersion([(31017, channel, 0, 2), (31017, channel, 1, 2)]));
        Assert.Null(WorkstationSmbClient.ManifestVersion([(31017, "Microsoft-Windows-SMBServer/Security", 0, 2)]));
        Assert.Null(WorkstationSmbClient.ManifestVersion([(31017, channel, 0, 3)]));
        Assert.Null(WorkstationSmbClient.ManifestVersion([(31017, channel, null, 2)]));
        Assert.Null(Observe(Smb("read")));
        Assert.Null(Observe(Smb("enable", 256)));
        Assert.Null(Observe(Smb("probe", 1)));
        Assert.Equal(0, journal.Checks);
        journal.Enabled = false;
        Assert.Equal("unsupported", Observe(Smb("probe"))!["status"]!.ToString());
        journal.Version = 1;
        Assert.Equal("changed", Observe(Smb("enable", 0))!["status"]!.ToString());
        Assert.Equal(0, journal.Writes);
        journal.Enabled = true;
        Assert.Equal("changed", Observe(Smb("read", 0))!["status"]!.ToString());
        Assert.Equal(0, journal.Reads);
    }

    [Fact]
    public void Smb_allows_only_approved_metadata_and_distinguishes_an_empty_read_from_a_partial_one()
    {
        journal.Version = 0;
        Assert.Equal("available", Observe(Smb("probe"))!["status"]!.ToString());
        Assert.Equal(0, journal.Reads);
        Assert.Equal("read", Observe(Smb("read", 0))!["status"]!.ToString());
        var row = new WorkstationAppControl.Entry(WorkstationSmbClient.Channel, WorkstationSmbClient.Provider,
            31017, 1, Now, Guid.NewGuid(), "never transfer", 0, 2);
        journal.Entries = [row, row with { Id = 31022, Record = 2 }, row with { Version = 1, Record = 3 },
            row with { Level = 3, Record = 4 }, row with { Provider = "Microsoft-Windows-SMBServer", Record = 5 }];
        var result = Observe(Smb("read", 0))!;
        Assert.Equal("partial", result["status"]!.ToString());
        Assert.Equal(["at", "id", "record"], Assert.Single(result["events"]!.AsArray())!.AsObject().Select(x => x.Key).Order());
        Assert.DoesNotContain("never transfer", result.ToJsonString());
        Assert.Equal(0, journal.Writes);
    }

    [Theory]
    [InlineData("""{"families":{"logons":false}}""")]
    [InlineData("""{"deny_event_ids":[31017]}""")]
    [InlineData("""{"family_filters":{"logons":{"allow_event_ids":[4624]}}}""")]
    public void Smb_profile_blocks_read_and_enable_but_not_inspection(string config)
    {
        journal.Version = 0;
        var policy = JsonNode.Parse(config)!.AsObject();
        Assert.Null(Observe(Smb("read", 0), policy));
        Assert.Null(Observe(Smb("enable", 0), policy));
        Assert.Equal(0, journal.Checks);
        Assert.NotNull(Observe(Smb("probe"), policy));
        Assert.Equal(0, journal.Reads + journal.Writes);
    }

    [Fact]
    public void Only_a_missing_policy_uses_the_enabled_default()
    {
        Assert.True(NtlmLoggingPolicy.Interpret(2, 0, 0));
        Assert.True(NtlmLoggingPolicy.Interpret(0, 4, 1));
        Assert.False(NtlmLoggingPolicy.Interpret(0, 4, 0));
        Assert.Null(NtlmLoggingPolicy.Interpret(5, 4, 0));
        Assert.Null(NtlmLoggingPolicy.Interpret(0, 4, 2));
        Assert.Null(NtlmLoggingPolicy.Interpret(0, 1, 1));
        Assert.Null(NtlmLoggingPolicy.Interpret(1630, 4, 1));
    }

    [Theory]
    [InlineData("OUTLOOK.EXE", "classic_name")]
    [InlineData("oLk.Exe", "new_name")]
    [InlineData("OUTLOOK", "outlook_stem")]
    [InlineData("olk", "olk_stem")]
    [InlineData("olk-server", "other")]
    [InlineData(@"C:\Program Files (x86)\Microsoft Office\root\Office16\OUTLOOK.EXE", "classic_path")]
    [InlineData(@"\Device\HarddiskVolume2\Program Files\Microsoft Office\root\Office16\outlook.exe", "classic_path")]
    [InlineData(@"D:\Program Files\WindowsApps\Microsoft.OutlookForWindows_1.2.3.4_x64__8wekyb3d8bbwe\olk.exe", "new_path")]
    [InlineData("not-outlook.exe", "other")]
    [InlineData("outlook.exe.bak", "other")]
    [InlineData(@"C:\Temp\outlook.exe", null)]
    [InlineData(@"\\host.invalid\Program Files\Microsoft Office\root\Office16\outlook.exe", null)]
    [InlineData(@"C:\Program Files\WindowsApps\Microsoft.OutlookForWindows_fake_x64__8wekyb3d8bbwe\olk.exe", null)]
    [InlineData("OUTLOOK.EXE /profile sample", "other")]
    [InlineData(null, null)]
    public void Ntlm_requires_exact_process_evidence_and_a_known_client_template(string? process, string? expected)
    {
        Assert.Equal(expected, WorkstationOutlookNtlm.Match(4020, 0, 4, process));
        Assert.Equal(expected, WorkstationOutlookNtlm.Match(4021, 0, 3, process));
        Assert.Null(WorkstationOutlookNtlm.Match(4022, 0, 4, process));
        Assert.Null(WorkstationOutlookNtlm.Match(4021, 1, 3, process));
        Assert.Null(WorkstationOutlookNtlm.Match(4021, 0, 4, process));
    }

    [Fact]
    public void Ntlm_manifest_requires_one_named_string_data_field()
    {
        const string field = "<data name='ProcessName' inType='win:UnicodeString'/>";
        const string start = "<template xmlns='http://schemas.microsoft.com/win/2004/08/events'>";
        Assert.True(WorkstationOutlookNtlm.HasProcessField(start + field + "</template>"));
        foreach (var malformed in new[] { "", "<", start+field+field+"</template>", start+"<data name='ProcessPID'/></template>",
            start+"<data name='ProcessName' inType='win:UInt32'/></template>", start+"<struct>"+field+"</struct></template>" })
            Assert.False(WorkstationOutlookNtlm.HasProcessField(malformed));
    }

    [Fact]
    public void Ntlm_keeps_only_named_matches_for_the_right_channel_and_never_exports_private_fields()
    {
        var log = WorkstationAppControl.Logs[Outlook];
        var one = new WorkstationAppControl.Entry(log.Channel, log.Provider, 4020, 1, Now, Guid.NewGuid(), "classic_path");
        journal.Entries = [one, one with { Record = 2, Id = 4021, ProcessMatch = "new_name" },
            one with { Record = 3, Id = 4022 }, one with { Record = 4, Provider = "foreign" },
            one with { Record = 5, ProcessMatch = "other" }, one with { Record = 6, ProcessMatch = null },
            one with { Record = 7, ProcessMatch = "private-marker" }, one with { Record = 8, Channel = "Security" }];
        var result = Observe(Request("read", Outlook))!;
        Assert.Equal("partial", result["status"]!.ToString());
        Assert.Equal(new[] { "classic_path", "new_name" }, result["events"]!.AsArray().Select(e => e!["process_match"]!.ToString()));
        Assert.DoesNotContain("private-marker", result.ToJsonString());
        Assert.DoesNotContain("activity", result.ToJsonString());
        journal.Entries = [one with { ProcessMatch = "other" }];
        Assert.Equal("read", Observe(Request("read", Outlook))!["status"]!.ToString());
        journal.Entries = Enumerable.Repeat(one with { ProcessMatch = "other" }, WorkstationOutlookNtlm.ScanLimit + 1)
            .Select((entry, i) => entry with { Record = i + 1 });
        Assert.Equal("partial", Observe(Request("read", Outlook))!["status"]!.ToString());
        Assert.Equal(0, journal.Writes);
    }

    [Theory]
    [InlineData(false, "policy_disabled")]
    [InlineData(null, "policy_unknown")]
    public void Ntlm_policy_and_manifest_are_separate_from_channel_enablement(bool? policy, string status)
    {
        journal.EnhancedLogging = policy;
        Assert.Equal(status, Observe(Request("read", Outlook))!["status"]!.ToString());
        journal.Enabled = false;
        Assert.Equal(status, Observe(Request("enable", Outlook))!["status"]!.ToString());
        journal.EnhancedLogging = true;
        journal.Supported = [4020];
        Assert.Equal("unsupported", Observe(Request("enable", Outlook))!["status"]!.ToString());
        journal.Supported = null;
        journal.Owner = "managed_by_gpo";
        Assert.Equal("disabled", Observe(Request("enable", Outlook))!["status"]!.ToString());
        Assert.Equal(0, journal.Reads + journal.Writes);
        journal.Owner = "ok";
        Assert.Equal("applied", Observe(Request("enable", Outlook))!["management"]!.ToString());
        journal.EnhancedLogging = policy;
        Assert.Equal("restored", Observe(Request("restore", Outlook))!["management"]!.ToString());
        Assert.False(journal.Enabled);
        Assert.Equal(2, journal.Writes);
    }

    [Fact]
    public void Ntlm_profile_exclusions_block_subscription_read_and_enable()
    {
        foreach (var config in new[] { """{"families":{"logons":false}}""", """{"families":{"processes":false}}""",
            """{"deny_event_ids":[4021]}""", """{"family_filters":{"logons":{"allow_event_ids":[4624]}}}""",
            """{"deny_process_paths":["*"]}""", """{"family_filters":{"processes":{"allow_process_paths":["*"]}}}""" })
            foreach (string command in new[] { "read", "enable" })
                Assert.Null(Observe(Request(command, Outlook), JsonNode.Parse(config)!.AsObject()));
        var subset = Request("read", Outlook);
        subset["event_ids"] = new JsonArray(4020);
        Assert.Null(Observe(subset));
        Assert.Equal(0, journal.Checks);
        var normalized = JsonNode.Parse("""{"allow_event_ids":[4624],"allow_process_paths":[],"deny_process_paths":[]}""")!;
        Assert.Equal("read", Observe(Request("read", Outlook), normalized.AsObject())!["status"]!.ToString());
    }

    [Theory]
    [InlineData(0, 8023)]
    [InlineData(1, 8029)]
    [InlineData(1, 8039)]
    [InlineData(1, 8040)]
    [InlineData(2, 3076)]
    [InlineData(2, 3077)]
    [InlineData(2, 3089)]
    public void Local_headers_are_bounded_by_channel_provider_time_record_and_manifest(int log, int id)
    {
        var definition = WorkstationAppControl.Logs[log];
        var activity = Guid.NewGuid();
        var row = new WorkstationAppControl.Entry(definition.Channel, definition.Provider, id, 51, Now.AddMinutes(-5), activity);
        journal.Entries = [row, row, row with { Record = 52, Provider = "foreign" }, row with { Record = 53, Channel = "Security" },
            row with { Record = 54, Time = Now.AddDays(-2) }, row with { Record = 55, Id = 999 }];
        var observed = Observe(Request("read", log))!;
        Assert.Equal("partial", observed["status"]!.ToString());
        Assert.Equal(Iso8601.Format(Now.AddHours(-24)), observed["from_utc"]!.ToString());
        var entry = Assert.Single(observed["events"]!.AsArray())!;
        Assert.Equal(id, entry["id"]!.GetValue<int>());
        Assert.Equal(log == 2 ? activity.ToString() : null, entry["activity"]?.ToString());
        Assert.DoesNotContain("foreign", observed.ToJsonString());
        Assert.Equal(0, journal.Writes);
    }

    [Fact]
    public void Unknown_or_denied_input_does_not_inspect_read_or_change_any_log()
    {
        foreach (string key in new[] { "agent_id", "source_id", "challenge", "revision", "lease", "command", "log", "event_ids", "extra" })
        {
            var request = Request("enable");
            request[key] = "wrong";
            Assert.Null(Observe(request));
        }
        var stale = Request("enable");
        stale["issued_at"] = Iso8601.Format(Now.AddMinutes(-3));
        Assert.Null(Observe(stale));
        Assert.Null(Observe(Request("read"), new JsonObject { ["deny_event_ids"] = new JsonArray(3077) }));
        Assert.Null(Observe(Request("enable"), new JsonObject { ["families"] = new JsonObject { ["protection"] = false } }));
        Assert.Equal(0, journal.Checks + journal.Reads + journal.Writes);
    }

    [Theory]
    [InlineData(60)]
    [InlineData(-60)]
    public void Clock_skew_is_bound_to_the_same_identity_request(int offset)
    {
        var probe = Request("probe");
        probe["issued_at"] = Iso8601.Format(Now.AddSeconds(-10 - offset));
        Assert.Equal("available", Observe(probe)!["status"]!.ToString());
        journal.Enabled = false;
        var write = Request("enable");
        write["client_at"] = Iso8601.Format(Now.AddSeconds(-11));
        Assert.Null(Observe(write));
        Assert.Equal(0, journal.Writes);
    }

    [Fact]
    public void Disabled_denied_empty_missing_and_changed_manifests_are_distinct()
    {
        journal.Denied = true;
        Assert.Equal("denied", Observe(Request("read"))!["status"]!.ToString());
        journal.Denied = false;
        journal.Enabled = false;
        Assert.Equal("disabled", Observe(Request("read"))!["status"]!.ToString());
        journal.Enabled = true;
        journal.Supported = [];
        Assert.Equal("unsupported", Observe(Request("read"))!["status"]!.ToString());
        journal.Supported = [3076, 3077];
        Assert.Equal("changed", Observe(Request("read"))!["status"]!.ToString());
        Assert.Equal(0, journal.Reads);
        journal.Supported = null;
        Assert.Equal("read", Observe(Request("read"))!["status"]!.ToString());
        var log = WorkstationAppControl.Logs[2];
        journal.Entries = Enumerable.Range(1, 100).Select(n => new WorkstationAppControl.Entry(log.Channel, log.Provider, 3089, n, Now, null));
        var sample = Observe(Request("read"))!;
        Assert.Equal("partial", sample["status"]!.ToString());
        Assert.Equal(WorkstationAppControl.Limit, sample["events"]!.AsArray().Count);
        Assert.Equal(0, journal.Writes);
    }

    [Fact]
    public void Probe_and_read_never_write_and_restore_does_not_adopt_an_existing_enabled_channel()
    {
        Assert.Equal("none", Observe(Request("enable"))!["management"]!.ToString());
        Assert.Equal("none", Observe(Request("restore"))!["management"]!.ToString());
        Assert.Equal("available", Observe(Request("probe"))!["status"]!.ToString());
        Assert.Equal(0, journal.Reads + journal.Writes);
        journal.Enabled = false;
        Assert.Equal("applied", Observe(Request("enable"))!["management"]!.ToString());
        Assert.Equal("applied", Observe(Request("enable"))!["management"]!.ToString());
        Assert.Equal(1, journal.Writes);
        journal.Owner = "managed_by_gpo";
        Assert.Equal("applied", Observe(Request("restore"))!["management"]!.ToString());
        journal.Owner = "ok";
        var wrong = Request("restore");
        wrong["lease"] = Guid.NewGuid().ToString();
        Assert.Equal("conflict", Observe(wrong)!["management"]!.ToString());
        Assert.Equal(1, journal.Writes);
        Assert.Equal("restored", Observe(Request("restore"))!["management"]!.ToString());
        Assert.Equal("restored", Observe(Request("restore"))!["management"]!.ToString());
        Assert.False(journal.Enabled);
        Assert.Equal(2, journal.Writes);
    }

    [Theory]
    [InlineData("managed_by_gpo")]
    [InlineData("unknown")]
    [InlineData("denied")]
    public void An_unconfirmed_owner_cannot_enable_a_disabled_log(string owner)
    {
        journal.Enabled = false;
        journal.Owner = owner;
        Assert.Equal("disabled", Observe(Request("enable"))!["status"]!.ToString());
        Assert.Equal(0, journal.Writes);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Drift_or_an_interrupted_write_cannot_trigger_reapplication_or_rollback(bool interrupted)
    {
        journal.Enabled = false;
        journal.FailWrite = interrupted;
        var initial = Observe(Request("enable"))!;
        Assert.Equal(interrupted ? "unavailable" : "available", initial["status"]!.ToString());
        if (!interrupted) journal.Enabled = false;
        Assert.Equal("conflict", Observe(Request("probe"))!["management"]!.ToString());
        journal.Enabled = true;
        Assert.Equal("conflict", Observe(Request("restore"))!["management"]!.ToString());
        Assert.Equal(1, journal.Writes);
    }
}
