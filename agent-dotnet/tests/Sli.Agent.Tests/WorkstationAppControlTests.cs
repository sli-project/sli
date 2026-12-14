using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Agent.Tests.Support;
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
        public int[]? Supported;
        public int Reads, Checks, Writes;
        public IEnumerable<WorkstationAppControl.Entry> Entries = [];
        public WorkstationAppControl.Check Inspect(WorkstationAppControl.Log log)
        {
            Checks++;
            if (Denied) throw new UnauthorizedAccessException();
            return new(Enabled, Owner, Supported ?? log.Ids);
        }
        public void Change(WorkstationAppControl.Log log, bool expected, bool enabled)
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
