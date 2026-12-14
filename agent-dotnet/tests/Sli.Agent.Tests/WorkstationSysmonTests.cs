using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Xunit;
using static Sli.Agent.Core.WorkstationSysmon;

namespace Sli.Agent.Tests;

public sealed class WorkstationSysmonTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);
    private static readonly string Host = Guid.NewGuid().ToString();
    private static readonly string Agent = Guid.NewGuid().ToString();
    private static readonly string Digest = new('a', 64);
    private static readonly WorkstationPolicy Profile = WorkstationPolicy.Parse(new JsonObject { ["allow_event_ids"] = new JsonArray(4688) });

    private sealed class Journal : IJournal
    {
        internal string Status = "available", State = "read";
        internal Entry[] Data = [];
        internal int Checks, Reads;
        public string Inspect()
        {
            Checks++;
            return Status == "denied" ? throw new UnauthorizedAccessException("fixture") : Status;
        }
        public string Continuity(long after, DateTimeOffset since) => State;
        public IEnumerable<Entry> Read(long after, DateTimeOffset from, DateTimeOffset to)
        {
            Assert.Equal(Now.AddMinutes(-2), from);
            Assert.Equal(Now, to);
            Reads++;
            return Data;
        }
    }

    private static Entry Event(long record, string image = @"C:\Apps\Fixture.exe", string? hashes = null) =>
        new(record, Now.AddSeconds(-1), image, Guid.NewGuid().ToString("B"), hashes);

    private static JsonObject Input(string command = "read") => new()
    {
        ["agent_id"] = Agent, ["source_id"] = Host, ["revision"] = 7, ["command"] = command,
        ["challenge"] = Guid.NewGuid().ToString(), ["from_utc"] = Iso8601.Format(Now.AddMinutes(-2)),
        ["after"] = "0", ["anchor"] = null, ["limit"] = Limit(Profile),
        ["issued_at"] = Iso8601.Format(Now), ["client_at"] = Iso8601.Format(Now.AddSeconds(-2)),
    };

    private static JsonObject? Sample(Journal journal, JsonObject? request = null, WorkstationPolicy? policy = null)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var packet = Collect(request ?? Input(), Agent, Host, 7, Now.AddSeconds(-2), Now, policy ?? Profile,
            new EcdsaPacketSigner(key), journal);
        if (packet is null) return null;
        Assert.InRange(CanonicalJson.Length(packet), 1, MaxBytes);
        var report = packet[Report]!.AsObject();
        Assert.True(key.VerifyData(CanonicalJson.ToBytes(report), Convert.FromBase64String(packet["signature"]!.ToString()),
            HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        return report["observation"]!.AsObject();
    }

    [Fact]
    public void Reads_one_named_sha256_only()
    {
        string other = $"SHA1={new string('a', 40)},IMPHASH={new string('b', 32)}";
        Assert.Equal(("present", Digest), Hash(other + ",sha256=" + Digest.ToUpperInvariant()));
        Assert.Equal(("present", Digest), Hash("SHA256=" + Digest));
        Assert.Equal(("other", null), Hash(other));
        foreach (var missing in new[] { null, "-", "", " " }) Assert.Equal(("missing", null), Hash(missing));
        foreach (var invalid in new[] { Digest, "SHA256=" + Digest + "0", "SHA256=" + Digest[..63],
            "SHA256=" + new string('x', 64), "SHA256=" + Digest + ",SHA256=" + Digest,
            "SHA256=" + Digest + ",sha256=" + new string('b', 64), "SHA256=" + Digest + ",MD5=",
            "SHA256=" + Digest + "\n", "unknown=" + Digest, new string('x', 513) })
            Assert.Equal(("invalid", null), Hash(invalid));
    }

    [Fact]
    public void Requires_a_known_manifest_and_present_locally_readable_log()
    {
        const string shape = """
            <template><data name="ProcessGuid" inType="win:GUID"/><data name="Image" inType="win:UnicodeString"/>
            <data name="Hashes" inType="win:UnicodeString"/></template>
            """;
        Assert.True(KnownTemplate(shape));
        Assert.False(KnownTemplate(shape.Replace("Hashes", "Image")));
        Assert.False(KnownTemplate(shape.Replace("GUID", "Binary")));
        Assert.False(KnownTemplate(shape.Replace("Hashes", "Unrelated")));
        Assert.False(KnownTemplate("<template>"));
        foreach (var status in new[] { "available", "missing", "disabled", "denied", "unsupported" })
        {
            var journal = new Journal { Status = status, Data = [Event(1)] };
            var sample = Sample(journal, Input("probe"))!;
            Assert.Equal(status, sample["status"]!.ToString());
            Assert.Equal(0, journal.Reads);
            Assert.Empty(sample["events"]!.AsArray());
            Assert.DoesNotContain("fixture", sample.ToJsonString());
        }
    }

    [Fact]
    public void Rejects_unbound_requests_without_opening_any_channel()
    {
        var journal = new Journal();
        foreach (var property in new[] { "source_id", "agent_id", "command", "challenge", "client_at", "revision", "limit",
                     "issued_at", "after", "anchor", "from_utc", "additional" })
        {
            var request = Input();
            request[property] = "invalid";
            Assert.Null(Sample(journal, request));
        }
        foreach (var json in new[] { "{}", """{"allow_event_ids":[4624]}""",
            """{"allow_event_ids":[4688],"families":{"processes":false}}""",
            """{"allow_event_ids":[4688],"deny_event_ids":[1]}""",
            """{"allow_event_ids":[4688],"rate_limits":{"4688":0}}""" })
        {
            var policy = WorkstationPolicy.Parse(JsonNode.Parse(json)!.AsObject());
            Assert.Equal(0, Limit(policy));
            Assert.Null(Sample(journal, policy: policy));
        }
        Assert.Equal(0, journal.Checks);
    }

    [Fact]
    public void Honors_both_path_filters_and_a_separate_bounded_cursor()
    {
        var policy = WorkstationPolicy.Parse(JsonNode.Parse("""
            {"allow_event_ids":[4688],"allow_process_paths":["C:/Apps/*"],"rate_limits":{"4688":2},
             "family_filters":{"processes":{"deny_process_paths":["*/private*"]}}}
            """)!.AsObject());
        Assert.Equal(2, Limit(policy));
        var request = Input();
        request["limit"] = 2;
        var journal = new Journal
        {
            State = "gap", Data = [Event(1, @"D:\Apps\other.exe"), Event(2, @"C:\Apps\Private.exe"),
                Event(3, hashes: "SHA256=" + Digest), Event(4, hashes: "SHA256=malformed"), Event(5)],
        };
        var result = Sample(journal, request, policy)!;
        Assert.Equal("gap", result["status"]!.ToString());
        Assert.Equal(2, result["omitted"]!.GetValue<int>());
        Assert.Equal(2, result["events"]!.AsArray().Count);
        Assert.Equal("4", result["cursor"]!.ToString());
        Assert.True(result["more"]!.GetValue<bool>());
        Assert.Equal(Digest, result["events"]![0]!["sha256"]!.ToString());
        Assert.Null(result["events"]![1]!["sha256"]);
        Assert.Equal("invalid", result["events"]![1]!["hash_status"]!.ToString());
        foreach (var word in new[] { "Private", "other.exe", "malformed", "Hashes", "CommandLine", "ParentImage" })
            Assert.DoesNotContain(word, result.ToJsonString());
        Assert.Equal(1, journal.Reads);
        journal.State = "changed";
        Assert.Equal("changed", Sample(journal, request, policy)!["status"]!.ToString());
        Assert.Equal(1, journal.Reads);
    }

    [Fact]
    public void Caps_rows_and_filtered_scan_and_does_not_advance_on_clock_or_order_errors()
    {
        var large = @"C:\" + new string('a', 249) + @"\" + new string('b', 254) + ".exe";
        var journal = new Journal { Data = Enumerable.Range(1, 1000).Select(i => Event(i, large, "SHA256=" + Digest)).ToArray() };
        var full = Sample(journal)!;
        Assert.Equal(MaxEntries, full["events"]!.AsArray().Count);
        Assert.True(full["more"]!.GetValue<bool>());
        var unicode = @"C:\" + new string('я', 252) + ".exe";
        journal.Data = Enumerable.Range(1, MaxEntries).Select(i => Event(i, unicode, "SHA256=" + Digest)).ToArray();
        Assert.Equal(MaxEntries, Sample(journal)!["events"]!.AsArray().Count);
        journal.Data = Enumerable.Range(1, 1000).Select(i => Event(i, "")).ToArray();
        var skipped = Sample(journal)!;
        Assert.Equal(ScanLimit, skipped["omitted"]!.GetValue<int>());
        Assert.True(skipped["more"]!.GetValue<bool>());
        foreach (var bad in new[] { Event(1), Event(3) with { At = Now.AddSeconds(1) }, Event(3) with { At = Now.AddHours(-1) } })
        {
            journal.Data = [Event(2), bad];
            var result = Sample(journal)!;
            Assert.Equal("unavailable", result["status"]!.ToString());
            Assert.Null(result["cursor"]);
            Assert.Empty(result["events"]!.AsArray());
        }
    }
}
