using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Agent.Tests.Support;
using Xunit;
using Xunit.Abstractions;

namespace Sli.Agent.Tests;

public sealed class WorkstationSoftwareTests(ITestOutputHelper output)
{
    internal const string Sid = "S-1-5-21-100000001-200000002-300000003-501";

    internal static JsonObject Entry(string key, string name, string view = "64") =>
        new() { ["id"] = key, ["name"] = name, ["view"] = view, ["version"] = "1.0", ["msi"] = true };

    internal static JsonObject Scope(string name, string status, params JsonObject[] entries) =>
        new() { ["scope"] = name, ["status"] = status, ["entries"] = new JsonArray(entries) };

    [Fact]
    public void NormalizesFieldsAndKeepsIdentityThroughNameAndVersionChanges()
    {
        var source = Entry("example-key", " Example\u0000\u202E\U000E0001 Tool ");
        source["location"] = new string('x', 800);
        source["ignored"] = "synthetic";
        var scopes = new JsonArray(Scope("user:" + Sid, "not_collected"), Scope("machine", "complete", source));
        var payload = Assert.Single(WorkstationSoftware.Build(scopes, Helpers.Now));
        Assert.True(WorkstationSoftware.IsValid(JsonNode.Parse(payload.ToJsonString())!.AsObject()));
        var row = payload["scopes"]![0]!["entries"]![0]!;
        Assert.Equal("Example Tool", row["name"]!.ToString());
        Assert.False(row.AsObject().ContainsKey("ignored"));
        Assert.Equal(512, row["location"]!.ToString().Length);
        Assert.NotEqual("example-key", row["id"]!.ToString());
        source["name"] = "Renamed example";
        source["version"] = "2.0";
        var changed = Assert.Single(WorkstationSoftware.Build(scopes, Helpers.Now));
        Assert.Equal(row["id"]!.ToString(), changed["scopes"]![0]!["entries"]![0]!["id"]!.ToString());
    }

    [Fact]
    public void ProfileNamesAreNormalizedWithoutChangingTheInventoryDigest()
    {
        var station = "user:" + Sid;
        var observations = new JsonArray(Scope(station, "not_collected"));
        var oldDigest = Packets.Digest(observations);
        observations[0]!["profile_name"] = "  ws-profile.example.test\\user\u0000\u202E  ";
        var now = Helpers.Now;
        var policy = WorkstationPolicy.Parse(new());
        Assert.Null(WorkstationSoftware.Collect(observations, (oldDigest, now.AddHours(-1)), Helpers.HostId, policy, null, now));

        var refreshed = WorkstationSoftware.Collect(observations, (oldDigest, now.AddHours(-4)), Helpers.HostId, policy, null, now)!;
        Assert.Equal(oldDigest, refreshed.Digest);
        var packet = Assert.Single(refreshed.Samples).Payload;
        var snapshot = packet["records"]![0]!["payload"]!.AsObject();
        Assert.True(WorkstationSoftware.IsValid(snapshot));
        Assert.Equal(@"ws-profile.example.test\user", packet["continuity"]![WorkstationSoftware.ProfileNamesExtension]?[0]?.GetValue<string>());
        Assert.Equal(observations[0]!["scope"]!.GetValue<string>(), snapshot["scopes"]![0]!["scope"]!.GetValue<string>());
    }

    [Fact]
    public void ProfileNamesUseTheCharacterLimitAndLeaveTheLegacyInventoryShapeIntact()
    {
        var name = new string('я', 256);
        var scope = Scope("appx:" + Sid, "complete");
        scope["profile_name"] = name + "extra";
        var packet = Assert.Single(WorkstationSoftware.Collect(new JsonArray(scope), null, Helpers.HostId,
            WorkstationPolicy.Parse(new()), null, Helpers.Now)!.Samples).Payload;
        Assert.Equal(name, packet["continuity"]![WorkstationSoftware.ProfileNamesExtension]?[0]?.GetValue<string>());
        var snapshot = packet["records"]![0]!["payload"]!.AsObject();
        var received = snapshot["scopes"]![0]!.AsObject();
        Assert.True(WorkstationSoftware.IsValid(snapshot));
        received["profile_name"] = name;
        Assert.False(WorkstationSoftware.IsValid(snapshot));
        received.Remove("profile_name");
        CollectionPacket.Validate(packet);
    }

    [Theory]
    [InlineData("extra")]
    [InlineData("order")]
    [InlineData("duplicate")]
    [InlineData("sid")]
    [InlineData("status")]
    [InlineData("oversized")]
    [InlineData("part")]
    [InlineData("timestamp")]
    [InlineData("view")]
    [InlineData("flag")]
    public void RejectsInvalidPayloads(string fault)
    {
        var scopes = new JsonArray(Scope("machine", "complete", Entry("one", "Example A"), Entry("two", "Example B")),
            Scope("user:" + Sid, "not_collected"));
        var payload = Assert.Single(WorkstationSoftware.Build(scopes, Helpers.Now));
        var rows = payload["scopes"]![0]!["entries"]!.AsArray();
        switch (fault)
        {
            case "extra": rows[0]!["extra"] = true; break;
            case "order": var first = rows[0]; rows.RemoveAt(0); rows.Add(first); break;
            case "duplicate": rows.Add(rows[1]!.DeepClone()); break;
            case "sid": payload["scopes"]![1]!["scope"] = "user:S-1-5-18"; break;
            case "status": payload["scopes"]![1]!["status"] = "unknown"; break;
            case "oversized": rows[0]!["name"] = new string('x', 513); break;
            case "part": payload["part"] = 3; payload["parts"] = 2; break;
            case "timestamp": payload["checked_at_utc"] = "2026-01-01T00:00:00+01:00"; break;
            case "view": rows[0]!["view"] = null; break;
            case "flag": rows[0]!["msi"] = 1; break;
        }
        Assert.False(WorkstationSoftware.IsValid(payload));
    }

    [Fact]
    public void SplitsAndSignsAllRowsWithinTheTransportCap()
    {
        var entries = Enumerable.Range(0, 300).Select(i => Entry($"key-{i}", $"Example Tool {i}")).ToArray();
        var profile = Scope("user:" + Sid, "complete", entries);
        profile["profile_name"] = @"ws-profile.example.test\user";
        var scopes = new JsonArray(profile, Scope("appx:" + Sid, "failed"));
        var payloads = WorkstationSoftware.Build(scopes, Helpers.Now);
        Assert.True(payloads.Count > 1);
        Assert.Equal(Enumerable.Range(1, payloads.Count), payloads.Select(p => p["part"]!.GetValue<int>()));
        Assert.All(payloads, payload =>
        {
            Assert.True(WorkstationSoftware.IsValid(payload));
            Assert.Equal(payloads.Count, payload["parts"]!.GetValue<int>());
            Assert.Equal(Iso8601.Format(Helpers.Now), payload["checked_at_utc"]!.ToString());
            Assert.Single(payload["scopes"]!.AsArray());
        });
        var ids = payloads.SelectMany(p => p["scopes"]![0]!["entries"]!.AsArray()).Select(row => row!["id"]!.ToString()).ToArray();
        Assert.Equal(entries.Length, ids.Length);
        Assert.Equal(ids.Distinct().Order(StringComparer.Ordinal), ids);
        var batch = WorkstationSoftware.Collect(scopes, null, Helpers.HostId, WorkstationPolicy.Parse(new()), null, Helpers.Now)!;
        using var key = Helpers.NewKey();
        int largestPacket = 0;
        for (var i = 0; i < batch.Samples.Count; i++)
        {
            var packet = Packets.Make(Helpers.Signer(key), Helpers.AgentId, i + 1, batch.Samples[i], Helpers.Now);
            Assert.True(WorkstationSoftware.IsPacket(packet.Envelope, packet.Payload));
            Assert.Equal("workstations", packet.Envelope.Channel);
            Assert.Equal("bookmark", packet.Envelope.CursorBefore.Strategy);
            Assert.Equal("not_proven", packet.Envelope.ContinuityState);
            Assert.Equal(packet.Envelope.ObservedAtUtc, packet.Payload["header"]!["observed_at_utc"]!.ToString());
            var snapshot = packet.Payload["records"]![0]!["payload"]!.AsObject();
            var scope = Assert.Single(snapshot["scopes"]!.AsArray())!.AsObject();
            var continuity = packet.Payload["continuity"]!.AsObject();
            if (scope["scope"]!.GetValue<string>() == "user:" + Sid)
                Assert.Equal(@"ws-profile.example.test\user", continuity[WorkstationSoftware.ProfileNamesExtension]?[0]?.GetValue<string>());
            else Assert.False(continuity.ContainsKey(WorkstationSoftware.ProfileNamesExtension));
            var extensionBytes = CanonicalJson.Length(continuity) - CanonicalJson.Length(new JsonObject { ["status"] = "not_proven" });
            Assert.InRange(CanonicalJson.Length(snapshot) + extensionBytes, 1, WorkstationSoftware.MaxBytes);
            var bytes = packet.ToCanonical().Length;
            Assert.InRange(bytes, 1, Packets.MaxPacketBytes);
            largestPacket = Math.Max(largestPacket, bytes);
        }
        output.WriteLine($"{entries.Length} synthetic registry entries and one failed Appx scope produced {payloads.Count} packets. "
            + $"Largest packet: {largestPacket} bytes.");
    }

    [Fact]
    public void RecoversAnInterruptedBatchWithAllOriginalRowsAndTheFirstPacketId()
    {
        var path = Helpers.TempDirectory();
        try
        {
            using var key = Helpers.NewKey();
            var entries = Enumerable.Range(0, 300).Select(i => Entry($"key-{i}", $"Example Tool {i}")).ToArray();
            var scopes = new JsonArray(Scope("machine", "complete", entries));
            var batch = WorkstationSoftware.Collect(scopes, null, Helpers.HostId, WorkstationPolicy.Parse(new()), null, Helpers.Now)!;
            int writes = 0;
            var files = new FaultyFiles(new PhysicalDurableFiles())
            {
                FailWrite = file => file.EndsWith(".packet", StringComparison.Ordinal) && ++writes == 2,
            };
            string firstId;
            using (var queue = Helpers.Queue(path, files))
            {
                Assert.Throws<IOException>(() => queue.CaptureWorkstationSoftware(Helpers.Signer(key), Helpers.AgentId, batch, Helpers.Now));
                firstId = Path.GetFileNameWithoutExtension(Assert.Single(files.List(path, "*.packet")));
            }
            using var reopened = Helpers.Queue(path);
            var recovered = reopened.Pending();
            Assert.Equal(batch.Samples.Count, recovered.Count);
            Assert.Equal(firstId, recovered[0].Envelope.PacketId);
            Assert.Equal(entries.Length, recovered.Sum(packet =>
                packet.Payload["records"]![0]!["payload"]!["scopes"]![0]!["entries"]!.AsArray().Count));
            Assert.Null(reopened.WorkstationSoftwareSent());
        }
        finally { Directory.Delete(path, true); }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AdvancesCheckpointOnlyWhenAllPartsAreAcknowledgedAcrossRestarts(bool expireFirst)
    {
        var path = Helpers.TempDirectory();
        try
        {
            using var key = Helpers.NewKey();
            var entries = Enumerable.Range(0, 300).Select(i => Entry($"key-{i}", $"Example Tool {i}")).ToArray();
            var scopes = new JsonArray(Scope("machine", "complete", entries));
            var batch = WorkstationSoftware.Collect(scopes, null, Helpers.HostId, WorkstationPolicy.Parse(new()), null, Helpers.Now)!;
            using (var queue = Helpers.Queue(path))
            {
                Assert.Equal(batch.Samples.Count, queue.CaptureWorkstationSoftware(Helpers.Signer(key), Helpers.AgentId, batch, Helpers.Now));
                var first = queue.Pending()[0];
                Assert.True(queue.Acknowledge(first, expireFirst ? Helpers.ExpiredReceipt(first) : Helpers.Receipt(first)));
                Assert.Null(queue.WorkstationSoftwareSent());
            }
            var clock = new TestClock { Now = Helpers.Now.AddMinutes(2) };
            using var reopened = new FilePacketQueue(path, new PhysicalDurableFiles(), 10_000_000, 7 * 86400, clock);
            foreach (var packet in reopened.Pending())
            {
                var prepared = reopened.PrepareDelivery(packet, Helpers.Signer(key));
                Assert.True(reopened.Acknowledge(prepared, Helpers.Receipt(prepared, "duplicate")));
            }
            if (expireFirst) Assert.Null(reopened.WorkstationSoftwareSent());
            else Assert.Equal((batch.Digest, clock.Now), reopened.WorkstationSoftwareSent());
        }
        finally { Directory.Delete(path, true); }
    }
}
