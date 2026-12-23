using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Agent.Windows;
using Sli.Agent.Tests.Support;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class SnapshotModuleTests : IDisposable
{
    private readonly string _directory = Helpers.TempDirectory();
    private static readonly Guid FamilyId = Guid.Parse("00000000-0000-0000-0000-00000000002a");
    private static readonly Guid CycleId = Guid.Parse("00000000-0000-0000-0000-00000000002b");
    public void Dispose() => Directory.Delete(_directory, recursive: true);
    public static IEnumerable<object[]> Scenarios() => Vectors.Load("snapshot-scenarios.json").AsArray().Select(n => new object[] { n!["name"]!.GetValue<string>() });
    private static JsonObject Scenario(string name) => Vectors.Load("snapshot-scenarios.json").AsArray().First(n => n!["name"]!.GetValue<string>() == name)!.AsObject();
    internal static SnapshotPolicy Policy(string name = "ad-full")
    {
        var v = Scenario(name); return SnapshotPolicy.Parse(v["module_id"]!.GetValue<string>(), v["config"]!.AsObject());
    }
    private static IReadOnlyDictionary<string, SnapshotFamily> Normalize(JsonObject v, SnapshotPolicy p) => p.ModuleId == SnapshotPolicy.Ad
        ? AdSnapshotModule.Normalize(v["raw"]!.AsObject(), p, Iso8601.ParseUtc(v["now"]!.GetValue<string>()), () => FamilyId)
        : GpoSnapshotModule.Normalize(v["raw"]!.AsObject(), p, () => FamilyId);

    [Fact]
    public void UnnamedReplicationNeighborsKeepInvocationAcrossContexts()
    {
        var scenario = Scenario("ad-full");
        var raw = scenario["raw"]!;
        raw["health"] = new JsonArray(new JsonObject
        {
            ["properties"] = new JsonObject { ["objectguid"] = FamilyId.ToString(), ["dnshostname"] = "DC01" },
            ["checks"] = new JsonObject { ["connectivity_state"] = "passed" }
        });
        var links = new JsonArray();
        foreach (var source in new[] { FamilyId, CycleId })
        foreach (var zone in Enumerable.Range(1, 5))
            links.Add(new JsonObject
            {
                ["source_invocation_id"] = source.ToString(), ["destination_dc"] = "DC01",
                ["naming_context"] = $"DC=zone{zone},DC=example,DC=test",
                ["last_replication_result"] = source == FamilyId && zone == 3 ? 8524 : 0,
                ["consecutive_failure_count"] = 0, ["last_replication_success_utc"] = scenario["now"]!.DeepClone()
            });
        raw["replication"] = links;
        var packet = Normalize(scenario, Policy())["ad_domain_health"].Data;
        Assert.Equal(CanonicalJson.Serialize(Vectors.Load("replication-neighbors.json")), CanonicalJson.Serialize(packet));
    }

    [Theory]
    [InlineData("System/Credentials Delegation")]
    [InlineData("System/Scripts")]
    [InlineData("Control Panel/Display")]
    public void TemplateCategoryDoesNotMaskState(string category)
    {
        var scenario = Scenario("gpo-full");
        scenario["raw"]!["snapshot"]!["settings"] = new JsonArray(new JsonObject
        {
            ["category"] = category, ["path"] = "Policy", ["setting_name"] = "Example", ["value_display"] = "Enabled"
        });
        var data = Normalize(scenario, Policy("gpo-full"))["gpo_v2"].Data;
        Assert.Equal("Enabled", data["settings"]![0]!["value_display"]!.ToString());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void HealthCensusIsIndependentOfWhichControllersReturnedChecks(bool completed)
    {
        var scenario = Scenario("ad-full");
        var raw = scenario["raw"]!;
        raw["expected_dc_ids"] = new JsonArray(FamilyId.ToString(), CycleId.ToString());
        raw["dc_enumeration_complete"] = completed;
        raw["ldap_posture"] = new JsonObject();
        raw["health"] = new JsonArray(new JsonObject
        {
            ["properties"] = new JsonObject { ["objectguid"] = FamilyId.ToString(), ["dnshostname"] = "dc.example.test" },
            ["checks"] = new JsonObject { ["dns_state"] = "passed" },
            ["replication_error"] = "replication_unavailable"
        });
        var health = Normalize(scenario, Policy())["ad_domain_health"].Data;
        Assert.Equal(completed, health["scope"]!["dc_enumeration_complete"]!.GetValue<bool>());
        Assert.True(JsonNode.DeepEquals(raw["expected_dc_ids"], health["scope"]!["expected_dc_ids"]));
        var dc = Assert.Single(health["records"]!.AsArray(), r => r?["identity"]?["kind"]?.ToString() == "ad_computer")!;
        Assert.Equal("passed", dc["attributes"]!["dns_state"]?.ToString());
        Assert.Null(dc["attributes"]!["services_state"]);
        Assert.Contains(dc["attributes"]!["health_error_codes"]!.AsArray(), code => code?.ToString() == "replication_unavailable");
    }

    [Theory]
    [InlineData("absent", "dns_no_records")]
    [InlineData("unreadable", "dns_name_error")]
    [InlineData("invalid_type", "dns_target_or_port_mismatch")]
    [InlineData("out_of_range", "dns_state_failed")]
    public void PartialPostureKeepsSigningAndSpecificDiagnosticCodes(string status, string dnsError)
    {
        var scenario = Scenario("ad-full");
        var raw = scenario["raw"]!;
        raw["ldap_posture"] = new JsonObject
        {
            ["dc"] = "dc.example.test", ["ldap_signing_requirement"] = "not_required",
            ["channel_binding_status"] = status
        };
        raw["health"] = new JsonArray(new JsonObject
        {
            ["properties"] = new JsonObject { ["objectguid"] = FamilyId.ToString(), ["dnshostname"] = "dc.example.test" },
            ["checks"] = new JsonObject { ["dns_state"] = "failed" },
            ["dns_error"] = dnsError == "dns_state_failed" ? "unexpected detail" : dnsError
        });
        var families = Normalize(scenario, Policy());
        var posture = families["ad_domain_posture"].Data;
        var domain = Assert.Single(posture["records"]!.AsArray(), r => r?["identity"]?["kind"]?.ToString() == "domain")!["attributes"]!;
        Assert.Equal("partial", posture["sections"]![0]!["status"]?.ToString());
        Assert.Equal("not_required", domain["ldap_signing_requirement"]?.ToString());
        Assert.Null(domain["ldap_channel_binding_requirement"]);
        Assert.Equal("ldap_channel_binding_" + status, Assert.Single(domain["health_error_codes"]!.AsArray())?.ToString());
        var dc = Assert.Single(families["ad_domain_health"].Data["records"]!.AsArray(),
            r => r?["identity"]?["kind"]?.ToString() == "ad_computer")!["attributes"]!;
        Assert.Equal("failed", dc["dns_state"]?.ToString());
        Assert.Equal(dnsError, Assert.Single(dc["health_error_codes"]!.AsArray())?.ToString());
    }

    [Theory]
    [MemberData(nameof(Scenarios))]
    public void SnapshotFamiliesAndEveryFragmentMatchPython(string name)
    {
        var v = Scenario(name); var policy = Policy(name); var families = Normalize(v, policy);
        foreach (var (family, expected) in v["families"]!.AsObject())
        {
            Assert.Equal(expected!["count"]!.GetValue<int>(), families[family].Count);
            Assert.Equal(expected["data_canonical"]!.GetValue<string>(), CanonicalJson.Serialize(families[family].Data));
        }
        var files = new PhysicalDurableFiles(); var stream = new SnapshotStream(_directory, policy.ModuleId, files);
        stream.Freeze(stream.Begin(policy, Helpers.Now, () => CycleId)!, families);
        Assert.DoesNotContain("never-persist-this", File.ReadAllText(Path.Combine(_directory, policy.ModuleId, "cycle.json")));
        CapturedPosition? position = null;
        using var key = Helpers.NewKey(); var packets = new JsonArray(); var sequence = 0;
        foreach (var step in v["samples"]!.AsArray())
        {
            // Reopen at every fragment to prove restart/resumption, including family boundaries.
            stream = new SnapshotStream(_directory, policy.ModuleId, files);
            var sample = stream.NextSample(position)!;
            Assert.Equal(step!["payload_canonical"]!.GetValue<string>(), CanonicalJson.Serialize(sample.Payload));
            Assert.Equal(Cursor.FromJson(step["cursor_before"]), sample.CursorBefore);
            Assert.Equal(Cursor.FromJson(step["cursor_after"]), sample.CursorAfter);
            Assert.Equal("complete", sample.ContinuityState); Assert.Equal(0, sample.LostCount);
            var packet = Packets.Make(Helpers.Signer(key), Helpers.AgentId, ++sequence, sample, Helpers.Now);
            PacketVerifier.Verify(packet.ToJson(), key); packets.Add(packet.ToJson());
            position = new(sample.Generation, sample.CursorAfter);
        }
        Assert.Null(stream.NextSample(position)); Assert.Null(stream.Begin(policy, Helpers.Now));
        Assert.NotNull(stream.Begin(policy, Helpers.Now.AddHours(12)));
        if (Environment.GetEnvironmentVariable("SLI_DOTNET_INTEROP_DIR") is { Length: > 0 } target)
        {
            Directory.CreateDirectory(target);
            File.WriteAllText(Path.Combine(target, "snapshot-" + name + ".json"), new JsonObject
            { ["public_key_spki_b64"] = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo()), ["config"] = policy.Config.DeepClone(), ["packets"] = packets }.ToJsonString());
        }
    }

    [Fact]
    public void SnapshotQueueSurvivesLostReceiptAndUsesTheSameSignedDeliveryContract()
    {
        var v = Scenario("ad-full"); var policy = Policy(); var files = new PhysicalDurableFiles();
        var stream = new SnapshotStream(_directory, policy.ModuleId, files);
        stream.Freeze(stream.Begin(policy, Helpers.Now, () => CycleId)!, Normalize(v, policy));
        using var key = Helpers.NewKey(); var signer = Helpers.Signer(key); var queuePath = Path.Combine(_directory, "queue");
        SignedPacket first;
        using (var queue = Helpers.Queue(queuePath))
        {
            first = queue.Capture(signer, Helpers.AgentId, stream.NextSample(null)!, Helpers.Now);
            Assert.False(queue.Acknowledge(first, new JsonObject { ["status"] = "committed" }));
            Assert.Single(queue.Pending());
        }
        using (var queue = Helpers.Queue(queuePath))
        {
            Assert.Equal(first.Envelope.PacketId, Assert.Single(queue.Pending()).Envelope.PacketId);
            PacketVerifier.Verify(first.ToJson(), key);
            Assert.Equal(first.Envelope.CursorAfter, stream.NextSample(queue.Captured(policy.ModuleId))!.CursorBefore);
            Assert.True(queue.Acknowledge(first, Helpers.Receipt(first, "duplicate")));
            Assert.Empty(queue.Pending());
        }
    }

    [Fact]
    public void SnapshotFreezeAndQueueFailureNeverAdvanceSourcePosition()
    {
        var policy = Policy(); var files = new FaultyFiles(new PhysicalDurableFiles()); var stream = new SnapshotStream(_directory, policy.ModuleId, files);
        var state = stream.Begin(policy, Helpers.Now)!;
        files.FailWrite = path => path.EndsWith("cycle.json", StringComparison.Ordinal);
        Assert.Throws<IOException>(() => stream.Freeze(state, Normalize(Scenario("ad-full"), policy)));
        Assert.Null(stream.NextSample(null)); files.FailWrite = null; stream.Freeze(state, Normalize(Scenario("ad-full"), policy));
        var first = stream.NextSample(null)!;
        using var queue = Helpers.Queue(Path.Combine(_directory, "small-queue"), maxBytes: 1); using var key = Helpers.NewKey();
        Assert.Throws<QueueFullException>(() => queue.Capture(Helpers.Signer(key), Helpers.AgentId, first, Helpers.Now));
        Assert.Null(queue.Captured(policy.ModuleId)); Assert.Equal(first.CursorAfter, stream.NextSample(null)!.CursorAfter);
    }

    [Theory]
    [InlineData("ad-full")]
    [InlineData("gpo-full")]
    public void BufferLimitFailureCanBeRetriedWithTheNewPolicyAfterRestart(string scenario)
    {
        var original = Policy(scenario);
        var config = original.Config;
        config["buffer_bytes"] = 1;
        var policy = SnapshotPolicy.Parse(original.ModuleId, config);
        var families = Normalize(Scenario(scenario), policy);
        var files = new FaultyFiles(new PhysicalDurableFiles());
        var stream = new SnapshotStream(_directory, policy.ModuleId, files);
        var failed = stream.Begin(policy, Helpers.Now)!;
        Assert.Equal("agent_snapshot_buffer_limit", Assert.Throws<AgentException>(() => stream.Freeze(failed, families)).Code);

        config["buffer_bytes"] = 1_000_000;
        config["policy_revision"] = "2";
        var revised = SnapshotPolicy.Parse(policy.ModuleId, config);
        stream = new SnapshotStream(_directory, policy.ModuleId, files);
        Assert.True(JsonNode.DeepEquals(failed, stream.Begin(policy, Helpers.Now.AddDays(1))));
        files.FailWrite = path => path.EndsWith("cycle.json", StringComparison.Ordinal);
        Assert.Throws<IOException>(() => stream.Begin(revised, Helpers.Now.AddDays(1)));
        files.FailWrite = null;
        stream = new SnapshotStream(_directory, policy.ModuleId, files);
        Assert.True(JsonNode.DeepEquals(failed, stream.Read()));

        var restarted = stream.Begin(revised, Helpers.Now.AddDays(1))!;
        Assert.False(JsonNode.DeepEquals(failed["cycle_id"], restarted["cycle_id"]));
        stream = new SnapshotStream(_directory, policy.ModuleId, files);
        stream.Freeze(restarted, families);
        Assert.Equal("2", stream.NextSample(null)!.PolicyRevision);
    }

    [Fact]
    public void SnapshotScheduleFindsTheLastSlotAcrossTheSpringClockChange()
    {
        var config = Policy().Config;
        config["schedule"] = new JsonObject { ["timezone"] = "Europe/Berlin", ["hours"] = new JsonArray(2) };
        var policy = SnapshotPolicy.Parse(SnapshotPolicy.Ad, config);
        var now = new DateTimeOffset(2026, 3, 30, 1, 0, 0, TimeSpan.FromHours(2));
        Assert.Equal("2026-03-28T01:00:00+00:00", policy.DueSlot(now));
    }

    [Fact]
    public void SnapshotCaptureWaitsIfNoScheduleSlotIsDue()
    {
        var config = Policy().Config;
        config["schedule"] = new JsonObject { ["timezone"] = "UTC", ["hours"] = new JsonArray(2) };
        var policy = SnapshotPolicy.Parse(SnapshotPolicy.Ad, config);
        var stream = new SnapshotStream(_directory, policy.ModuleId, new PhysicalDurableFiles());
        Assert.Null(stream.Begin(policy, DateTimeOffset.MinValue));
        Assert.NotNull(stream.Begin(policy, DateTimeOffset.MinValue.AddHours(2)));
    }

    [Fact]
    public async Task SnapshotModulesReadThroughThePortableInterfaceAndHonorCancellation()
    {
        var reader = new FakeSnapshotReader(Scenario("ad-full")["raw"]!.AsObject());
        var result = await new AdSnapshotModule(reader, new TestClock()).CaptureAsync(Policy(), CancellationToken.None);
        Assert.Equal(6, result.Count); Assert.Equal(1, reader.Reads);
        reader.Raw = Scenario("gpo-full")["raw"]!.AsObject();
        Assert.Equal(2, (await new GpoSnapshotModule(reader).CaptureAsync(Policy("gpo-full"), CancellationToken.None)).Count);
        using var stop = new CancellationTokenSource(); stop.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => new GpoSnapshotModule(reader).CaptureAsync(Policy("gpo-full"), stop.Token));
        Assert.Equal(2, reader.Reads);
    }

    [Fact]
    public void SnapshotReaderShipsPagedServiceIdentityCollectorsWithoutSecretAttributesOrCheckoutPaths()
    {
        var ad = DirectorySnapshotReader.Request(Policy()); var gpo = DirectorySnapshotReader.Request(Policy("gpo-full"));
        var script = ad["collector"]!.GetValue<string>();
        Assert.Contains("$searcher.PageSize = 500", script); Assert.Contains("AuthenticationTypes]::Signing", script);
        var attrs = ad["policy"]!["ldap_attributes"]!.AsArray().Select(n => n!.GetValue<string>()).ToArray();
        Assert.DoesNotContain("unicodepwd", attrs); Assert.DoesNotContain("mslaps-password", attrs); Assert.DoesNotContain("msds-managedpassword", attrs); Assert.DoesNotContain("*", attrs);
        Assert.Contains("$searcher.PageSize = 500", gpo["collector"]!.GetValue<string>());
        Assert.DoesNotContain("$PSScriptRoot", gpo["collector"]!.GetValue<string>());
        Assert.Contains("Export-ModuleMember", gpo["contract"]!.GetValue<string>());
        foreach (var function in new[] { "ConvertFrom-SLIGpoReportXml", "ConvertFrom-SLIGpoPermissionObjects", "Merge-SLIGpoGovernanceAttributes" })
            Assert.Contains(function, gpo["contract"]!.GetValue<string>().Split('\n').Last());
        if (Environment.GetEnvironmentVariable("SLI_DOTNET_INTEROP_DIR") is { Length: > 0 } target)
        {
            Directory.CreateDirectory(target); File.WriteAllText(Path.Combine(target, "gpo-reader-request.json"), gpo.ToJsonString());
        }
    }

    [Theory]
    [InlineData("domain_sid", "S-1-5-21-100000009-200000008-300000007")]
    [InlineData("domain_dns", "different.invalid")]
    public void SnapshotDomainBindingFailsClosed(string field, string value)
    {
        var v = Scenario("ad-full"); var cfg = Policy().Config; cfg[field] = value;
        Assert.Throws<AgentException>(() => Normalize(v, SnapshotPolicy.Parse(SnapshotPolicy.Ad, cfg)));
        var gpo = Scenario("gpo-full"); cfg = Policy("gpo-full").Config; cfg[field] = value;
        Assert.Throws<AgentException>(() => Normalize(gpo, SnapshotPolicy.Parse(SnapshotPolicy.Gpo, cfg)));
    }

    [Fact]
    public void SnapshotPolicyValidatesLimitsSchedulesAndModuleEnablement()
    {
        var cfg = Policy().Config; cfg["capture_seconds"] = 0; Assert.Throws<AgentException>(() => SnapshotPolicy.Parse(SnapshotPolicy.Ad, cfg));
        cfg = Policy().Config; cfg["schedule"]!["hours"] = new JsonArray(18, 6); Assert.Throws<AgentException>(() => SnapshotPolicy.Parse(SnapshotPolicy.Ad, cfg));
        var assignment = PolicyCycleTests.Assignment(); assignment["assigned_modules"] = new JsonArray(new JsonObject
        { ["module_id"] = SnapshotPolicy.Ad, ["enabled"] = false, ["config"] = cfg });
        Assert.Empty(AgentPolicy.Parse(assignment, Helpers.AgentId, EventCatalog.Load()).Snapshots);
        assignment["assigned_modules"]![0]!["config"] = Policy().Config;
        assignment["assigned_modules"]![0]!["enabled"] = true;
        Assert.Single(AgentPolicy.Parse(assignment, Helpers.AgentId, EventCatalog.Load()).Snapshots);
    }

    [Fact]
    public void SnapshotDefaultScheduleUsesTheServersIanaTimezoneOnEveryPlatform()
    {
        var cfg = Policy().Config; cfg.Remove("schedule");
        var policy = SnapshotPolicy.Parse(SnapshotPolicy.Ad, cfg);
        Assert.Equal("2026-10-07T11:00:00+00:00", policy.DueSlot(Helpers.Now));
    }

    [Fact]
    public void SnapshotCursorRejectsMalformedOrNonCanonicalPositions()
    {
        Assert.Throws<AgentException>(() => SnapshotStream.ParseCursor(new("bookmark", "")));
        Assert.Throws<AgentException>(() => SnapshotStream.ParseCursor(new("snapshot", "{}")));
        var sample = JsonNode.Parse(Scenario("ad-full")["samples"]![0]!["payload_canonical"]!.GetValue<string>())!.AsObject();
        var cursor = SnapshotStream.MakeCursor(sample);
        Assert.NotNull(SnapshotStream.ParseCursor(cursor));
        Assert.Throws<AgentException>(() => SnapshotStream.ParseCursor(cursor with { Token = " " + cursor.Token }));
    }
}

internal sealed class FakeSnapshotReader(JsonObject raw) : IDirectorySnapshotReader
{
    public JsonObject Raw { get; set; } = raw;
    public int Reads { get; private set; }
    public Task<JsonObject> ReadAsync(SnapshotPolicy policy, CancellationToken cancellationToken)
    { cancellationToken.ThrowIfCancellationRequested(); Reads++; return Task.FromResult((JsonObject)Raw.DeepClone()); }
}
