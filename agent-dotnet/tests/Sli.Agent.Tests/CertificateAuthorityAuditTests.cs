using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Agent.Service;
using Sli.Agent.Tests.Support;
using Sli.Agent.Windows;
using Xunit;
using static Sli.Agent.Core.CertificateAuthorityAudit;

namespace Sli.Agent.Tests;

public sealed class CertificateAuthorityAuditTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);
    private static readonly string Host = Guid.NewGuid().ToString();
    private static readonly string Agent = Guid.NewGuid().ToString();
    private static readonly string Authority = new('a', 64);

    [Theory]
    [InlineData("ServerNT", "running", "Fixture CA", "available")]
    [InlineData("LanmanNT", "running", "Fixture CA", "available")]
    [InlineData("LanmanNT", "running", null, "unconfirmed")]
    [InlineData("LanmanNT", "running", " ", "unconfirmed")]
    [InlineData("LanmanNT", "running", @"Fixture\Other", "unconfirmed")]
    [InlineData("LanmanNT", "missing", null, "missing")]
    [InlineData("LanmanNT", "stopped", "Fixture CA", "stopped")]
    [InlineData("WinNT", "running", "Fixture CA", "unconfirmed")]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void Journal_checks_host_service_and_active_authority_before_security(
        string product, string service, string? active, string expected)
    {
        bool checkedAccess = false;
        var role = CertificateAuthorityJournal.Inspect(product, Host, () => service, () => active, () => checkedAccess = true);
        Assert.Equal(expected, role.Status);
        Assert.Equal(expected == "available", checkedAccess);
        if (checkedAccess) Assert.True(Fingerprint(JsonValue.Create(role.Fingerprint)));
        else Assert.Null(role.Fingerprint);
    }

    [Theory]
    [InlineData("probe")]
    [InlineData("read")]
    public void Signed_configuration_contains_only_nullable_facts(string command)
    {
        var journal = new Journal { Current = new("available", Authority, new(true, false, null)) };
        var sample = Sample(journal, Input(command))!;
        Assert.True(sample["configuration"]!["applicant_san"]!.GetValue<bool>());
        Assert.False(sample["configuration"]!["broad_management"]!.GetValue<bool>());
        Assert.Null(sample["configuration"]!["unsafe_web"]);
        journal.Heads = 0;
        journal.Changed = true;
        Assert.Null(Sample(journal)!["configuration"]);
    }

    [Fact]
    public void Policy_and_web_checks_require_the_exposed_setting()
    {
        if (!OperatingSystem.IsWindows()) return;
        Assert.True(CertificateAuthoritySettings.ApplicantSan(0x40002));
        Assert.False(CertificateAuthoritySettings.ApplicantSan(0x20002));
        Assert.True(CertificateAuthoritySettings.UnsafeWeb(true, 0, 2));
        Assert.True(CertificateAuthoritySettings.UnsafeWeb(true, 8, 1));
        Assert.False(CertificateAuthoritySettings.UnsafeWeb(true, 8, 2));
        Assert.False(CertificateAuthoritySettings.UnsafeWeb(false, 0, 0));
    }

    [Theory]
    [InlineData("D:(A;;0x1;;;AU)", true, true)]
    [InlineData("D:(A;;0x2;;;WD)", true, false)]
    [InlineData("D:(A;;GA;;;BU)", true, true)]
    [InlineData("D:(A;;0x20;;;S-1-5-21-100000001-200000002-300000003-513)", false, true)]
    [InlineData("D:(A;;WD;;;AU)", false, true)]
    [InlineData("D:(A;;GA;;;BA)", false, false)]
    [InlineData("D:(A;;GR;;;AU)", false, false)]
    [InlineData("D:(A;CIIO;GA;;;AU)", false, false)]
    [InlineData("D:(D;;GA;;;WD)(A;;GA;;;AU)", false, false)]
    public void Only_broad_applicable_writes_are_exposed(string sddl, bool ca, bool directory)
    {
        if (!OperatingSystem.IsWindows()) return;
        var descriptor = new System.Security.AccessControl.RawSecurityDescriptor(sddl);
        Assert.Equal(ca, CertificateAuthoritySettings.BroadAccess(descriptor, 3));
        var bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);
        foreach (var name in new[] { "Public Key Services", "NTAuthCertificates", "Enrollment Services", "ca.example.test" })
        {
            var rows = CertificateAuthoritySettings.PkiWrites(new JsonArray(new JsonObject
                { ["name"] = name, ["acl"] = Convert.ToBase64String(bytes) }));
            if (directory) Assert.Equal(name, Assert.Single(rows)!.ToString());
            else Assert.Empty(rows);
        }
    }

    private sealed class Journal : IJournal
    {
        internal Role Current = new("available", Authority);
        internal Entry[] Data = [new(4882, 3, Now, Channel, Provider, true), new(4885, 2, Now.AddDays(-1), Channel, Provider, true)];
        internal bool Denied, Changed, Recent;
        internal int Checks, Heads, Reads;
        public Role Inspect()
        {
            Checks++;
            if (Denied) throw new UnauthorizedAccessException();
            return Current;
        }
        public Boundary Head()
        {
            Heads++;
            return new(Changed && Heads > 1 ? 2 : 1, Now.AddHours(Recent ? -1 : -25), null);
        }
        public IEnumerable<Entry> Read(DateTimeOffset from, DateTimeOffset to)
        {
            Assert.Equal(Now.AddDays(-1), from);
            Assert.Equal(Now, to);
            Reads++;
            return Data;
        }
    }

    private static JsonObject Input(string command = "read") => new()
    {
        ["agent_id"] = Agent, ["source_id"] = Host, ["revision"] = 7, ["command"] = command,
        ["challenge"] = Guid.NewGuid().ToString(), ["authority"] = command == "probe" ? null : Authority,
        ["issued_at"] = Iso8601.Format(Now), ["client_at"] = Iso8601.Format(Now.AddSeconds(-2)),
    };

    private static JsonObject? Sample(Journal journal, JsonObject? request = null)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var packet = Collect(request ?? Input(), Agent, Host, 7, Now.AddSeconds(-2), Now, new EcdsaPacketSigner(key), journal);
        if (packet is null) return null;
        var report = packet[Report]!.AsObject();
        Assert.True(key.VerifyData(CanonicalJson.ToBytes(report), Convert.FromBase64String(packet["signature"]!.ToString()),
            HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        return report["observation"]!.AsObject();
    }

    [Theory]
    [InlineData("LanmanNT", AdDcModule.ModuleId, "probe", true)]
    [InlineData("LanmanNT", AdDcModule.ModuleId, "read", true)]
    [InlineData("LanmanNT", AdDcModule.ModuleId, null, false)]
    [InlineData("LanmanNT", AdDcModule.ModuleId, "read", false, "paused")]
    [InlineData("LanmanNT", AdDcModule.ModuleId, "read", false, "active", 121)]
    [InlineData("ServerNT", null, "read", true)]
    [InlineData("WinNT", WorkstationsModule.ModuleId, "read", false)]
    [InlineData("WinNT", null, "read", false)]
    [InlineData("WinNT", AdDcModule.ModuleId, "read", false)]
    [InlineData("LanmanNT", null, "read", false)]
    [InlineData("ServerNT", AdDcModule.ModuleId, "read", false)]
    [InlineData("ServerNT", WorkstationsModule.ModuleId, "read", false)]
    public void Runtime_opens_the_CA_journal_only_for_matching_server_assignments(
        string product, string? module, string? command, bool expected, string state = "active", int elapsedSeconds = 0)
    {
        var assignment = PolicyCycleTests.Assignment(state);
        assignment["agent_id"] = Agent;
        assignment["policy_revision"] = 7;
        if (command is not null) assignment[Request] = Input(command);
        if (module is null) assignment["assigned_modules"] = new JsonArray();
        if (module == AdDcModule.ModuleId)
            assignment["assigned_modules"] = new JsonArray(new JsonObject
            {
                ["module_id"] = module, ["enabled"] = true,
                ["config"] = new JsonObject { ["source_name"] = "dc.example.test", ["connect_address"] = "dc.example.test" },
            });
        var policy = AgentPolicy.Parse(assignment, Agent, EventCatalog.Load());
        using var ca = new TestAuthority(Now);
        using var identity = new AgentIdentity(Agent, ca.Root, Helpers.NewKey(), "");
        var clock = new TestClock { Now = Now };
        using var runtime = new AgentRuntime(Microsoft.Extensions.Options.Options.Create(new AgentOptions()), clock);
        var journal = new Journal();
        long started = clock.GetTimestamp() - elapsedSeconds * clock.TimestampFrequency;
        var packet = runtime.CollectCertificateAuthority(policy, assignment, () => product,
            identity, Host, Now.AddSeconds(-2), started, journal);

        Assert.Equal(expected, journal.Checks > 0);
        Assert.Equal(expected && command == "read" ? 1 : 0, journal.Reads);
        if (!expected) { Assert.Null(packet); return; }
        var report = Assert.IsType<JsonObject>(packet![Report]);
        Assert.True(JsonNode.DeepEquals(assignment[Request], report["request"]));
        Assert.Equal(command == "read" ? "read" : "available", report["observation"]!["status"]!.ToString());
    }

    [Fact]
    public void Probe_sends_no_records_and_read_is_bound_to_local_authority()
    {
        var journal = new Journal();
        Assert.Equal("available", Sample(journal, Input("probe"))!["status"]!.ToString());
        Assert.Equal(0, journal.Heads);
        Assert.Equal(0, journal.Reads);
        journal.Current = new("available", new string('b', 64));
        Assert.Equal("changed", Sample(journal)!["status"]!.ToString());
        Assert.Equal(0, journal.Reads);
        journal.Current = new("missing");
        Assert.Equal("missing", Sample(journal)!["status"]!.ToString());
        journal.Denied = true;
        Assert.Equal("denied", Sample(journal)!["status"]!.ToString());
        Assert.Equal(0, journal.Reads);
    }

    [Fact]
    public void Requests_for_other_sources_or_commands_do_not_even_probe()
    {
        var journal = new Journal();
        foreach (string key in new[] { "agent_id", "source_id", "revision", "command", "challenge", "authority",
            "issued_at", "client_at", "unexpected" })
        {
            var request = Input();
            request[key] = "invalid";
            Assert.Null(Sample(journal, request));
        }
        var stale = Input();
        stale["issued_at"] = Iso8601.Format(Now.AddHours(-1));
        Assert.Null(Sample(journal, stale));
        Assert.Equal(0, journal.Checks);
    }

    [Fact]
    public void Only_two_local_security_header_types_survive_in_descending_record_order()
    {
        var journal = new Journal();
        var sample = Sample(journal)!;
        Assert.Equal("read", sample["status"]!.ToString());
        var events = sample["events"]!.AsArray();
        Assert.Equal(new[] { 4882, 4885 }, events.Select(row => row!["id"]!.GetValue<int>()));
        Assert.All(events, row => Assert.True(JsonRead.HasExactly(row!.AsObject(), "id", "record", "at")));
        var second = journal.Data[1];
        foreach (var bad in new[] { second with { Id = 4624 }, second with { Record = 3 }, second with { At = Now.AddDays(-2) },
            second with { At = Now.AddSeconds(1) }, second with { Local = false }, second with { Provider = "other" },
            second with { Channel = "System" }, second with { Record = null } })
        {
            journal.Data[1] = bad;
            var invalid = Sample(journal)!;
            Assert.Equal("unavailable", invalid["status"]!.ToString());
            Assert.Empty(invalid["events"]!.AsArray());
        }
    }

    [Fact]
    public void Distinguish_empty_incomplete_capped_and_replaced_windows()
    {
        var journal = new Journal { Data = [] };
        Assert.Equal("read", Sample(journal)!["status"]!.ToString());
        journal.Recent = true;
        Assert.Equal("partial", Sample(journal)!["status"]!.ToString());
        journal.Recent = false;
        journal.Data = Enumerable.Range(1, Limit + 1).Reverse().Select(i => new Entry(4882, i, Now, Channel, Provider, true)).ToArray();
        var limited = Sample(journal)!;
        Assert.Equal("partial", limited["status"]!.ToString());
        Assert.Equal(Limit, limited["events"]!.AsArray().Count);
        var changed = Sample(new Journal { Changed = true })!;
        Assert.Equal("changed", changed["status"]!.ToString());
        Assert.Empty(changed["events"]!.AsArray());
    }
}
