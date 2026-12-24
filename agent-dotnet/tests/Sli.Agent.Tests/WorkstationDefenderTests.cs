using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class WorkstationDefenderTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-12-01T10:00:00Z");

    [Fact]
    public void Firewall_requires_explicit_offer_and_survives_unavailable_antivirus()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new JsonObject
        {
            ["challenge"] = Guid.NewGuid().ToString(), ["source_id"] = "fixture", ["revision"] = 1,
            ["from_utc"] = Iso8601.Format(Now),
        };
        int reads = 0;
        JsonObject? Collect() => WorkstationDefender.Collect(request, "agent", "fixture", 1, Now,
            new EcdsaPacketSigner(key), () => throw new UnauthorizedAccessException(), (_,_) => new(false, []),
            () => { reads++; return new(true, false, true, true, false, 5); });
        Assert.False(Collect()![WorkstationDefender.Report]!.AsObject().ContainsKey("firewall"));
        request[WorkstationDefender.FirewallOffer] = false;
        Assert.Null(Collect());
        Assert.Equal(0, reads);
        request[WorkstationDefender.FirewallOffer] = true;
        var body = Collect()!;
        var report = body[WorkstationDefender.Report]!.AsObject();
        Assert.True(key.VerifyData(CanonicalJson.ToBytes(report), Convert.FromBase64String(body["signature"]!.ToString()),
            HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        var fw = report["firewall"]!.AsObject();
        Assert.True(WorkstationDefender.ValidFirewall(fw));
        Assert.Equal(5, fw["active_profiles"]!.GetValue<int>());
        foreach (var invalid in new JsonNode[] { -1, 8, 2.5, "1", false })
        {
            fw["active_profiles"] = invalid;
            Assert.False(WorkstationDefender.ValidFirewall(fw));
        }
        fw["active_profiles"] = null;
        fw["public"] = 1;
        Assert.False(WorkstationDefender.ValidFirewall(fw));
        fw["public"] = null;
        fw["extra"] = null;
        Assert.False(WorkstationDefender.ValidFirewall(fw));
    }

    [Fact]
    public void Only_active_firewall_with_a_product_guid_replaces_windows_protection()
    {
        const string guid = "{11111111-2222-3333-4444-555555555555}";
        // Security Center returned the literal "NULL" for the built-in firewall on Windows 10.
        Assert.False(Windows.WindowsFirewallReader.ActiveReplacement(0, "NULL"));
        Assert.False(Windows.WindowsFirewallReader.ActiveReplacement(0, "null"));
        Assert.False(Windows.WindowsFirewallReader.ActiveReplacement(0, ""));
        Assert.False(Windows.WindowsFirewallReader.ActiveReplacement(0, null));
        Assert.False(Windows.WindowsFirewallReader.ActiveReplacement(0, " "));
        Assert.True(Windows.WindowsFirewallReader.ActiveReplacement(0, guid));
        Assert.Throws<InvalidOperationException>(() => Windows.WindowsFirewallReader.ActiveReplacement(0, "abc"));
        foreach (var inactive in new[] { 1, 2, 3 })
            Assert.False(Windows.WindowsFirewallReader.ActiveReplacement(inactive, guid));
        Assert.Throws<InvalidOperationException>(() => Windows.WindowsFirewallReader.ActiveReplacement(4, guid));
    }

    [Fact]
    public void Missing_ambiguous_and_unreadable_values_stay_unknown()
    {
        var state = Windows.WindowsFirewallReader.Measure(
            () => [("Domain", 1), ("Domain", 0), ("Public", 2), ("Private", 0)],
            () => 8, () => "running", () => false);
        Assert.Null(state.Domain);
        Assert.Null(state.Public);
        Assert.Null(state.ActiveProfiles);
        Assert.False(state.Private);
        var denied = Windows.WindowsFirewallReader.Measure(() => throw new UnauthorizedAccessException(),
            () => 3, () => "unknown", () => throw new UnauthorizedAccessException());
        Assert.Null(denied.Domain);
        Assert.Null(denied.ServiceRunning);
        Assert.Null(denied.ThirdParty);
        Assert.Equal(3, denied.ActiveProfiles);
    }

    [Theory]
    [InlineData(0, false)]
    [InlineData(1, true)]
    public void Interrupted_profile_enumeration_preserves_domain(int enabled, bool expected)
    {
        IEnumerable<(string, int)> Profiles()
        {
            yield return ("Domain", enabled);
            throw new UnauthorizedAccessException();
        }

        var state = Windows.WindowsFirewallReader.Measure(Profiles, () => 1, () => "running", () => false);
        Assert.Equal(expected, state.Domain);
        Assert.Null(state.Private);
        Assert.Null(state.Public);
    }

    private static JsonObject Components()
    {
        var values = ProtectionSnapshot.Unavailable()["components"]!.DeepClone().AsObject();
        values["tamper_protected"] = false;
        values["real_time_protection_enabled"] = true;
        values["engine_version"] = "1.1.12345.4";
        return values;
    }

    [Fact]
    public void Summary_cannot_override_an_explicit_profile_exclusion()
    {
        Assert.True(WorkstationDefender.ProfileAllows(WorkstationPolicy.Parse(new JsonObject())));
        Assert.False(WorkstationDefender.ProfileAllows(WorkstationPolicy.Parse(new JsonObject
            { ["families"] = new JsonObject { ["protection"] = false } })));
        Assert.False(WorkstationDefender.ProfileAllows(WorkstationPolicy.Parse(new JsonObject
            { ["deny_event_ids"] = new JsonArray(5001) })));
    }

    [Fact]
    public void Only_numeric_version_and_status_flags_are_accepted()
    {
        var values = Components();
        var valid = WorkstationDefender.FromOutput(0, values.ToJsonString());
        Assert.Equal("1.1.12345.4", valid.Engine);
        Assert.False(valid.State["components"]!["tamper_protected"]!.GetValue<bool>());
        Assert.Null(valid.State["components"]!["antivirus_enabled"]);
        values["engine_version"] = "1.1.2.3 extra";
        Assert.Null(WorkstationDefender.FromOutput(0,values.ToJsonString()).Engine);
        values["other"] = "forbidden";
        Assert.Equal("unavailable",WorkstationDefender.FromOutput(0,values.ToJsonString()).State["state"]!.ToString());
    }

    private static JsonObject? Observe(Func<DateTimeOffset,DateTimeOffset,WorkstationDefender.Journal> read, string source = "fixture", int rev = 1)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var summary = WorkstationDefender.Collect(new JsonObject
        {
            ["challenge"] = Guid.NewGuid().ToString(), ["source_id"] = "fixture", ["revision"] = 1,
            ["from_utc"] = Iso8601.Format(Now.AddDays(-3)),
        }, "agent", source, rev, Now, new EcdsaPacketSigner(key), () => WorkstationDefender.FromOutput(0,Components().ToJsonString()), read);
        if (summary is null) return null;
        var packet = summary[WorkstationDefender.Report]!.AsObject();
        Assert.True(key.VerifyData(CanonicalJson.ToBytes(packet), Convert.FromBase64String(summary["signature"]!.ToString()),
            HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        return packet;
    }

    [Fact]
    public void Only_windowed_local_headers_count_and_an_action_never_replaces_a_detection()
    {
        WorkstationDefender.EventHeader Item(int id) => new(WorkstationDefender.Channel, WorkstationDefender.Provider, id, Now.AddHours(-1));
        var report = Observe((from,to) =>
        {
            Assert.Equal(Now.AddHours(-24),from);
            Assert.Equal(Now,to);
            return new(true,[Item(1116),Item(1117),Item(1121),Item(1122),Item(1129),Item(5007),Item(5013),
                Item(1116) with { Provider = "foreign" },Item(1116) with { Channel = "System" },
                Item(1116) with { Time = Now.AddDays(-2) },Item(1116) with { Time = null },Item(999)]);
        })!;
        Assert.Equal("partial",report["journal"]!.ToString());
        Assert.Equal(7,report["counts"]!.AsObject().Count);
        Assert.All(report["counts"]!.AsObject(), pair => Assert.Equal(1,pair.Value!.GetValue<int>()));
        Assert.DoesNotContain("foreign",report.ToJsonString());
        Assert.Equal("partial",Observe((_,_) => new(true, Enumerable.Repeat(Item(1116),129)))!["journal"]!.ToString());
    }

    [Fact]
    public void Ineligible_requests_do_not_read_and_no_access_differs_from_empty()
    {
        int calls = 0;
        WorkstationDefender.Journal Denied(DateTimeOffset from,DateTimeOffset to) { calls++; throw new UnauthorizedAccessException(); }
        Assert.Null(Observe(Denied,"other"));
        Assert.Null(Observe(Denied,rev:2));
        Assert.Equal(0,calls);
        Assert.Equal("denied",Observe(Denied)!["journal"]!.ToString());
        Assert.Equal("read",Observe((_,_) => new(true,[]))!["journal"]!.ToString());
        Assert.Equal("disabled",Observe((_,_) => new(false,[]))!["journal"]!.ToString());
        Assert.Equal("unavailable",Observe((_,_) => throw new IOException())!["journal"]!.ToString());
    }
}
