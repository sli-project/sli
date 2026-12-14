using System.Text.Json;
using System.Text.Json.Nodes;
using Sli.Server.Access;
using Microsoft.Extensions.Configuration;
using Sli.Server.Ad;
using Sli.Server.Infrastructure;
using Sli.Server.Tests.Storage;
using Xunit;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Tests.Ad;

public sealed class AdDpapiActivityTests
{
    [Fact]
    public async Task Hourly_counts_include_only_authorized_controller_events_and_no_event_identifiers()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        var recent = DateTimeOffset.UtcNow.AddMinutes(-2);
        async Task Seed(long server, string name, int seq)
        {
            var dc = (Guid.NewGuid(), Guid.NewGuid(), server, 1L);
            await ShortEventAdmissionPostgresTests.RegisterDcAsync(db, dc.Item1, dc.Item2, server, 1,
                name, "Security", ct, "System", completePolicy: true);
            foreach (var (flags, ids) in new (ulong, int[])[] { (0x0020000000000000, [4692,4692]),
                (0x0010000000000000, [4693]), (0, [4693]) })
            {
                var rows = await ShortEventAdmissionPostgresTests.SeedAsync(db, ct, registered: dc, eventKinds: ids,
                    occurredAt: flags == 0 ? recent.AddDays(-2) : recent, packetId: Guid.NewGuid(), sequence: seq,
                    firstRecordId: seq++ * 10, hostName: name, eventChannel: "Security", dpapiFlags: flags);
                await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
            }
        }
        await Seed(900001, "first.example.test", 1);
        await Seed(900002, "hidden.example.test", 8);
        async Task<JsonObject> Read(string channel = "Security", int days = 1, string action = "view", bool permitted = true,
            AccessDecision? access = null)
        {
            var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
                { ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user"), ["Sli:Storage:HotRetentionDays"] = days.ToString() }).Build();
            var store = new AdV2Store(new PostgresConnectionFactory(config), config);
            var period = Obj(new { period = new { from_utc = Iso(recent.AddDays(-3)), to_utc = Iso(recent.AddMinutes(1)) } });
            return await store.ReadAsync(new AdV2Request("ad.infrastructure", action, null, [1], period,
                "dpapi_activity", null, false, 100, null, "UTC") { Access = access ?? AdLdapAuditTests.Access(900001, false, false, channel) },
                _ => permitted, ct);
        }
        var report = await Read();
        Assert.Equal("partial", report.Text("state"));
        Assert.True(report["coverage"]!["scope_limited"]!.GetValue<bool>());
        var rows = report["collections"]!["dpapi_activity"]!.AsArray().OfType<JsonObject>().ToArray();
        Assert.Equal(3, rows.Length);
        Assert.Equal(2, rows.Single(row => row.Text("outcome") == "audit_success").Int("occurrences"));
        Assert.Equal(1, rows.Single(row => row.Text("outcome") == "audit_failure").Int("occurrences"));
        Assert.Equal(1, rows.Single(row => row.Text("outcome") == "unknown").Int("occurrences"));
        Assert.All(rows, row => Assert.Equal(["event_id","hour_utc","occurrences","outcome","row_id"], row.Select(pair => pair.Key).Order()));
        Assert.DoesNotContain("example.test", report.ToJsonString());
        Assert.True(JsonNode.DeepEquals(report, await Read(days: 14)));
        var wrongChannel = await Read("System");
        Assert.Empty(wrongChannel["collections"]!["dpapi_activity"]!.AsArray());
        Assert.Equal("partial", wrongChannel.Text("state"));
        Assert.True(wrongChannel["coverage"]!["scope_limited"]!.GetValue<bool>());
        // Both controllers have an identical volume and the same report grants.
        // Restrict only the field capability, before counting the visible rows.
        var baseline = AdLdapAuditTests.Access(900001, false, false, "Security");
        var grant = new AtomicReportGrant(JsonSerializer.SerializeToElement(new { kind = "domain", ids = new[] { 1L } }),
            new HashSet<string> { "security" }, new HashSet<string> { "view" }, 1, 1);
        var both = baseline with { Reports = [new("ad.state", true, [grant]), new("events.explorer", true, [grant])] };
        var bothRows = (await Read(access: both))["collections"]!["dpapi_activity"]!.AsArray();
        Assert.Equal(8L, bothRows.Sum(row => row.Int("occurrences")));
        AccessDecision FieldScope(long server, string? denyChannel = null)
        {
            var policies = both.Capabilities.Policies.ToList();
            policies.Add(new("field.security", "allow", true, false,
                JsonSerializer.SerializeToElement(new { kind = "server", ids = new[] { server } })));
            if (denyChannel is not null)
                policies.Add(new("field.security", "deny", true, false,
                    JsonSerializer.SerializeToElement(new { kind = "channel", values = new[] { denyChannel } })));
            return both with { Capabilities = both.Capabilities with {
                Capabilities = new HashSet<string>(), ResourceCapabilities = new HashSet<string> { "field.security", "events.view" },
                Policies = policies } };
        }
        Assert.True(JsonNode.DeepEquals(report, await Read(access: FieldScope(900001))));
        Assert.Empty((await Read(access: FieldScope(900003)))["collections"]!["dpapi_activity"]!.AsArray());
        Assert.Empty((await Read(access: FieldScope(900001, "Security")))["collections"]!["dpapi_activity"]!.AsArray());
        var restrictedEvents = both with { Capabilities = both.Capabilities with {
            Policies = [..both.Capabilities.Policies, new("events.view", "deny", true, false,
                JsonSerializer.SerializeToElement(new { kind = "server", ids = new[] { 900002L } }))],
        } };
        Assert.True(JsonNode.DeepEquals(report, await Read(access: restrictedEvents)));
        await Assert.ThrowsAsync<AdAccessException>(() => Read(action: "export"));
        await Assert.ThrowsAsync<AdAccessException>(() => Read(permitted: false));
    }
}
