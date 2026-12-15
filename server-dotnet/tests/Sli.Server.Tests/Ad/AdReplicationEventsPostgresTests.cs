using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Sli.Server.Tests.Agents;
using Sli.Server.Ad;
using Sli.Server.Access;
using Sli.Server.Infrastructure;
using Sli.Server.Tests.Storage;
using Xunit;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Tests.Ad;

public sealed class AdReplicationEventsPostgresTests
{
    [Fact]
    public async Task Controller_events_are_scoped_and_counted_once_across_the_hot_boundary()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 588);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var dc = (Guid.NewGuid(), Guid.NewGuid(), 900001L, 1L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc.Item1, dc.Item2, dc.Item3, dc.Item4,
            "dc.example.test", "Security", ct, "System", completePolicy: true);
        var recent = DateTimeOffset.UtcNow.AddMinutes(-2);
        var old = recent.AddDays(-2);
        async Task Write(int batch, string channel, DateTimeOffset at, int[] kinds, string? status = null)
        {
            var fields = status is null ? null : new Dictionary<string,string> {
                ["StatusCode"] = status, ["SourceDRA"] = "CN=sensitive-fixture" };
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: kinds,
                registered: dc, eventChannel: channel, nativeFields: fields, occurredAt: at,
                packetId: Guid.NewGuid(), sequence: batch, firstRecordId: batch * 10);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        }
        async Task SetPolicy(string allow)
        {
            await using var tx = await owner.BeginTransactionAsync(ct);
            await using var cmd = new NpgsqlCommand("""
                insert into sli_agent_policy_history(agent_id,revision,assigned_modules,collection_policy)
                select id,policy_revision+1,jsonb_set(assigned_modules,'{0,config}',
                    assigned_modules#>'{0,config}' || jsonb_build_object(
                        'policy_revision',(policy_revision+1)::text,'allow_event_ids',@allow::jsonb,
                        'channels',jsonb_build_object('Security',true,'System',true,'Directory Service',true,
                            'DNS Server',false,'Microsoft-Windows-PowerShell/Operational',false,
                            'Microsoft-Windows-TaskScheduler/Operational',false,'DFS Replication',true))),
                    collection_policy from sli_agents where id=@id;
                update sli_agents a set assigned_modules=h.assigned_modules,policy_revision=h.revision
                from sli_agent_policy_history h where a.id=@id and h.agent_id=a.id and h.revision=a.policy_revision+1;
                """,owner,tx);
            cmd.Parameters.AddWithValue("allow",allow);
            cmd.Parameters.AddWithValue("id",dc.Item1);
            Assert.Equal(2, await cmd.ExecuteNonQueryAsync(ct));
            await tx.CommitAsync(ct);
        }
        await SetPolicy("null");
        await Write(1, "Directory Service", old, [2095, 1988, 2042, 2087, 2088]);
        await Write(2, "Directory Service", recent, [2087]);
        await Write(3, "Security", recent, [4930], "0");
        await Write(4, "Security", recent, [4930], "0x5");
        await Write(5, "Security", recent, [4930]);
        await Write(6, "DFS Replication", old, [4012,2213,4602,4604]);

        async Task<JsonObject> Read(int days, int hotDays = 1, long domain = 1, int limit = 100, string? cursor = null,
            AccessDecision? access = null, string action = "view")
        {
            var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> {
                ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user"), ["Sli:Storage:HotRetentionDays"] = hotDays.ToString() }).Build();
            var store = new AdV2Store(new PostgresConnectionFactory(config), config);
            var args = Obj(new { period = new { from_utc = Iso(recent.AddDays(-days)), to_utc = Iso(recent.AddMinutes(1)) } });
            return await store.ReadAsync(new AdV2Request("ad.infrastructure", action, null, [domain], args,
                "replication_events", null, false, limit, cursor, "UTC") { Access = access ?? Viewer(owner: true) }, _ => true, ct);
        }
        static JsonObject[] Items(JsonObject result) => result["collections"]!["replication_events"]!.AsArray().OfType<JsonObject>().ToArray();

        var full = await Read(30);
        var rows = Items(full);
        Assert.Equal("ok", full.Text("state"));
        Assert.Equal(12, rows.Length);
        foreach (var id in new[] { 4602, 4604 })
        {
            var row = rows.Single(r => r.Int("event_id") == id);
            Assert.Equal("information", row.Text("category"));
            Assert.Equal(id.ToString(System.Globalization.CultureInfo.InvariantCulture), row.Text("observation"));
        }
        Assert.Equal("4012", rows.Single(r => r.Int("event_id") == 4012).Text("observation"));
        Assert.Equal("error", rows.Single(r => r.Int("event_id") == 2213).Text("category"));
        Assert.Equal(13L, rows.Sum(r => r.Int("occurrences")));
        Assert.Equal(2, rows.Single(r => r.Int("event_id") == 2087).Int("occurrences"));
        Assert.Equal("warning", rows.Single(r => r.Int("event_id") == 2088).Text("category"));
        Assert.Equal("information", rows.Single(r => r.Text("observation") == "source_changed").Text("category"));
        Assert.Equal("information", rows.Single(r => r.Text("observation") == "source_unknown").Text("category"));
        Assert.Equal("error", rows.Single(r => r.Text("observation") == "source_failed").Text("category"));
        Assert.DoesNotContain("sensitive-fixture", full.ToJsonString());
        Assert.True(JsonNode.DeepEquals(full, await Read(30, hotDays: 14)));
        Assert.Equal(4, Items(await Read(1)).Length);
        Assert.Empty(Items(await Read(30, domain: 99)));
        var first = await Read(30, limit: 6);
        var next = await Read(30, limit: 6, cursor: first.Text("next_cursor"));
        Assert.Equal(rows.Select(r => r.Text("row_id")), Items(first).Concat(Items(next)).Select(r => r.Text("row_id")));
        Assert.Null(next["next_cursor"]);
        await SetPolicy("[4624]");
        var restricted = await Read(30);
        Assert.Equal("partial", restricted.Text("state"));
        Assert.True(restricted["coverage"]!["policy_incomplete"]!.GetValue<bool>());
        Assert.Equal(rows.Length, Items(restricted).Length);
        Assert.DoesNotContain("4624", restricted["coverage"]!.ToJsonString());
        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/588_ad_dc_dfs_replication.sql");
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        await SetPolicy("null");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.True(JsonNode.DeepEquals(full, await Read(30)));

        var hidden = (Guid.NewGuid(), Guid.NewGuid(), 900002L, 1L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, hidden.Item1, hidden.Item2, hidden.Item3, hidden.Item4,
            "hidden.example.test", "Security", ct, "System", completePolicy: true);
        var oldHidden = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [2087], registered: hidden,
            eventChannel: "Directory Service", occurredAt: old, packetId: Guid.NewGuid(), sequence: 1,
            firstRecordId: 99, hostName: "hidden.example.test");
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, oldHidden, ct);
        var ownerResult = await Read(30);
        Assert.Equal(14L, Items(ownerResult).Sum(row => row.Int("occurrences")));
        Assert.Contains(Items(ownerResult), row => row.Text("controller") == "hidden.example.test");

        var thisServer = new { kind = "server", ids = new[] { dc.Item3 } };
        var thisChannel = new { kind = "channel", values = new[] { "Directory Service" } };
        var otherServer = new { kind = "server", ids = new[] { hidden.Item3 } };
        var otherDomain = new { kind = "domain", ids = new[] { 2L } };
        var allowed = Viewer(scoped: [Policy("events.view", "allow", thisServer)]);
        var scoped = await Read(30, access: allowed);
        Assert.Equal("partial", scoped.Text("state"));
        Assert.True(scoped["coverage"]!["scope_limited"]!.GetValue<bool>());
        Assert.False(scoped["coverage"]!["policy_incomplete"]!.GetValue<bool>());
        Assert.Equal(13L, Items(scoped).Sum(row => row.Int("occurrences")));
        Assert.Equal(2L, Items(scoped).Single(row => row.Int("event_id") == 2087).Int("occurrences"));
        Assert.DoesNotContain("hidden", scoped.ToJsonString());

        var masked = Viewer(scoped: [Policy("events.view", "allow", thisServer),
            Policy("field.technical", "allow", thisChannel), Policy("field.identity_basic", "deny", thisChannel)]);
        var channelOnly = await Read(30, access: masked);
        Assert.Equal(6L, Items(channelOnly).Sum(row => row.Int("occurrences")));
        Assert.DoesNotContain("example.test", channelOnly.ToJsonString());
        Assert.DoesNotContain("900001", channelOnly.ToJsonString());
        Assert.All(Items(channelOnly), row => { Assert.Null(row["controller"]); Assert.Null(row["domain_name"]); });
        Assert.True(JsonNode.DeepEquals(channelOnly, await Read(30, hotDays: 14, access: masked)));

        foreach (var access in new[] {
            Viewer(scoped: [Policy("events.view", "allow", thisServer), Policy("field.technical", "allow", otherServer)]),
            Viewer(scoped: [Policy("events.view", "allow", thisServer), Policy("field.security", "deny", thisServer)]),
            Viewer(scoped: [Policy("events.view", "allow", otherDomain)]),
            Viewer(scoped: [Policy("events.view", "allow", thisServer)], reportScope: otherDomain)
        })
        {
            var invisible = await Read(30, access: access);
            Assert.Empty(Items(invisible));
            Assert.True(invisible["coverage"]!["scope_limited"]!.GetValue<bool>());
        }

        var wrongExport = Viewer(scoped: [Policy("events.view", "allow", thisServer), Policy("reports.export", "allow", otherServer)]);
        var deniedExport = Viewer(scoped: [Policy("events.view", "allow", thisServer), Policy("reports.export", "deny", thisServer)]);
        Assert.Empty(Items(await Read(30, access: wrongExport, action: "export")));
        Assert.Empty(Items(await Read(30, access: deniedExport, action: "export")));
        Assert.NotEmpty(Items(await Read(30, access: deniedExport)));
        var export = Viewer(scoped: [Policy("events.view", "allow", thisServer), Policy("reports.export", "allow", thisChannel)]);
        var csvRows = (await Read(30, access: export, action: "export"))["collections"]!["replication_events"]!.AsArray();
        var columns = AdV2Endpoints.Definitions["ad.infrastructure"]!["declaration"]!["views"]!.AsArray()
            .Single(view => view.Text("key") == "replication_events")!["columns"]!.AsArray();
        string csv = AdV2Endpoints.Csv(columns, csvRows);
        Assert.Contains("dc.example.test", csv);
        Assert.DoesNotContain("hidden", csv);
        Assert.DoesNotContain("4930", csv);
        Assert.DoesNotContain("2213", csv);
    }

    private static CapabilityPolicy Policy(string key, string effect, object scope) =>
        new(key, effect, true, false, JsonSerializer.SerializeToElement(scope));

    private static AccessDecision Viewer(bool owner = false, CapabilityPolicy[]? scoped = null, object? reportScope = null)
    {
        string[] fields = ["identity_basic", "technical", "security"];
        string[] keys = ["events.view", "reports.export", .. fields.Select(field => "field." + field)];
        var policies = scoped ?? [];
        var globals = keys.Except(policies.Where(policy => policy.Effect == "allow").Select(policy => policy.CapabilityKey)).ToHashSet();
        var resources = policies.Where(policy => policy.Effect == "allow").Select(policy => policy.CapabilityKey).ToHashSet();
        var caps = new CapabilityDecisionSet(owner, globals, resources, policies, new Dictionary<string, JsonElement>());
        var grant = new AtomicReportGrant(JsonSerializer.SerializeToElement(reportScope ?? new { kind = "domain", ids = new[] { 1L } }),
            fields.ToHashSet(), new HashSet<string> { "view", "export" }, 1, 1);
        return new("fixture", caps, [new("ad.state", true, [grant]), new("events.explorer", true, [grant])]);
    }
}
