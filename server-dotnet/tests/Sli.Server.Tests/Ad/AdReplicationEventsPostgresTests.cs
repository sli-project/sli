using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Sli.Server.Tests.Agents;
using Sli.Server.Ad;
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
        await Write(6, "DFS Replication", old, [4012,2213]);

        async Task<JsonObject> Read(int days, int hotDays = 1, long domain = 1, int limit = 100, string? cursor = null)
        {
            var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> {
                ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user"), ["Sli:Storage:HotRetentionDays"] = hotDays.ToString() }).Build();
            var store = new AdV2Store(new PostgresConnectionFactory(config), config);
            var args = Obj(new { period = new { from_utc = Iso(recent.AddDays(-days)), to_utc = Iso(recent.AddMinutes(1)) } });
            return await store.ReadAsync(new AdV2Request("ad.infrastructure", "view", null, [domain], args,
                "replication_events", null, false, limit, cursor, "UTC"), _ => true, ct);
        }
        static JsonObject[] Items(JsonObject result) => result["collections"]!["replication_events"]!.AsArray().OfType<JsonObject>().ToArray();

        var full = await Read(30);
        var rows = Items(full);
        Assert.Equal("ok", full.Text("state"));
        Assert.Equal(10, rows.Length);
        Assert.Equal("4012", rows.Single(r => r.Int("event_id") == 4012).Text("observation"));
        Assert.Equal("error", rows.Single(r => r.Int("event_id") == 2213).Text("category"));
        Assert.Equal(11L, rows.Sum(r => r.Int("occurrences")));
        Assert.Equal(2, rows.Single(r => r.Int("event_id") == 2087).Int("occurrences"));
        Assert.Equal("warning", rows.Single(r => r.Int("event_id") == 2088).Text("category"));
        Assert.Equal("information", rows.Single(r => r.Text("observation") == "source_changed").Text("category"));
        Assert.Equal("information", rows.Single(r => r.Text("observation") == "source_unknown").Text("category"));
        Assert.Equal("error", rows.Single(r => r.Text("observation") == "source_failed").Text("category"));
        Assert.DoesNotContain("sensitive-fixture", full.ToJsonString());
        Assert.True(JsonNode.DeepEquals(full, await Read(30, hotDays: 14)));
        Assert.Equal(4, Items(await Read(1)).Length);
        Assert.Empty(Items(await Read(30, domain: 99)));
        var first = await Read(30, limit: 5);
        var next = await Read(30, limit: 5, cursor: first.Text("next_cursor"));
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
    }
}
