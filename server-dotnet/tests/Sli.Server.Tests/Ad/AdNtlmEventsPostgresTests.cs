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

public sealed class AdNtlmEventsPostgresTests
{
    [Fact]
    public async Task Ntlm_levels_are_independent_of_signing_and_client_visibility_is_scoped()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 591);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var dc = (Guid.NewGuid(), Guid.NewGuid(), 900001L, 1L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc.Item1, dc.Item2, dc.Item3, dc.Item4,
            "dc.example.test", "Security", ct, "System", completePolicy: true);
        var recent = DateTimeOffset.UtcNow.AddMinutes(-2);
        var old = recent.AddDays(-2);
        async Task Write(int batch, string channel, DateTimeOffset at, int[] kinds, string? status = null)
        {
            var fields = new Dictionary<string,string> {
                ["RemoteClientMachine"] = "client.example.test", ["ServerName"] = "member.example.test",
                ["SChannelName"] = "peer.example.test", ["WorkstationName"] = "declared.example.test",
                ["UserName"] = "sensitive-fixture"
            };
            if (status is not null) fields["NegotiatedFlags"] = status;
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: kinds,
                registered: dc, eventChannel: channel, nativeFields: fields, occurredAt: at,
                packetId: Guid.NewGuid(), sequence: batch, firstRecordId: batch * 10);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        }
        async Task SetPolicy(string allow, bool stale = false, bool enabled = true)
        {
            await using var tx = await owner.BeginTransactionAsync(ct);
            await using var cmd = new NpgsqlCommand("""
                insert into sli_agent_policy_history(agent_id,revision,assigned_modules,collection_policy)
                select id,policy_revision+1,jsonb_set(assigned_modules,'{0,config}',
                    assigned_modules#>'{0,config}' || jsonb_build_object(
                        'policy_revision',(policy_revision+1)::text,'allow_event_ids',@allow::jsonb,
                        'channels',jsonb_build_object('Security',true,'System',true,'Directory Service',true,
                            'DNS Server',false,'Microsoft-Windows-PowerShell/Operational',false,
                            'Microsoft-Windows-TaskScheduler/Operational',false,'DFS Replication',false,'Microsoft-Windows-NTLM/Operational',true))),
                    collection_policy from sli_agents where id=@id;
                update sli_agents a set assigned_modules=h.assigned_modules,policy_revision=h.revision,applied_policy_revision=h.revision,
                    rights_probe=rights_probe || '{"dc_ntlm_v1":true}'::jsonb,
                    windows_audit=jsonb_build_object('policy_revision',h.revision,'dc_audit_support','v1',
                        'checked_at',@stamp,'reported_at',@stamp,'dc_settings',
                        jsonb_build_array(jsonb_build_object('name','Microsoft-Windows-NTLM/Operational','enabled',@enabled,'state','ok')))

                from sli_agent_policy_history h where a.id=@id and h.agent_id=a.id and h.revision=a.policy_revision+1;
                """,owner,tx);
            cmd.Parameters.AddWithValue("allow",allow);
            cmd.Parameters.AddWithValue("stamp", Iso(stale ? old : recent));
            cmd.Parameters.AddWithValue("enabled", enabled);
            cmd.Parameters.AddWithValue("id",dc.Item1);
            Assert.Equal(2, await cmd.ExecuteNonQueryAsync(ct));
            await tx.CommitAsync(ct);
        }
        await SetPolicy("null");
        const string log = "Microsoft-Windows-NTLM/Operational";
        await Write(1, log, old, [4023], "0xE0888215");
        await Write(2, log, recent, [4023, 4022], "0xE0888215");
        await Write(3, log, recent, [4022], "0x00008000");
        await Write(4, log, recent, [8004]);
        await Write(5, log, recent, [4030,4031,4032,4033]);
        await Write(6, log, recent, [4023], "invalid");

        async Task<JsonObject> Read(int days, int hotDays = 1, long domain = 1, int limit = 100, string? cursor = null, bool permitted = true,
            AccessDecision? access = null, string action = "view")
        {
            var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> {
                ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user"), ["Sli:Storage:HotRetentionDays"] = hotDays.ToString() }).Build();
            var store = new AdV2Store(new PostgresConnectionFactory(config), config);
            var args = Obj(new { period = new { from_utc = Iso(recent.AddDays(-days)), to_utc = Iso(recent.AddMinutes(1)) } });
            return await store.ReadAsync(new AdV2Request("ad.infrastructure", action, null, [domain], args,
                "ntlm_events", null, false, limit, cursor, "UTC")
                { Access = access ?? AdLdapAuditTests.Access(dc.Item3, true, true, log) }, _ => permitted, ct);
        }
        static JsonObject[] Items(JsonObject result) => result["collections"]!["ntlm_events"]!.AsArray().OfType<JsonObject>().ToArray();

        var full = await Read(30);
        var rows = Items(full);
        static JsonNode? Source(JsonObject result) => Assert.Single(result["coverage"]!["ntlm_sources"]!.AsArray());
        Assert.Equal("partial", full.Text("state"));
        Assert.Equal("generation_unknown", Source(full).Text("state"));
        Assert.True(Source(full)!["channel_enabled"]!.GetValue<bool>());
        Assert.NotNull(Source(full)!["checked_at"]);
        Assert.DoesNotContain(dc.Item1.ToString(), full.ToJsonString());
        var manager = await Read(30, access: AdLdapAuditTests.Access(dc.Item3, true, true, log, manage: true));
        Assert.Equal(dc.Item1.ToString(), Source(manager).Text("agent_id"));
        foreach (var denied in new[] { AdLdapAuditTests.Access(dc.Item3, true, true, "System"),
            AdLdapAuditTests.Access(dc.Item3, true, false, log), AdLdapAuditTests.Access(dc.Item3, false, true, log),
            AdLdapAuditTests.Access(dc.Item3 + 1, true, true, log), AdLdapAuditTests.Access(dc.Item3, true, true, log, events: false) })
        {
            var hidden = await Read(30, access: denied);
            Assert.Empty(Items(hidden));
            Assert.True(hidden["coverage"]!["scope_limited"]!.GetValue<bool>());
            Assert.Empty(hidden["coverage"]!["ntlm_sources"]!.AsArray());
            Assert.DoesNotContain("example.test", hidden.ToJsonString());
        }
        var fullAccess = AdLdapAuditTests.Access(dc.Item3, true, true, log, manage: true, export: true);
        var otherServer = new { kind = "server", ids = new[] { dc.Item3 + 1 } };
        var thisChannel = new { kind = "channel", values = new[] { log } };
        var technicalElsewhere = AdLdapAuditTests.ScopedCapability(fullAccess, "field.technical", "allow", otherServer);
        var technicalDenied = AdLdapAuditTests.ScopedCapability(fullAccess, "field.technical", "deny", thisChannel);
        var exportElsewhere = AdLdapAuditTests.ScopedCapability(fullAccess, "reports.export", "allow", otherServer);
        var exportDenied = AdLdapAuditTests.ScopedCapability(fullAccess, "reports.export", "deny", thisChannel);
        foreach (var excluded in new[] {
            await Read(30, access: technicalElsewhere), await Read(30, access: technicalDenied),
            await Read(30, action: "export"), await Read(30, access: exportElsewhere, action: "export"),
            await Read(30, access: exportDenied, action: "export")
        })
        {
            Assert.Empty(Items(excluded));
            Assert.Empty(excluded["coverage"]!["ntlm_sources"]!.AsArray());
        }
        Assert.Equal(rows.Length, Items(await Read(30, access: exportDenied)).Length);
        var csv = await Read(30, action: "export", access: fullAccess);
        Assert.Equal(rows.Length, Items(csv).Length);
        Assert.DoesNotContain(dc.Item1.ToString(), csv.ToJsonString());
        Assert.Equal(9, rows.Length);
        Assert.Equal(10L, rows.Sum(r => r.Int("occurrences")));
        var warning = rows.Single(r => r.Int("event_id") == 4023 && r.Text("signing") == "negotiated");
        Assert.Equal(2, warning.Int("occurrences"));
        Assert.Equal("client.example.test", warning.Text("client"));
        Assert.Equal("dc.example.test", warning.Text("target"));
        Assert.All(rows.Where(r => r.Int("event_id") is 4022 or 4023),
            row => Assert.Equal("receiving_server", row.Text("observation")));
        Assert.Contains(rows, r => r.Int("event_id") == 4022 && r.Text("signing") == "absent");
        Assert.Contains(rows, r => r.Int("event_id") == 4023 && r.Text("signing") == "unparsed");
        Assert.All(rows.Where(r => r.Int("event_id") is >= 4030 and <= 4033), r => {
            Assert.Equal("unparsed", r.Text("signing"));
            Assert.Equal("member.example.test", r.Text("target"));
        });
        var legacy = rows.Single(r => r.Int("event_id") == 8004);
        Assert.Equal("not_available", legacy.Text("signing"));
        Assert.Equal("peer.example.test", legacy.Text("target"));
        Assert.DoesNotContain("sensitive-fixture", full.ToJsonString());
        Assert.True(JsonNode.DeepEquals(full, await Read(30, hotDays: 14)));
        Assert.Equal(9L, Items(await Read(1)).Sum(r => r.Int("occurrences")));
        Assert.Empty(Items(await Read(30, domain: 99)));
        await Assert.ThrowsAsync<AdAccessException>(() => Read(30, permitted: false));
        var first = await Read(30, limit: 5);
        var next = await Read(30, limit: 5, cursor: first.Text("next_cursor"));
        Assert.Equal(rows.Select(r => r.Text("row_id")), Items(first).Concat(Items(next)).Select(r => r.Text("row_id")));
        await SetPolicy("null", stale: true);
        var stale = await Read(30);
        Assert.Equal("stale", Source(stale).Text("state"));
        Assert.Null(Source(stale)!["channel_enabled"]);
        Assert.Equal(rows.Length, Items(stale).Length);
        await SetPolicy("null", enabled: false);
        Assert.Equal("channel_disabled", Source(await Read(30)).Text("state"));
        await SetPolicy("[4624]");
        var restricted = await Read(30);
        Assert.Equal("partial", restricted.Text("state"));
        Assert.True(restricted["coverage"]!["policy_incomplete"]!.GetValue<bool>());
        Assert.Equal(rows.Length, Items(restricted).Length);
        Assert.DoesNotContain("4624", restricted["coverage"]!.ToJsonString());
    }
}
