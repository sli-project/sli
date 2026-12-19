using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Access;
using Sli.Server.Ad;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Registry;
using Sli.Server.Infrastructure;
using Sli.Server.Tests.Storage;
using Xunit;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Tests.Ad;

public sealed class AdLdapAuditTests
{
    [Fact]
    public void PlanAddsLdapExplicitlyWithoutMutatingWindowsAndAnOldMsiGetsOnlyItsKnownIds()
    {
        var config = Obj(new { source_name = "dc.test", connect_address = "dc.test", policy_revision = "1" });
        const string group = DcLdapAudit.Group;
        var groups = JsonSerializer.SerializeToElement(new[] { group });
        var plan = AgentDcAuditPlanService.Plan(config, new JsonObject(), groups, JsonSerializer.SerializeToElement<object?>(null));
        Assert.Empty(plan.Policy);
        var ids = plan.Config!["allow_event_ids"]!.AsArray().Select(id => id!.GetValue<int>()).ToArray();
        Assert.All(DcLdapAudit.EventIds, code => Assert.Contains(code, ids));
        Assert.Contains(4624, ids);
        Assert.DoesNotContain(AgentEnrollmentService.BetaEventIds(), DcLdapAudit.EventIds.Contains);
        Assert.Throws<AgentControlException>(() => AgentDcAuditPlanService.Plan(config, new JsonObject(), groups, JsonSerializer.SerializeToElement(new { })));
        var mixed = AgentDcAuditPlanService.Plan(config, new JsonObject(), JsonSerializer.SerializeToElement(new[] { group, "logons" }),
            JsonSerializer.SerializeToElement(new { }));
        Assert.Equal("logons", Assert.Single(mixed.Policy["dc_audit_groups"]!.AsArray())!.GetValue<string>());

        string agentId = Guid.NewGuid().ToString();
        var agent = new JsonObject
        {
            ["id"] = agentId, ["policy_revision"] = 1, ["collection_policy"] = new JsonObject(),
            ["assigned_modules"] = new JsonArray(new JsonObject
            {
                ["module_id"] = AdDcModule.ModuleId, ["enabled"] = true, ["config"] = plan.Config.DeepClone(),
            }),
        };
        var oldMsi = AgentPolicy.Parse(AgentClientPolicy.CheckIn(agent, false, true, netlogonEvents: true), agentId, EventCatalog.Load());
        var newMsi = AgentPolicy.Parse(AgentClientPolicy.CheckIn(agent, false, dcAuditClientV1: true, dcLdapAuditClientV1: true, netlogonEvents: true, adminEvents: true),
            agentId, EventCatalog.Load());
        Assert.False(oldMsi.DcLdapAuditReportV1);
        Assert.True(newMsi.DcLdapAuditReportV1);
        Assert.Equal(ids.Except(DcLdapAudit.EventIds).Except(DcAuditPlan.ShareIds).Order(), AdDcConfig.Parse(oldMsi.AdDc!, EventCatalog.Load()).AllowEventIds!.Order());
        Assert.Equal(ids.Order(), AdDcConfig.Parse(newMsi.AdDc!, EventCatalog.Load()).AllowEventIds!.Order());
    }

    internal static AccessDecision Access(long server, bool names, bool ip, string channel = DcLdapAudit.Channel, bool events = true, bool manage = false, bool export = false)
    {
        var fields = new HashSet<string> { "security" };
        if (names) fields.Add("identity_basic");
        if (ip) fields.Add("technical");
        var domainGrant = new AtomicReportGrant(JsonSerializer.SerializeToElement(new { kind = "domain", ids = new[] { 1L } }),
            fields, export ? new HashSet<string> { "view", "export" } : new HashSet<string> { "view" }, 1, 1);
        var serverGrant = domainGrant with { Scope = JsonSerializer.SerializeToElement(new { kind = "server", ids = new[] { server } }) };
        var capabilities = new HashSet<string> { "field.identity_basic", "field.security" };
        if (ip) capabilities.Add("field.technical");
        if (export) capabilities.Add("reports.export");
        if (manage) capabilities.Add("access.manage");
        var caps = new CapabilityDecisionSet(false, capabilities,
            new HashSet<string> { "events.view" },
            [new("events.view", "allow", true, false, JsonSerializer.SerializeToElement(new { kind = "channel", values = new[] { channel } }))],
            new Dictionary<string, JsonElement>());
        return new("fixture", caps, [
            new("ad.state", true, [domainGrant]), new("events.explorer", events, [serverGrant]),
        ]);
    }

    internal static AccessDecision ScopedCapability(AccessDecision access, string capability, string effect, object scope)
    {
        var current = access.Capabilities;
        var capabilities = current.Capabilities.ToHashSet(StringComparer.Ordinal);
        if (effect == "allow") capabilities.Remove(capability); // Leave only the narrower allow.
        return access with { Capabilities = current with {
            Capabilities = capabilities,
            ResourceCapabilities = current.ResourceCapabilities.Append(capability).ToHashSet(StringComparer.Ordinal),
            Policies = [.. current.Policies, new(capability, effect, true, false, JsonSerializer.SerializeToElement(scope))],
        } };
    }

    [Fact]
    public async Task LdapEvidenceIsFilteredBeforeAggregationAndCoverageComesFromCurrentReadback()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var first = (Agent: Guid.NewGuid(), Host: Guid.NewGuid(), Server: 900001L, Domain: 1L);
        var hidden = (Agent: Guid.NewGuid(), Host: Guid.NewGuid(), Server: 900002L, Domain: 1L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, first.Agent, first.Host, first.Server, first.Domain,
            "dc.example.test", DcLdapAudit.Channel, ct, "Security", completePolicy: true, thirdChannel: "System");
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, hidden.Agent, hidden.Host, hidden.Server, hidden.Domain,
            "hidden.example.test", DcLdapAudit.Channel, ct, "Security", completePolicy: true, thirdChannel: "System");
        // Fractional seconds can match the client port "1234" in the full response.
        var recent = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds()).AddMinutes(-2);
        async Task Write((Guid Agent, Guid Host, long Server, long Domain) registration, string name, string hostIp, int sequence, int[] eventIds)
        {
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: eventIds, registered: registration,
                eventChannel: DcLdapAudit.Channel, occurredAt: recent, packetId: Guid.NewGuid(), sequence: sequence,
                firstRecordId: sequence * 10, hostName: name, ldapEndpoint: hostIp);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        }
        await Write(first, "dc.example.test", "192.0.2.1:1234", 1, DcLdapAudit.EventIds);
        await Write(hidden, "hidden.example.test", "192.0.2.2:4321", 2, [2889]);
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            { ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user"), ["Sli:Storage:HotRetentionDays"] = "1" }).Build();
        var store = new AdV2Store(new PostgresConnectionFactory(configuration), configuration);
        var period = Obj(new { period = new { from_utc = Iso(recent.AddDays(-1)), to_utc = Iso(recent.AddMinutes(1)) } });
        Task<JsonObject> Read(AccessDecision access, long domain = 1) =>
            store.ReadAsync(new AdV2Request("ad.infrastructure", "view", null, [domain], period,
                "ldap_audit", null, false, 100, null, "UTC") { Access = access }, _ => true, ct);
        static JsonObject[] Items(JsonObject response) => response["collections"]!["ldap_audit"]!.AsArray().OfType<JsonObject>().ToArray();
        static JsonNode? Source(JsonObject response) => Assert.Single(response["coverage"]!["ldap_sources"]!.AsArray());

        var scoped = await Read(Access(first.Server, true, true));
        var items = Items(scoped);
        Assert.Equal("partial", scoped.Text("state"));
        Assert.True(scoped["coverage"]!["scope_limited"]!.GetValue<bool>());
        Assert.Equal("not_assigned", Source(scoped).Text("state"));
        Assert.Equal(4, items.Length);
        Assert.Contains(items, row => row.Text("observation") == "cleartext_simple" && row.Text("client_ip") == "192.0.2.1");
        Assert.Contains(items, row => row.Int("event_id") == 3039 && row.Text("observation") == "cbt_failure");
        Assert.Contains(items, row => row.Int("event_id") == 3074 && row.Text("observation") == "cbt_invalid_compat");
        Assert.Contains(items, row => row.Int("event_id") == 3075 && row.Text("observation") == "cbt_missing_compat");
        Assert.DoesNotContain("hidden", scoped.ToJsonString());
        Assert.DoesNotContain("192.0.2.2", scoped.ToJsonString());
        Assert.DoesNotContain("1234", scoped.ToJsonString());
        var redacted = await Read(Access(first.Server, false, false));
        Assert.Equal(4, Items(redacted).Length);
        Assert.All(Items(redacted), row => { Assert.Null(row.Text("client_ip")); Assert.Null(row.Text("controller")); });
        Assert.Empty(redacted["coverage"]!["ldap_sources"]!.AsArray());
        Assert.Empty(Items(await Read(Access(first.Server, true, true, "System"))));
        Assert.Empty(Items(await Read(Access(first.Server, true, true, events: false))));
        Assert.Empty(Items(await Read(Access(first.Server, true, true), 99)));

        await using (var tx = await owner.BeginTransactionAsync(ct))
        {
            await using var assignment = new NpgsqlCommand("""
                insert into sli_agent_policy_history(agent_id,revision,assigned_modules,collection_policy)
                select id, policy_revision+1, jsonb_set(assigned_modules,'{0,config}', assigned_modules#>'{0,config}'
                    || jsonb_build_object('policy_revision',(policy_revision+1)::text,'allow_event_ids','[2889,3039,3074,3075]'::jsonb)),
                    collection_policy from sli_agents where id=@id;
                update sli_agents a set assigned_modules=h.assigned_modules,policy_revision=h.revision
                from sli_agent_policy_history h where a.id=@id and h.agent_id=a.id and h.revision=a.policy_revision+1;
                """, owner, tx);
            assignment.Parameters.AddWithValue("id", first.Agent);
            Assert.Equal(2, await assignment.ExecuteNonQueryAsync(ct));
            await tx.CommitAsync(ct);
        }
        async Task ObserveCurrent(int level, int? binding = 1, bool stale = false, bool enabled = true)
        {
            await using var command = new NpgsqlCommand("""
                update sli_agents set applied_policy_revision=policy_revision,
                    rights_probe=jsonb_build_object('dc_ldap_audit_client_v1', true),
                    windows_audit=jsonb_build_object('dc_audit_support', 'v1', 'policy_revision', policy_revision,
                        'reported_at', @stamp, 'checked_at', @stamp, 'dc_ldap_audit', jsonb_build_object('interface_events', @level, 'channel_binding', @binding),
                        'dc_settings', jsonb_build_array(jsonb_build_object('name','Directory Service','state','ok','enabled',@enabled)))
                where id=@id
                """, owner);
            command.Parameters.AddWithValue("id", first.Agent);
            command.Parameters.AddWithValue("stamp", Iso(stale ? recent.AddHours(-2) : recent));
            command.Parameters.AddWithValue("enabled", enabled);
            command.Parameters.AddWithValue("binding", NpgsqlTypes.NpgsqlDbType.Integer, (object?)binding ?? DBNull.Value);
            command.Parameters.AddWithValue("level", level);
            Assert.Equal(1, await command.ExecuteNonQueryAsync(ct));
        }
        await ObserveCurrent(1);
        Assert.Equal("logging_low", Source(await Read(Access(first.Server, true, true))).Text("state"));
        Assert.DoesNotContain(first.Agent.ToString(), (await Read(Access(first.Server, true, true))).ToJsonString());
        Assert.Equal(first.Agent.ToString(), Source(await Read(Access(first.Server, true, true, manage: true))).Text("agent_id"));
        await ObserveCurrent(2, binding: null);
        Assert.Equal("binding_unknown", Source(await Read(Access(first.Server, true, true))).Text("state"));
        await ObserveCurrent(2, binding: 0);
        var withoutCbt = await Read(Access(first.Server, true, true));
        Assert.Equal("binding_off", Source(withoutCbt).Text("state"));
        Assert.Equal("partial", withoutCbt.Text("state"));
        Assert.Equal(4, Items(withoutCbt).Length);
        var restricted = await Read(Access(first.Server, true, false));
        Assert.Empty(restricted["coverage"]!["ldap_sources"]!.AsArray());
        Assert.DoesNotContain("binding_off", restricted.ToJsonString());
        var fullAccess = Access(first.Server, true, true, manage: true);
        var technicalElsewhere = ScopedCapability(fullAccess, "field.technical", "allow", new { kind = "server", ids = new[] { hidden.Server } });
        var technicalDenied = ScopedCapability(fullAccess, "field.technical", "deny", new { kind = "channel", values = new[] { DcLdapAudit.Channel } });
        foreach (var projection in new[] { await Read(technicalElsewhere), await Read(technicalDenied) })
        {
            Assert.Equal(4, Items(projection).Length);
            Assert.All(Items(projection), row => Assert.Null(row.Text("client_ip")));
            Assert.DoesNotContain("192.0.2.1", projection.ToJsonString());
            Assert.DoesNotContain(first.Agent.ToString(), projection.ToJsonString());
            Assert.Empty(projection["coverage"]!["ldap_sources"]!.AsArray());
        }
        await ObserveCurrent(2, enabled: false);
        Assert.Equal("channel_disabled", Source(await Read(Access(first.Server, true, true))).Text("state"));
        await ObserveCurrent(2, stale: true);
        var expired = Source(await Read(Access(first.Server, true, true)));
        Assert.Equal("stale", expired.Text("state"));
        Assert.Null(expired!["level"]);
        Assert.Null(expired["channel_binding"]);
        await ObserveCurrent(2);
        Assert.Equal("ok", (await Read(Access(first.Server, true, true))).Text("state"));
    }
}
