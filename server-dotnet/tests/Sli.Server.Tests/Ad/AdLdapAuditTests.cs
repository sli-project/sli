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

}
