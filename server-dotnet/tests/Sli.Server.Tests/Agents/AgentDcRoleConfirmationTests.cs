using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Server.Agents.Control;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class AgentDcRoleConfirmationTests
{
    private static JsonObject Legacy()
    {
        var id = Guid.NewGuid().ToString("D");
        return new JsonObject
        {
            ["id"] = id,
            ["status"] = "active",
            ["machine_role"] = null,
            ["rights_probe"] = new JsonObject { ["windows_product_type"] = "LanmanNT" },
            ["collection_policy"] = new JsonObject
            {
                ["manage_windows_audit"] = true,
                [AgentDcAuditConsent.RegistrationKey] = id,
                ["dc_audit_groups"] = new JsonArray("logons", "ntlm_dc"),
            },
            ["assigned_modules"] = new JsonArray(
                new JsonObject
                {
                    ["module_id"] = AdDcModule.ModuleId, ["enabled"] = true,
                    ["config"] = new JsonObject
                    {
                        ["channels"] = new JsonObject { ["Security"] = true, [DcCursor.Ntlm] = true },
                        ["allow_event_ids"] = new JsonArray(4624, 106, 8004),
                    }
                },
                new JsonObject { ["module_id"] = FileAuditPolicy.ModuleId, ["enabled"] = true, ["config"] = new JsonObject() }),
        };
    }

    [Fact]
    public void Keeps_the_existing_file_and_ntlm_audits_and_rejects_dormant_consents()
    {
        var agent = Legacy();
        var original = agent.DeepClone();
        Assert.Null(AgentDcRoleConfirmation.Review(agent));
        Assert.True(JsonNode.DeepEquals(original, agent));
        var policy = agent["collection_policy"]!.AsObject();
        policy["dc_audit_groups"]!.AsArray().Add(DcAuthSmbSettings.SmbGroup);
        policy["audit_dc_smb_signing"] = true;
        Assert.Equal("review_windows", AgentDcRoleConfirmation.Review(agent));
        policy[AgentDcAuditConsent.RegistrationKey] = Guid.NewGuid().ToString("D");
        Assert.Null(AgentDcRoleConfirmation.Review(agent));
        Assert.False(AgentDcAuditConsent.Effective(agent)["manage_windows_audit"]!.GetValue<bool>());
        policy[AgentFirewallAuditConsent.RegistrationKey] = agent["id"]!.DeepClone();
        policy[FirewallAuditPlan.Selection] = new JsonArray("firewall_policy");
        Assert.Equal("review_firewall", AgentDcRoleConfirmation.Review(agent));
    }

    [Theory]
    [InlineData(4692)]
    [InlineData(5038)]
    [InlineData(5157)]
    [InlineData(3021)]
    public void Does_not_resume_latent_filters_or_discard_durable_channels(int code)
    {
        var agent = Legacy();
        var config = agent["assigned_modules"]![0]!["config"]!;
        config["allow_event_ids"]!.AsArray().Add(code);
        Assert.Equal("review_collection", AgentDcRoleConfirmation.Review(agent));
        config["allow_event_ids"] = null;
        Assert.Null(AgentDcRoleConfirmation.Review(agent));
        config["channels"]![DcCursor.SmbAudit] = false;
        Assert.Equal("review_collection", AgentDcRoleConfirmation.Review(agent));
        Assert.False(config["channels"]![DcCursor.SmbAudit]!.GetValue<bool>());
    }
}
