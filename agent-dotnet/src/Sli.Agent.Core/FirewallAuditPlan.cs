using System.Text.Json.Nodes;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

public static class FirewallAuditPlan
{
    public const string Header = "X-SLI-Firewall-Audit-Plan";
    public const string Capability = "firewall_audit_plan_v1";
    public const string Selection = "firewall_audit_groups";
    public const string Observation = "firewall_audit";
    public const string ChannelSetting = "firewall_event_log";
    public static readonly string[] StateNames = ["ok", "missing", "managed_by_gpo", "unknown", "unavailable", "access_denied",
        "applied", "restored", "restore_required", "conflict", "registration_changed"];

    public static readonly IReadOnlyDictionary<string, AuditRequirement> Requirements = new Dictionary<string, AuditRequirement>(StringComparer.Ordinal)
    {
        [DcFirewallAudit.Rules.Name] = DcFirewallAudit.Rules,
        [DcFirewallAudit.PolicyErrors.Name] = DcFirewallAudit.PolicyErrors,
        [DcFirewallAudit.RejectedConnections.Name] = DcFirewallAudit.RejectedConnections,
        [ChannelSetting] = new(ChannelSetting, DcFirewallAudit.Channel, 1),
    };

    public static string[] ReadManagementGroups(JsonNode? input)
    {
        if (input is not JsonArray choices || choices.Count > Requirements.Count)
            throw new AgentException("agent_firewall_audit_invalid");
        var selected = new HashSet<string>(StringComparer.Ordinal);
        foreach (var choice in choices)
            if (!JsonRead.TryString(choice, out var name) || !Requirements.ContainsKey(name) || !selected.Add(name))
                throw new AgentException("agent_firewall_audit_invalid");
        return Requirements.Keys.Where(selected.Contains).ToArray();
    }
}
