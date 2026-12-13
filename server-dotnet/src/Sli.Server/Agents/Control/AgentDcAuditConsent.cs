using System.Text.Json.Nodes;

namespace Sli.Server.Agents.Control;

internal static class AgentDcAuditConsent
{
    internal const string RegistrationKey = "dc_audit_consent_agent_id";

    // Runtime replacement deliberately retains collection assignments and policy history.
    // Explicit Windows management must be authorized again for the new registration.
    internal static JsonObject Effective(JsonObject agent, bool supportsPlan = true)
    {
        var control = agent["collection_policy"]?.DeepClone().AsObject() ?? [];
        if (control.ContainsKey("dc_audit_groups") && (!supportsPlan || !IsBound(control, agent["id"])))
        {
            foreach (string key in control.Select(item => item.Key).Where(AgentDcAuditPlanService.IsPlanKey).ToArray())
                control.Remove(key);
            control["manage_windows_audit"] = false;
            control["audit_process_command_line"] = false;
            control.Remove("manage_domain_root_sacl");
        }
        control.Remove(RegistrationKey);
        return control;
    }

    private static bool IsBound(JsonObject control, JsonNode? agentId) =>
        Guid.TryParse(control[RegistrationKey]?.ToString(), out var registered)
        && Guid.TryParse(agentId?.ToString(), out var current)
        && registered == current;
}
