using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Ingress;

namespace Sli.Server.Agents.Control;

internal static class AgentWorkstationAuditConsent
{
    internal const string RegistrationKey = "workstation_audit_consent_agent_id";
    internal const string RemovedKey = "workstation_audit_removed_groups";
    internal const string ProfileKey = "workstation_audit_consent_profile_sha256";
    internal const string CapabilityKey = "workstation_audit_client_v1";

    internal static bool IsPlanKey(string key) => key is RemovedKey or WorkstationAuditPlan.GroupsKey or WorkstationAuditPlan.CommandLineKey or RegistrationKey or ProfileKey;

    internal static string ProfileSha256(JsonObject config) =>
        Convert.ToHexStringLower(SHA256.HashData(CanonicalJson.ToBytes(config)));

    internal static void PreserveForFirewall(JsonObject bound, JsonObject previous, JsonObject next)
    {
        // Only carry an existing, verified workstation consent across a change
        // restricted to the firewall subscription. Never revive a stale binding.
        static JsonObject OtherSettings(JsonObject config)
        {
            var normalized = AgentModuleAssignmentRules.NormalizeWorkstation(config);
            normalized.Remove("policy_revision");
            normalized.Remove(WorkstationFirewall.Extension);
            (normalized["rate_limits"] as JsonObject)?.Remove(WorkstationFirewall.BlockEventKey);
            if (normalized["allow_event_ids"] is JsonArray ids)
                foreach (var id in ids.Where(item => WorkstationFirewall.IsEvent(item!.GetValue<int>())).ToArray()) ids.Remove(id);
            return normalized;
        }
        if (!JsonNode.DeepEquals(OtherSettings(previous), OtherSettings(next)))
            throw new AgentControlException("agent_audit_plan_changed", 409);
        bound[ProfileKey] = ProfileSha256(next);
    }

    internal static bool IsBound(JsonObject control, JsonObject agent)
    {
        if (agent["machine_role"]?.ToString() != "workstation"
            || !Guid.TryParse(control[RegistrationKey]?.ToString(), out var registered)
            || !Guid.TryParse(agent["id"]?.ToString(), out var current) || registered != current
            || agent["assigned_modules"] is not JsonArray modules) return false;
        var assignment = AgentPolicyAssignments.FindCurrent(modules, WorkstationsModule.ModuleId);
        return assignment?["enabled"]?.GetValue<bool>() == true && assignment["config"] is JsonObject config
            && control[ProfileKey]?.ToString() == ProfileSha256(config);
    }

    internal static void Limit(JsonObject control, JsonObject agent, bool capable, bool admitted = true, bool hostIntegrity = true, bool sessions = true)
    {
        if (control.ContainsKey(WorkstationAuditPlan.GroupsKey) && !capable)
        {
            control.Remove(WorkstationAuditPlan.GroupsKey);
            control.Remove(WorkstationAuditPlan.CommandLineKey);
            // Older workstation clients would otherwise fall back to the legacy writer.
            control["manage_windows_audit"] = false;
            control["audit_process_command_line"] = false;
        }
        else if (control.ContainsKey(WorkstationAuditPlan.GroupsKey) && (!admitted || !IsBound(control, agent)))
        {
            control[WorkstationAuditPlan.GroupsKey] = new JsonArray();
            control[WorkstationAuditPlan.CommandLineKey] = false;
        }
        if (!sessions && control[WorkstationAuditPlan.GroupsKey] is JsonArray selected)
            for (int i = selected.Count - 1; i >= 0; i--)
                if (selected[i]?.ToString() == WorkstationSessions.Group) selected.RemoveAt(i);
        if (!hostIntegrity && control[WorkstationAuditPlan.GroupsKey] is JsonArray groups)
            for (int i = groups.Count - 1; i >= 0; i--)
                if (HostIntegrityAudit.Groups.Contains(groups[i]?.ToString())) groups.RemoveAt(i);
        control.Remove(RegistrationKey);
        control.Remove(ProfileKey);
    }
}
