using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Ingress;

namespace Sli.Server.Agents.Control;

internal static class AgentFirewallAuditConsent
{
    internal const string RegistrationKey = "firewall_audit_consent_agent_id";
    internal const string ProfileKey = "firewall_audit_consent_profile_sha256";
    internal const string WorkstationSuspended = "workstation_firewall_collection_suspended";
    internal const string IncompatibleRestore = "firewall_audit_restore_incompatible";

    internal static bool IsPlanKey(string key) => key is FirewallAuditPlan.Selection or RegistrationKey or ProfileKey;
    internal static bool Supported(JsonObject agent) => agent["rights_probe"]?[FirewallAuditPlan.Capability]?.GetValue<bool>() == true;

    internal static string? RoleModule(JsonObject agent) => agent["machine_role"]?.ToString() switch
    {
        "domain_controller" => AdDcModule.ModuleId,
        "workstation" => WorkstationsModule.ModuleId,
        _ => null
    };

    internal static JsonObject? Config(JsonObject agent, string? module = null)
    {
        module ??= RoleModule(agent);
        if (module is null || agent["assigned_modules"] is not JsonArray modules) return null;
        var entry = AgentPolicyAssignments.FindCurrent(modules, module);
        return entry?["enabled"]?.GetValue<bool>() == true ? entry["config"] as JsonObject : null;
    }

    // The Windows consent belongs to the enrolled host and role. Event filters
    // are a separate choice and may change without revoking a local backup.
    internal static string Fingerprint(JsonObject agent, string module) => Convert.ToHexStringLower(SHA256.HashData(CanonicalJson.ToBytes(
        new JsonObject { ["module"] = module, ["source_host_id"] = (agent["source_host_id"] ?? agent["host_id"])?.DeepClone() })));

    internal static bool HasRegistration(JsonObject agent) => Guid.TryParse(agent["collection_policy"]?[RegistrationKey]?.ToString(), out var bound)
        && Guid.TryParse(agent["id"]?.ToString(), out var actual) && bound == actual;

    internal static string[]? AuthorizedSelection(JsonObject agent, bool admitted)
    {
        if (!HasRegistration(agent) || agent["collection_policy"]?[FirewallAuditPlan.Selection] is not JsonArray stored) return null;
        string[] selected = FirewallAuditPlan.ReadManagementGroups(stored);
        if (selected.Length == 0) return selected;
        var module = RoleModule(agent);
        var config = Config(agent, module);
        return !admitted || module is null || config is null
            || agent["collection_policy"]?[ProfileKey]?.ToString() != Fingerprint(agent, module) ? null : selected;
    }

    internal static bool IsWorkstationSuspended(JsonObject agent) =>
        agent["rights_probe"]?[WorkstationSuspended]?.GetValue<bool>() == true
        || !Supported(agent) && WorkstationFirewall.HasOperationalBookmark(Config(agent, WorkstationsModule.ModuleId));

    internal static bool HasOutstandingConsent(JsonObject agent) => HasRegistration(agent)
        && (agent["collection_policy"]?[FirewallAuditPlan.Selection] is JsonArray { Count: > 0 }
            || (agent["windows_audit"]?[FirewallAuditPlan.Observation]?["checks"] as JsonArray)
                ?.Any(row => row?["owned"]?.GetValue<bool>() == true) == true);

    internal static void RemovePrivateKeys(JsonObject control)
    {
        control.Remove(RegistrationKey);
        control.Remove(ProfileKey);
    }
}
