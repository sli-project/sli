using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Server.Agents.Ingress;

namespace Sli.Server.Agents.Control;

internal static class AgentDcAuditConsent
{
    internal const string RegistrationKey = "dc_audit_consent_agent_id";

    // Runtime replacement deliberately retains collection assignments and policy history.
    // Explicit Windows management must be authorized again for the new registration.
    internal static JsonObject Effective(JsonObject agent, bool supportsPlan = true, bool optionalLogs = true, bool ntlm = true)
    {
        var control = agent["collection_policy"]?.DeepClone().AsObject() ?? [];
        if (control.ContainsKey("dc_audit_groups") && (!supportsPlan || !IsBound(control, agent["id"])
            || !ntlm && control["dc_audit_groups"] is JsonArray targeted && targeted.Any(group => group?.ToString() == "ntlm_dc")
            || !optionalLogs && control["dc_audit_groups"] is JsonArray groups
                && groups.Any(group => group?.ToString() is "dc_laps" or "dns_records")))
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

    // Agents up to the six-channel catalog reject unknown allow-list entries
    // even on disabled logs. Keep older identities (including 104 and 4702).
    private static readonly int[] PlanIds = [1058, 1988, 2042, 2087, 2088, 2095, 2213, 4012, 4930, 6144, 6145];
    private static readonly int[] OptionalIds = [513, 514, 515, 516, 517, 518, 519, 520, 10031, 10043, 10044];
    internal static int[] UnavailableIds(bool supportsPlan, bool optionalLogs, bool ntlm = false) =>
        !supportsPlan ? [.. PlanIds, .. OptionalIds, .. DcAuditPlan.NtlmEvents] :
        !optionalLogs ? [.. OptionalIds, .. DcAuditPlan.NtlmEvents] : ntlm ? [] : DcAuditPlan.NtlmEvents;

    internal static int[] UnavailableExplicitIds(JsonObject agent) => UnavailableExplicitIds(
        agent["rights_probe"]?["dc_ldap_audit_client_v1"]?.GetValue<bool>() == true,
        agent["rights_probe"]?[DcKerberosCertificateAudit.CapabilityKey]?.GetValue<bool>() == true);

    internal static int[] UnavailableExplicitIds(bool ldap, bool certificates) =>
        [.. (ldap ? [] : DcLdapAudit.EventIds), .. (certificates ? [] : DcKerberosCertificateAudit.EventIds)];

    internal static bool NeedsUpgrade(JsonObject config, bool supportsPlan, bool optionalLogs, bool ntlm)
    {
        if (config["channels"] is JsonObject channels &&
            (!ntlm && channels.ContainsKey(DcCursor.Ntlm) || !optionalLogs && channels.Any(row => DcCursor.Optional(row.Key)) || !supportsPlan && channels.ContainsKey(DcCursor.DfsReplication))) return true;
        var unavailable = UnavailableIds(supportsPlan, optionalLogs, ntlm);
        return unavailable.Length > 0 && config["allow_event_ids"] is JsonArray ids
            && ids.Any(value => value is not null && unavailable.Contains(value.GetValue<int>()));
    }

    private static bool Incompatible(JsonObject module, bool supportsPlan, bool optionalLogs, bool ntlm) =>
        module["module_id"]?.ToString() is AgentAdDcValidator.Live or AgentAdDcValidator.History
        && module["config"] is JsonObject config && NeedsUpgrade(config, supportsPlan, optionalLogs, ntlm);

    internal static bool Suspended(JsonObject agent) =>
        agent["assigned_modules"]!.AsArray().OfType<JsonObject>().Any(module =>
            module["enabled"]?.GetValue<bool>() == true && module["module_id"]?.ToString() == AgentAdDcValidator.Live
            && Incompatible(module, agent["rights_probe"]?["dc_audit_client_v1"]?.GetValue<bool>() == true,
                AgentDcAuditPlanService.SupportsOptionalLogs(agent), AgentDcAuditPlanService.SupportsNtlm(agent)));

    // Never rewrite a signed channel map or checkpoint to emulate a narrower
    // cursor. Only the response is filtered, so a compatible client can resume.
    internal static void LimitChannels(JsonObject response, bool supportsPlan, bool optionalLogs, bool ntlm)
    {
        var modules = response["assigned_modules"]!.AsArray();
        foreach (var module in modules.OfType<JsonObject>().Where(m => Incompatible(m, supportsPlan, optionalLogs, ntlm)).ToArray())
        {
            if (response["runtime_handoff"]?["cursors"] is JsonObject cursors)
                cursors.Remove(module["module_id"]!.GetValue<string>());
            modules.Remove(module);
        }
    }

    private static bool IsBound(JsonObject control, JsonNode? agentId) =>
        Guid.TryParse(control[RegistrationKey]?.ToString(), out var registered)
        && Guid.TryParse(agentId?.ToString(), out var current)
        && registered == current;
}
