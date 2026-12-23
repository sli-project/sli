using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Server.Agents.Ingress;

namespace Sli.Server.Agents.Control;

internal static class AgentDcAuditConsent
{
    internal const string RegistrationKey = "dc_audit_consent_agent_id";

    // Runtime replacement deliberately retains collection assignments and policy history.
    // Explicit Windows management must be authorized again for the new registration.
    internal static JsonObject Effective(JsonObject agent, bool supportsPlan = true, bool optionalLogs = true, bool ntlm = true, bool authSmb = true, bool authSmbManagement = true, bool dpapi = true, bool hostIntegrity = true, bool backupKey = true, bool adws = true, bool templates = true)
    {
        var control = agent["collection_policy"]?.DeepClone().AsObject() ?? [];
        // A previous MSI still understands the other groups. Remove only the
        // unsupported component of this response, never the stored consent.
        if (!adws)
        {
            control.Remove(DcAuditPlan.AdwsConsent);
            control.Remove(AgentDcAuditPlanService.AdwsThreshold);
        }
        if (!templates) control.Remove(DcAuditPlan.TemplateConsent);
        if (!backupKey) control.Remove(DcAuditPlan.BackupKeyConsent);
        if (control["dc_audit_groups"] is JsonArray selected)
            foreach (var item in selected.Where(row => !dpapi && row?.ToString() == DcDpapiAudit.Group
                || !adws && row?.ToString() == DcAuditPlan.Adws
                || !templates && row?.ToString() == DcAuditPlan.CertificateTemplates
                || !backupKey && row?.ToString() == DcAuditPlan.DpapiBackupKey
                || !hostIntegrity && HostIntegrityAudit.Groups.Contains(row?.ToString())).ToArray())
                selected.Remove(item);
        if (control.ContainsKey("dc_audit_groups") && (!supportsPlan || !IsBound(control, agent["id"])
            || !authSmb && control["dc_audit_groups"] is JsonArray readOnly && readOnly.Any(group =>
                group?.ToString() is "authentication_policies" or "smb_server_audit")
            || (!dpapi || !hostIntegrity || !backupKey || !adws || !templates) && control["dc_audit_groups"] is JsonArray { Count: 0 }
                && control[AgentDcAuditPlanService.JournalKey]?["removed"] is not JsonArray { Count: > 0 }
            || !ntlm && control["dc_audit_groups"] is JsonArray targeted && targeted.Any(group => group?.ToString() == "ntlm_dc")
            || !optionalLogs && control["dc_audit_groups"] is JsonArray groups
                && groups.Any(group => group?.ToString() is "dc_laps" or "dns_records")))
        {
            ClearWindowsPlan(control);
        }
        if (!authSmbManagement)
        {
            foreach (string key in DcAuthSmbSettings.Consents.Keys) control.Remove(key);
            if (control["dc_audit_groups"] is JsonArray planned && planned.Any(group => DcAuthSmbSettings.OwnsGroup(group?.ToString())))
            {
                var retained = planned.Where(group => !DcAuthSmbSettings.OwnsGroup(group?.ToString())).ToArray();
                if (retained.Length == 0) ClearWindowsPlan(control);
                else control["dc_audit_groups"] = new JsonArray(retained.Select(group => group?.DeepClone()).ToArray());
            }
        }
        control.Remove(RegistrationKey);
        return control;
    }

    private static void ClearWindowsPlan(JsonObject control)
    {
        foreach (string key in control.Select(item => item.Key).Where(AgentDcAuditPlanService.IsPlanKey).ToArray())
            control.Remove(key);
        control["manage_windows_audit"] = false;
        control["audit_process_command_line"] = false;
        control.Remove("manage_domain_root_sacl");
    }

    // Agents up to the six-channel catalog reject unknown allow-list entries
    // even on disabled logs. Keep older identities (including 104 and 4702).
    private static readonly int[] PlanIds = [1058, 1988, 2042, 2087, 2088, 2095, 2213, 4012, 4602, 4604, 4930, 6144, 6145];
    private static readonly int[] OptionalIds = [513, 514, 515, 516, 517, 518, 519, 520, 10031, 10043, 10044];
    internal static int[] UnavailableIds(bool supportsPlan, bool optionalLogs, bool ntlm = false, bool authSmb = false) =>
        [.. supportsPlan ? [] : PlanIds, .. optionalLogs ? [] : OptionalIds,
         .. ntlm && optionalLogs ? [] : DcAuditPlan.NtlmEvents, .. authSmb && optionalLogs ? [] : DcAuditPlan.AuthSmbNewIds];

    internal static int[] UnavailableExplicitIds(JsonObject agent) => UnavailableExplicitIds(
        agent["rights_probe"]?["dc_ldap_audit_client_v1"]?.GetValue<bool>() == true,
        agent["rights_probe"]?[DcKerberosCertificateAudit.CapabilityKey]?.GetValue<bool>() == true,
        SupportsDpapi(agent), SupportsHostIntegrity(agent), AgentDcFirewallSupport.Supported(agent),
        agent["rights_probe"]?[DcAuditPlan.AdwsCapability]?.GetValue<bool>() == true);

    internal static bool SupportsDpapi(JsonObject agent) => agent["rights_probe"]?[DcDpapiAudit.CapabilityKey]?.GetValue<bool>() == true;

    internal static bool SupportsHostIntegrity(JsonObject agent) =>
        agent["rights_probe"]?[HostIntegrityAudit.CapabilityKey]?.GetValue<bool>() == true;

    internal static int[] UnavailableExplicitIds(bool ldap, bool certificates, bool dpapi, bool hostIntegrity = false, bool firewall = false, bool adws = false) =>
        [.. (ldap ? [] : DcLdapAudit.EventIds), .. (certificates ? [] : DcKerberosCertificateAudit.EventIds),
            .. (dpapi ? [] : DcDpapiAudit.EventIds), .. (hostIntegrity ? [] : HostIntegrityAudit.EventIds),
            .. (firewall ? [] : DcFirewallAudit.EventIds), .. (adws ? Array.Empty<int>() : [5156])];

    internal static bool NeedsUpgrade(JsonObject config, bool supportsPlan, bool optionalLogs, bool ntlm, bool authSmb = false, bool firewall = false, bool printService = false)
    {
        if (config["channels"] is JsonObject channels &&
            (!printService && channels.ContainsKey(DcCursor.PrintAdmin) || !authSmb && channels.Any(p => DcCursor.AuthSmbLog(p.Key)) || !firewall && channels.ContainsKey(DcFirewallAudit.Channel)
             || !ntlm && channels.ContainsKey(DcCursor.Ntlm) || !optionalLogs && channels.Any(row => DcCursor.Optional(row.Key))
             || !supportsPlan && channels.ContainsKey(DcCursor.DfsReplication))) return true;
        var unavailable = UnavailableIds(supportsPlan, optionalLogs, ntlm, authSmb);
        return unavailable.Length > 0 && config["allow_event_ids"] is JsonArray ids
            && ids.Any(value => value is not null && unavailable.Contains(value.GetValue<int>()));
    }

    private static bool Incompatible(JsonObject module, bool supportsPlan, bool optionalLogs, bool ntlm, bool authSmb, bool firewall, bool printService) =>
        module["module_id"]?.ToString() is AgentAdDcValidator.Live or AgentAdDcValidator.History
        && module["config"] is JsonObject config && NeedsUpgrade(config, supportsPlan, optionalLogs, ntlm, authSmb, firewall, printService);

    // An older MSI can still receive the original subset of the core plan.
    // Manual IDs, historical assignments and optional logs keep their gates.
    internal static void LimitCoreIds(JsonObject agent, JsonObject? live)
    {
        if (agent["collection_policy"] is not JsonObject control || !IsBound(control, agent["id"])
            || control["dc_audit_groups"] is not JsonArray groups || live?["config"]?["allow_event_ids"] is not JsonArray ids) return;
        var core = DcAuditPlan.CoreGroups.Intersect(groups.Select(group => group!.ToString()));
        var unavailable = DcAuditPlan.EventIds(core).Intersect(PlanIds).ToHashSet();
        for (int index = ids.Count - 1; index >= 0; index--)
            if (ids[index] is JsonValue value && value.TryGetValue<int>(out int id) && unavailable.Contains(id))
                ids.RemoveAt(index);
    }

    internal static void LimitAdminGroups(JsonObject control)
    {
        if (control["dc_audit_groups"] is JsonArray dc)
            foreach (var item in dc.Where(node => node?.ToString() == DcAuditPlan.Shares).ToArray()) dc.Remove(item);
        if (control[WorkstationAuditPlan.GroupsKey] is JsonArray ws)
            foreach (var item in ws.Where(node => node?.ToString() is WorkstationAuditPlan.Accounts or WorkstationAuditPlan.Services).ToArray())
                ws.Remove(item);
    }

    internal static bool Suspended(JsonObject agent)
    {
        var live = AgentPolicyAssignments.FindCurrent(agent["assigned_modules"]!.AsArray(), AgentAdDcValidator.Live);
        if (live is null) return false;
        bool supported = agent["rights_probe"]?["dc_audit_client_v1"]?.GetValue<bool>() == true;
        if (!supported)
        {
            live = live.DeepClone().AsObject();
            LimitCoreIds(agent, live);
        }
        return Incompatible(live, supported, AgentDcAuditPlanService.SupportsOptionalLogs(agent),
            AgentDcAuditPlanService.SupportsNtlm(agent), AgentDcAuditPlanService.SupportsAuthSmb(agent), AgentDcFirewallSupport.Supported(agent),
            agent["rights_probe"]?[DcAuditPlan.PrintCapability]?.GetValue<bool>() == true);
    }

    // Never rewrite a signed channel map or checkpoint to emulate a narrower
    // cursor. Only the response is filtered, so a compatible client can resume.
    internal static void LimitChannels(JsonObject response, bool supportsPlan, bool optionalLogs, bool ntlm, bool authSmb = false, bool firewall = false, bool printService = false)
    {
        var modules = response["assigned_modules"]!.AsArray();
        foreach (var module in modules.OfType<JsonObject>().Where(m => Incompatible(m, supportsPlan, optionalLogs, ntlm, authSmb, firewall, printService)).ToArray())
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
