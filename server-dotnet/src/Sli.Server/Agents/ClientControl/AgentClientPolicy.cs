using System.Text.Json.Nodes;
using System.Globalization;
using System.Text.Json;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.FileAudit;
using Sli.Server.Agents.Ingress;
namespace Sli.Server.Agents.ClientControl;
internal sealed record ClientPolicyReport(JsonObject Output, JsonObject Probe, long? AppliedRevision, string? AppliedState,
    bool Acknowledged, JsonObject? ProbeResult);
internal static class AgentClientPolicy
{
    internal static JsonObject CheckIn(JsonObject agent, bool fileAuditHook, bool dcAuditClientV1 = false, bool workstationAuditClientV1 = false,
        bool workstationAdmitted = false, bool optionalLogs = false, bool dcLdapAuditClientV1 = false, bool dcCertificatesClientV1 = false, bool ntlm = false, bool authSmb = false, bool authSmbManagement = false, bool dpapi = false, bool hostIntegrity = false, bool sessions = false, bool firewall = false, bool firewallPlan = false, bool backupKey = false, bool adws = false, bool templates = false, bool caSubscribed = false, JsonArray? folderAuditTargets = null,
        bool ntlmAudit = false, bool netlogonEvents = false, bool printService = false, bool adminEvents = false,
        bool journalLoss = false)
    {
        dcLdapAuditClientV1 &= dcAuditClientV1;
        dcCertificatesClientV1 &= dcAuditClientV1;
        optionalLogs &= dcAuditClientV1;
        ntlm &= optionalLogs;
        dpapi &= dcAuditClientV1;
        sessions &= workstationAuditClientV1 && workstationAdmitted;
        hostIntegrity &= dcAuditClientV1 || workstationAuditClientV1 && workstationAdmitted;
        authSmb &= optionalLogs;
        firewall &= optionalLogs;
        authSmbManagement &= authSmb;
        var effective = AgentDcAuditConsent.Effective(agent, dcAuditClientV1, optionalLogs, ntlm, authSmb, authSmbManagement, dpapi, hostIntegrity, backupKey && dcAuditClientV1, adws && dcAuditClientV1, templates && dcAuditClientV1);
        // Keep the observation and rollback path when the CA subscription stops.
        if (!caSubscribed) effective.Remove(DcAuditPlan.TemplateConsent);
        AgentWorkstationAuditConsent.Limit(effective, agent, workstationAuditClientV1, workstationAdmitted, hostIntegrity, sessions);
        if (!adminEvents) AgentDcAuditConsent.LimitAdminGroups(effective);
        var control=JsonNode.Parse(AgentPolicyStore.NormalizeCollectionPolicy(JsonSerializer.SerializeToElement(effective)).GetRawText())!.AsObject();
        AgentFirewallAuditConsent.RemovePrivateKeys(control);
        control.Remove(FirewallAuditPlan.Selection);
        control.Remove(AgentDcAuditPlanService.AdwsThreshold);
        var dcJournal = control[AgentDcAuditPlanService.JournalKey] as JsonObject;
        var wsRemoved = control[AgentWorkstationAuditConsent.RemovedKey];
        control.Remove(AgentDcAuditPlanService.JournalKey);
        control.Remove(AgentWorkstationAuditConsent.RemovedKey);
        if(!control["manage_windows_audit"]!.GetValue<bool>()) { control.Remove("manage_windows_audit");control.Remove("audit_process_command_line"); }
        var result=new JsonObject { ["agent_id"]=agent["id"]!.DeepClone(),["assigned_modules"]=agent["assigned_modules"]!.DeepClone(),
            ["policy_revision"]=agent["policy_revision"]!.DeepClone(),["rights_probe_request"]=agent["rights_probe"]?["pending"]?.DeepClone(),
            ["collection_policy"]=control,["eventlog_diagnostics_supported"]=true,["delivery_diagnostics_supported"]=true };
        if (dcAuditClientV1 || workstationAuditClientV1 && workstationAdmitted)
        {
            result["windows_audit_v2"] = true;
            result[WindowsAuditManager.GroupOffCapability] = true;
            if (dcAuditClientV1 && control["dc_audit_groups"] is JsonArray && dcJournal?["removed"] is JsonArray { Count: > 0 } removed)
                result["audit_group_removal"] = removed.DeepClone();
            else if (workstationAuditClientV1 && workstationAdmitted && wsRemoved is JsonArray { Count: > 0 }
                && AgentWorkstationAuditConsent.IsBound(agent["collection_policy"]!.AsObject(), agent))
                result["audit_group_removal"] = wsRemoved.DeepClone();
        }
        if (dcAuditClientV1) result["dc_audit_report_v1"] = true;
        if (dcAuditClientV1 && agent["machine_role"]?.ToString() is (null or "domain_controller")
            && AgentPolicyAssignments.FindCurrent(agent["assigned_modules"]!.AsArray(), AdDcModule.ModuleId)?["enabled"]?.GetValue<bool>() == true)
        {
            result["dc_patch_report_v1"] = true;
            result["dc_health_report_v1"] = true;
        }
        if (optionalLogs) result["dc_optional_logs"] = true;
        if (ntlm) result["dc_ntlm_v1"] = true;
        if (authSmb) result[DcAuditPlan.AuthSmbCapability] = true;
        if (authSmbManagement) result[DcAuthSmbSettings.Capability] = true;
        if (workstationAuditClientV1) result["workstation_audit_report_v1"] = true;
        if (hostIntegrity) result[HostIntegrityAudit.CapabilityKey] = true;
        if (firewall) result[DcFirewallAudit.Capability] = true;
        bool workstationFirewall = firewallPlan && workstationAuditClientV1 && workstationAdmitted
            && agent["machine_role"]?.ToString() == "workstation"
            && agent["rights_probe"]?["windows_product_type"]?.ToString() == "WinNT";
        bool firewallRoleConfirmed = Enrollment.RoleForProductType(agent["rights_probe"]?["windows_product_type"]?.ToString())
            == agent["machine_role"]?.ToString();
        if (firewallPlan)
        {
            result[FirewallAuditPlan.Capability] = true;
            if (firewallRoleConfirmed && AgentFirewallAuditConsent.AuthorizedSelection(agent, firewall || workstationFirewall) is { } selected)
                result[FirewallAuditPlan.Selection] = JsonSerializer.SerializeToNode(selected);
        }
        if (journalLoss) result[JournalBoundary.Capability] = true;
        if (sessions) result[WorkstationSessions.Capability] = true;
        if ((!adminEvents || !hostIntegrity || !sessions || !workstationFirewall) &&
            AgentPolicyAssignments.FindCurrent(result["assigned_modules"]!.AsArray(),WorkstationsModule.ModuleId)?["config"] is JsonObject config)
        {
            int[] hidden = [.. adminEvents ? Array.Empty<int>() : [.. WorkstationPolicy.LocalAccountIds, 5004],
                .. hostIntegrity ? Array.Empty<int>() : HostIntegrityAudit.EventIds,
                .. sessions ? Array.Empty<int>() : WorkstationSessions.EventIds,
                .. workstationFirewall ? Array.Empty<int>() : DcFirewallAudit.EventIds];
            RemoveUnavailableIds(config,hidden);
            if (config["family_filters"] is JsonObject filters)
                foreach (var filter in filters.Select(pair => pair.Value).OfType<JsonObject>()) RemoveUnavailableIds(filter,hidden);
            if (config["rate_limits"] is JsonObject rates)
                foreach (int id in hidden) rates.Remove(id.ToString(CultureInfo.InvariantCulture));
        }
        if (dcLdapAuditClientV1) result["dc_ldap_audit_report_v1"] = true;
        var unavailable = AgentDcAuditConsent.UnavailableExplicitIds(dcLdapAuditClientV1, dcCertificatesClientV1, dpapi, hostIntegrity, firewall,
            adws && effective[DcAuditPlan.AdwsConsent]?.GetValue<bool>() == true && effective["manage_windows_audit"]?.GetValue<bool>() == true);
        if (!adminEvents) unavailable = [.. unavailable, .. DcAuditPlan.ShareIds];
        if (!netlogonEvents) unavailable = [.. unavailable, .. DcAuditPlan.NetlogonEvents];
        // The original NTLM catalog accepts 8004 but rejects an entire policy containing 8001-8003.
        if (ntlm && !ntlmAudit) unavailable = [.. unavailable, 8001, 8002, 8003];
        if (unavailable.Length > 0)
        {
            // These profiles add IDs within existing channels. Strip IDs only
            // from the wire copy and preserve the signed shape and checkpoint.
            foreach (var module in result["assigned_modules"]!.AsArray().OfType<JsonObject>())
                if (module["module_id"]?.ToString() is AgentAdDcValidator.Live or AgentAdDcValidator.History
                    && module["config"]?["allow_event_ids"] is JsonArray ids)
                    for (int i = ids.Count - 1; i >= 0; i--)
                        if (ids[i] is JsonValue id && id.TryGetValue<int>(out int code) && unavailable.Contains(code))
                            ids.RemoveAt(i);
        }
        if(agent["source_host_id"] is JsonValue host && JsonRead.TryString(host,out var source) && source.Length>0)
            result["runtime_handoff"]=new JsonObject { ["source_host_id"]=source,["cursors"]=agent["runtime_resume"]?.DeepClone() ?? new JsonObject() };
        if (!dcAuditClientV1)
            AgentDcAuditConsent.LimitCoreIds(agent, AgentPolicyAssignments.FindCurrent(result["assigned_modules"]!.AsArray(), AdDcModule.ModuleId));
        AgentDcAuditConsent.LimitChannels(result, dcAuditClientV1, optionalLogs, ntlm, authSmb, firewall, printService);
        if (!workstationFirewall && result["assigned_modules"]!.AsArray().OfType<JsonObject>()
            .FirstOrDefault(item => item["module_id"]?.ToString() == WorkstationsModule.ModuleId
                && WorkstationFirewall.HasOperationalBookmark(item["config"] as JsonObject)) is { } workstation)
        {
            result["assigned_modules"]!.AsArray().Remove(workstation);
            (result["runtime_handoff"]?["cursors"] as JsonObject)?.Remove(WorkstationsModule.ModuleId);
        }
        if (result[FirewallAuditPlan.Selection] is JsonArray { Count: > 0 } && AgentFirewallAuditConsent.RoleModule(agent) is { } roleModule
            && AgentPolicyAssignments.FindCurrent(result["assigned_modules"]!.AsArray(), roleModule) is null)
            result.Remove(FirewallAuditPlan.Selection);
        if (fileAuditHook && agent["file_audit"] is JsonObject audit && audit["request"] is JsonObject { Count: > 0 } request
            && (request["command"]?["action"]?.ToString() != "check" || request["config"]?["source_kind"]?.ToString() == "workstation"
                || FileAuditResult.OfferCheck(agent, audit)))
        {
            result["file_audit"] = request.DeepClone();
            if (request["command"]?["action"]?.ToString() == "check" && request["config"]?["source_kind"]?.ToString() != "workstation"
                && FileAuditResult.RetryVersion(agent, audit) is { } retryVersion)
                result["file_audit_retry_version"] = retryVersion.ToString();
        }
        if (folderAuditTargets is { Count: > 0 }
            && AgentPolicyAssignments.FindCurrent(result["assigned_modules"]!.AsArray(), WorkstationsModule.ModuleId) is { } wsModule
            && wsModule["enabled"]?.GetValue<bool>() == true
            && wsModule["config"] is JsonObject wsConfig)
        {
            wsConfig["folder_audit_targets"] = folderAuditTargets.DeepClone();
        }
        return result;
    }
    private static void RemoveUnavailableIds(JsonObject config,int[] hidden)
    {
        foreach (string key in new[] { "allow_event_ids", "deny_event_ids" })
            if (config[key] is JsonArray ids)
                for (int i = ids.Count - 1; i >= 0; i--)
                    if (ids[i] is JsonValue id && id.TryGetValue<int>(out int code) && hidden.Contains(code))
                        ids.RemoveAt(i);
    }

    internal static ClientPolicyReport Report(JsonObject agent, JsonNode? body, DateTimeOffset now)
    {
        var probe=(JsonObject)agent["rights_probe"]!.DeepClone();
        if(body is JsonObject independent && independent.Count==1 && independent.ContainsKey("delivery_diagnostics")) {
            AgentClientDiagnostics.ValidateDelivery(independent["delivery_diagnostics"]);
            var diagnostics=new JsonObject { ["reported_at"]=Timestamp(now),["items"]=independent["delivery_diagnostics"]!.DeepClone() };
            probe["delivery_diagnostics"]=diagnostics;
            return new(new JsonObject { ["delivery_diagnostics"]=diagnostics.DeepClone() },probe,null,null,false,null);
        }
        string[] allowed=["applied_policy_revision","rights_probe","collection_state","eventlog_diagnostics","runtime_handoff_supported","agent_version","windows_product_type","windows_product",
            "supported_modules","module_errors",AgentNpsAuditPlanService.Observation,WorkstationDefender.FirewallState];
        if(body is not JsonObject report || report.Any(x=>!allowed.Contains(x.Key)) ||
            report.ContainsKey("runtime_handoff_supported") && !IsTrue(report["runtime_handoff_supported"])) throw Error("invalid_agent_policy_report");
        long current=agent["policy_revision"]!.GetValue<long>(),previous=agent["applied_policy_revision"]!.GetValue<long>();
        if(!JsonRead.TryInteger(report["applied_policy_revision"],out var number) || number<0 || number>current)throw Error("invalid_agent_policy_revision");
        long revision=(long)number;var stateNode=report["collection_state"];
        string? state=JsonRead.TryString(stateNode,out var text)?text:null;
        string desired=agent["collection_policy"]?["state"]?.GetValue<string>() ?? "active";
        if(agent.ContainsKey("collection_policy") && stateNode is null || stateNode is not null &&
            (state is not ("active" or "paused") || revision==current && state!=(desired=="active"?"active":"paused"))) throw Error("invalid_agent_collection_state");
        if (report.ContainsKey("supported_modules") || report.ContainsKey("module_errors"))
        {
            if (report["supported_modules"] is not JsonArray { Count: <= 64 } supported ||
                report["module_errors"] is not JsonObject { Count: <= 64 } errors)
                throw Error("invalid_agent_policy_report");
            var moduleIds = new HashSet<string>(StringComparer.Ordinal);
            foreach (var node in supported)
                if (!JsonRead.TryString(node, out var id) || !Envelope.IsModuleId(id) || !moduleIds.Add(id))
                    throw Error("invalid_agent_policy_report");
            foreach (var (id, reason) in errors)
                if (!Envelope.IsModuleId(id) || moduleIds.Contains(id) || !JsonRead.TryString(reason, out var code)
                    || code != AgentPolicy.UnsupportedModuleCode)
                    throw Error("invalid_agent_policy_report");
        }
        if (revision >= previous)
        {
            foreach (string key in new[] { "supported_modules", "module_errors" })
            {
                if (report[key] is { } value) probe[key] = value.DeepClone();
                else probe.Remove(key);
            }
        }
        if(IsTrue(report["runtime_handoff_supported"]))probe["runtime_handoff_supported"]=true;
        if (report.ContainsKey("windows_product_type"))
        {
            if (!JsonRead.TryString(report["windows_product_type"], out var productType) || Enrollment.RoleForProductType(productType) is null)
                throw Error("invalid_agent_policy_report");
            probe["windows_product_type"] = productType;
        }
        if(report.ContainsKey("agent_version"))
        {
            if(!JsonRead.TryString(report["agent_version"],out var version) || !Version.TryParse(version,out var parsed) || parsed.Build<0 || parsed.Revision>=0 || version.Length>32)
                throw Error("invalid_agent_policy_report");
            probe["agent_version"]=version;
        }
        if (report.ContainsKey("windows_product"))
        {
            if (report["windows_product"] is not JsonObject product || !Keys(product, "name", "version")
                || !JsonRead.TryString(product["name"], out var name) || name.Length > 128
                || string.IsNullOrWhiteSpace(name) || name.Any(char.IsControl)
                || !JsonRead.TryString(product["version"], out var osVersion) || osVersion.Length > 32
                || !Version.TryParse(osVersion, out var parsedVersion) || parsedVersion.Build < 0)
                throw Error("invalid_agent_policy_report");
            probe["windows_product"] = new JsonObject { ["name"] = name.Trim(), ["version"] = parsedVersion.ToString() };
        }
        if (report.ContainsKey(WorkstationDefender.FirewallState))
        {
            if (agent["machine_role"]?.ToString() != "workstation"
                || !WorkstationDefender.ValidFirewall(report[WorkstationDefender.FirewallState]))
                throw Error("invalid_agent_policy_report");
            probe[WorkstationDefender.FirewallState] = new JsonObject
            {
                ["reported_at"] = Timestamp(now),
                ["revision"] = revision,
                ["state"] = report[WorkstationDefender.FirewallState]!.DeepClone(),
            };
        }
        if(report.ContainsKey("eventlog_diagnostics")) {
            AgentClientDiagnostics.ValidateEventLog(report["eventlog_diagnostics"],revision);
            probe["eventlog_diagnostics"]=new JsonObject { ["reported_at"]=Timestamp(now),["items"]=report["eventlog_diagnostics"]!.DeepClone() };
        }
        JsonObject? probeResult=null;
        if(report["rights_probe"] is not null) {
            if(report["rights_probe"] is not JsonObject result || !Keys(result,"request_id","status") ||
                !JsonRead.TryString(result["status"],out var status) || status is not ("allowed" or "denied" or "unavailable") ||
                probe["pending"] is not JsonObject pending || pending.Count==0 || !JsonNode.DeepEquals(result["request_id"],pending["request_id"]))throw Error("invalid_agent_probe_report");
            probeResult=(JsonObject)result.DeepClone();probe.Remove("pending");
            var last=(JsonObject)result.DeepClone();last["policy_revision"]=revision;last["reported_at"]=Timestamp(now);probe["last_result"]=last;
        }
        long applied=Math.Max(revision,previous);string? updatedState=null;
        string appliedState=agent["applied_collection_state"]?.GetValue<string>() ?? "unknown";
        if(revision>=previous && (state is not null || revision>previous)){updatedState=state ?? "unknown";appliedState=updatedState;}
        if (report.TryGetPropertyValue(AgentNpsAuditPlanService.Observation, out var npsAudit))
            AgentNpsAuditPlanService.Record(probe, npsAudit, revision, current, now);
        return new(new JsonObject { ["applied_policy_revision"]=applied,["rights_probe"]=probe.DeepClone(),["applied_collection_state"]=appliedState },
            probe,applied,updatedState,applied!=previous,probeResult);
    }
    internal static bool Keys(JsonObject value,params string[] names)=>value.Count==names.Length && names.All(value.ContainsKey);
    private static bool IsTrue(JsonNode? node)=>node is JsonValue value && value.TryGetValue<bool>(out bool flag) && flag;
    private static AgentControlException Error(string code)=>new(code);
    private static string Timestamp(DateTimeOffset value) {
        var utc=value.UtcDateTime;long micros=utc.Ticks%TimeSpan.TicksPerSecond/10;
        return utc.ToString("yyyy-MM-dd'T'HH:mm:ss",CultureInfo.InvariantCulture)+(micros==0?"":"."+micros.ToString("D6",CultureInfo.InvariantCulture))+"+00:00";
    }
}
