using System.Numerics;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Ingress;
using Sli.Server.Auth.Lifecycle;

namespace Sli.Server.Agents.Diagnostics;

public sealed record AgentWindowsAuditChange(JsonObject State,bool Write);

public static class AgentWindowsAuditReport
{
    private static AgentControlException Invalid()=>new("invalid_agent_windows_audit_report");
    private static bool BooleanOrNull(JsonNode? n)=>n is null||n is JsonValue v&&v.GetValueKind() is JsonValueKind.True or JsonValueKind.False;
    private static bool Truthy(JsonNode? n)=>n is not null&&AuthJsonBody.Truthy(JsonSerializer.SerializeToElement(n));
    private static HashSet<string> Required(JsonNode? assignments)
    {
        var result=new HashSet<string>(StringComparer.Ordinal);
        foreach(var item in assignments!.AsArray())
        {
            if(item is not JsonObject o||o["enabled"] is not JsonValue enabled||enabled.GetValueKind()!=JsonValueKind.True)continue;
            if(AgentDiagnosticRules.Text(o["module_id"])=="sli.windows.ad-dc") { result.Add("domain_controller");continue; }
            if(AgentDiagnosticRules.Text(o["module_id"])!="sli.workstations")continue;
            var config=o["config"]?.AsObject();var families=config?["families"]?.AsObject();
            foreach(string key in WindowsAuditManager.Families.Keys)
                if(key!="domain_controller"&&(families is null||!families.ContainsKey(key)||Truthy(families[key])))result.Add(key);
        }
        return result;
    }
    public static AgentWindowsAuditChange Prepare(JsonObject agent,JsonNode? body,DateTimeOffset now,ECDsa? key = null)
    {
        if(body is not JsonObject o || o["windows_audit"] is not JsonObject value) throw Invalid();
        if (value.ContainsKey("dc_patch") || value.ContainsKey("dc_health") || value.ContainsKey(DcAuditPolicyCommand.Capability))
        {
            if (!AgentDiagnosticRules.Keys(o, "windows_audit", "signature") || key is null
                || !JsonRead.TryString(o["signature"], out var signature) || signature.Length > 128) throw Invalid();
            try
            {
                if (!key.VerifyData(CanonicalJson.ToBytes(value), Convert.FromBase64String(signature),
                    HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)) throw Invalid();
            }
            catch (Exception e) when (e is FormatException or CryptographicException or ProtocolException) { throw Invalid(); }
        }
        else if (!AgentDiagnosticRules.Keys(o, "windows_audit")) throw Invalid();
        if(!JsonRead.TryInteger(value["policy_revision"],out var revision)||revision<1||revision>agent["policy_revision"]!.GetValue<long>())throw Invalid();
        var requiredKeys=value.Select(p=>p.Key).Where(k=>k is not ("powershell_logging" or "checked_at"
            or "windows_audit_v2" or WindowsAuditManager.GroupOffCapability or "dc_audit_support" or "dc_audit_groups" or "dc_settings" or "dc_patch" or "dc_health" or DcLdapAudit.ReportKey or WorkstationAuditPlan.ReportKey
            or DcAuditPolicyCommand.Capability or "workstation_audit_gpos" or FirewallAuditPlan.Observation or WorkstationFolderAudit.ReportKey)).ToHashSet(StringComparer.Ordinal);
        string? management=AgentDiagnosticRules.Text(value["management_state"]);
        if(!requiredKeys.SetEquals(["policy_revision","management_state","command_line_enabled","families"])
            ||management is not("disabled" or "applied" or "restored" or "blocked" or "unknown")||!BooleanOrNull(value["command_line_enabled"])
            ||value["families"] is not JsonObject families||families.Any(p=>!WindowsAuditManager.Families.ContainsKey(p.Key)))throw Invalid();
        bool workstationReport = AgentDiagnosticRules.Text(value[WorkstationAuditPlan.ReportKey]) == "v1";
        if (value.ContainsKey("windows_audit_v2") && (!Truthy(value["windows_audit_v2"])
            || value["windows_audit_v2"]?.GetValueKind() != JsonValueKind.True
            || !workstationReport && !AgentDcAuditPlanService.HasSupport(value))) throw Invalid();
        if (value.ContainsKey(WindowsAuditManager.GroupOffCapability)
            && (!Truthy(value["windows_audit_v2"]) || value[WindowsAuditManager.GroupOffCapability]?.GetValueKind() != JsonValueKind.True))
            throw Invalid();
        bool firewallReport = value.ContainsKey(FirewallAuditPlan.Observation);
        bool needsTimestamp = families.ContainsKey("domain_controller") || workstationReport || firewallReport;
        if(needsTimestamp&&(!Iso8601.TryParseUtc(AgentDiagnosticRules.Text(value["checked_at"]),out var checkedAt)||checkedAt>now)
            ||value.ContainsKey("checked_at")&&!needsTimestamp
            || value.ContainsKey(WorkstationAuditPlan.ReportKey) != workstationReport
            || value.ContainsKey("workstation_audit_gpos") != workstationReport)throw Invalid();
        if(value.ContainsKey("powershell_logging")&&(value["powershell_logging"] is not JsonObject ps
            ||!AgentDiagnosticRules.Keys(ps,"channel_enabled","script_block_logging_enabled")||ps.Any(p=>!BooleanOrNull(p.Value))||!families.ContainsKey("protection")))throw Invalid();
        long current=agent["policy_revision"]!.GetValue<long>();
        if (value.ContainsKey(WorkstationFolderAudit.ReportKey))
            ValidateFolderAuditTargets(value[WorkstationFolderAudit.ReportKey], now);
        if (firewallReport)
            ValidateFirewallObservation(value[FirewallAuditPlan.Observation], revision != current || AgentFirewallAuditConsent.Supported(agent));
        if (revision == current)
        {
            var expectedFamilies = Required(agent["assigned_modules"]);
            if (AgentDcAuditConsent.Suspended(agent)) expectedFamilies.Remove("domain_controller");
            if (AgentFirewallAuditConsent.IsWorkstationSuspended(agent))
                expectedFamilies.RemoveWhere(name => name != "domain_controller");
            if (!expectedFamilies.SetEquals(families.Select(p => p.Key))) throw Invalid();
        }
        bool dcAuditClientV1 = agent["rights_probe"]?["dc_audit_client_v1"]?.GetValue<bool>() == true;
        if (value.ContainsKey(DcAuditPolicyCommand.Capability)
            && (!dcAuditClientV1 || agent["machine_role"]?.ToString() != "domain_controller"
                || !families.ContainsKey("domain_controller") || !AgentDcAuditPlanService.HasSupport(value)
                || value[DcAuditPolicyCommand.Capability] is not JsonObject dcPolicy
                || !DcAuditPolicyCommand.ValidReport(dcPolicy, now))) throw Invalid();
        if (value.ContainsKey("dc_health") &&
            (!dcAuditClientV1 || agent["machine_role"]?.ToString() is not (null or "domain_controller")
             || !families.ContainsKey("domain_controller") || !AgentDcAuditPlanService.HasSupport(value)
             || value["dc_health"] is not JsonObject health
             || !AgentDiagnosticRules.Keys(health, "domain_sid", "dc_id", "host", "checked_at", "checks")
             || AgentDiagnosticRules.Text(health["domain_sid"]) is not { Length: > 0 and <= 68 } sid
             || !System.Text.RegularExpressions.Regex.IsMatch(sid, @"\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+\z")
             || AgentDiagnosticRules.Text(health["host"]) is not { Length: > 0 and <= 253 } host
             || !System.Text.RegularExpressions.Regex.IsMatch(host, @"\A[a-zA-Z0-9][a-zA-Z0-9.-]*\z")
             || !Guid.TryParseExact(AgentDiagnosticRules.Text(health["dc_id"]), "D", out var guid) || guid == Guid.Empty
             || !Iso8601.TryParseUtc(AgentDiagnosticRules.Text(health["checked_at"]), out var localAt) || localAt > now
             || health["checks"] is not JsonObject checks || !AgentDiagnosticRules.Keys(checks, "services_state", "sysvol_state", "netlogon_state")
             || checks.Any(pair => pair.Value is not null && AgentDiagnosticRules.Text(pair.Value) is not ("passed" or "failed"))))
            throw Invalid();
        if (value.ContainsKey("dc_patch") &&
            (!dcAuditClientV1 || agent["machine_role"]?.ToString() is not (null or "domain_controller")
             || !families.ContainsKey("domain_controller") || !AgentDcAuditPlanService.HasSupport(value)
             || value["dc_patch"] is not JsonObject patch || !AgentDiagnosticRules.Keys(patch, "build", "ubr")
             || patch["build"] is not JsonValue build || !build.TryGetValue<int>(out var b) || b is < 1 or > 999999
             || patch["ubr"] is not JsonValue ubr || !ubr.TryGetValue<int>(out var u) || u < 0)) throw Invalid();
        if (value.ContainsKey(DcLdapAudit.ReportKey) &&
            (agent["rights_probe"]?["dc_ldap_audit_client_v1"]?.GetValue<bool>() != true || !families.ContainsKey("domain_controller")
             || !AgentDcAuditPlanService.HasSupport(value) || value[DcLdapAudit.ReportKey] is not JsonObject ldap
             || !AgentDiagnosticRules.Keys(ldap, "interface_events", "signing", "channel_binding")
             || !OptionalInteger(ldap["interface_events"], 0, 5) || !OptionalInteger(ldap["signing"], 1, 2)
             || !OptionalInteger(ldap["channel_binding"], 0, 2))) throw Invalid();
        bool workstationCapable = agent["rights_probe"]?[AgentWorkstationAuditConsent.CapabilityKey]?.GetValue<bool>() == true;
        var policy=AgentDcAuditConsent.Effective(agent, dcAuditClientV1, AgentDcAuditPlanService.SupportsOptionalLogs(agent),
            AgentDcAuditPlanService.SupportsNtlm(agent), AgentDcAuditPlanService.SupportsAuthSmb(agent), AgentDcAuditPlanService.SupportsAuthSmbManagement(agent),
            AgentDcAuditConsent.SupportsDpapi(agent), AgentDcAuditConsent.SupportsHostIntegrity(agent),
            agent["rights_probe"]?[DcAuditPlan.BackupKeyCapability]?.GetValue<bool>() == true,
            agent["rights_probe"]?[DcAuditPlan.AdwsCapability]?.GetValue<bool>() == true,
            agent["rights_probe"]?[DcAuditPlan.TemplateCapability]?.GetValue<bool>() == true);
        bool hostIntegrity = AgentDcAuditConsent.SupportsHostIntegrity(agent);
        bool sessions = WorkstationSessions.Supported(agent);
        AgentWorkstationAuditConsent.Limit(policy, agent, workstationCapable, hostIntegrity: hostIntegrity, sessions: sessions);
        bool adminEvents = agent["rights_probe"]?[WorkstationAuditPlan.AdminCapability]?.GetValue<bool>() == true;
        if (!adminEvents) AgentDcAuditConsent.LimitAdminGroups(policy);
        var workstationAssignment = AgentPolicyAssignments.FindCurrent(agent["assigned_modules"]!.AsArray(), WorkstationsModule.ModuleId);
        var workstationConfig = workstationAssignment?["enabled"]?.GetValue<bool>() == true ? workstationAssignment["config"] as JsonObject : null;
        if (revision == current && workstationReport && (!workstationCapable || workstationConfig is null)) throw Invalid();
        bool accountObservation = revision < current
            ? (families["local_admins"]?["required"] as JsonArray)?.OfType<JsonObject>()
                .Any(item => item["guid"]?.ToString() == WorkstationAuditPlan.AccountRequirement.Guid) == true
            : adminEvents && workstationConfig is not null && WorkstationAuditPlan.Allows(WorkstationPolicy.Parse(workstationConfig), WorkstationAuditPlan.Accounts);
        bool sessionObservation = workstationReport && (revision < current
            ? (families[WorkstationSessions.Family]?["required"] as JsonArray)?.OfType<JsonObject>()
                .Any(item => item["guid"]?.ToString()==WorkstationSessions.Requirement.Guid) == true
            : sessions && workstationConfig is not null && WorkstationAuditPlan.Allows(WorkstationPolicy.Parse(workstationConfig),WorkstationSessions.Group));
        var wsIntegrity = !workstationReport ? [] : revision < current
            ? HostIntegrityAudit.PreviouslyReported((families["protection"] as JsonObject)?["required"] as JsonArray)
            : hostIntegrity && workstationConfig is not null ? WorkstationAuditPlan.IntegrityObservation(WorkstationPolicy.Parse(workstationConfig)) : [];
        if (workstationReport)
        {
            var known = families.Where(item => item.Key != "domain_controller")
                .SelectMany(item => WindowsAuditManager.Families[item.Key]).Concat(wsIntegrity).Select(item => item.Guid).ToHashSet();
            if (accountObservation) known.Add(WorkstationAuditPlan.AccountRequirement.Guid);
            if (sessionObservation) known.Add(WorkstationSessions.Requirement.Guid);
            if (value["workstation_audit_gpos"] is not JsonObject names || names.Any(item => !known.Contains(item.Key)
                || AgentDiagnosticRules.Text(item.Value) is not { Length: >= 1 and <= 200 } name || name.Any(char.IsControl))) throw Invalid();
        }
        bool firewall = revision == current ? AgentDcFirewallSupport.Supported(agent)
            : (value["dc_settings"] as JsonArray)?.OfType<JsonObject>().Any(row => row["name"]?.ToString() == DcFirewallAudit.Channel) == true;
        var groups = ReadDcPlan(value, families.ContainsKey("domain_controller"), revision == current && dcAuditClientV1 ? policy : null,
            AgentDcAuditPlanService.SupportsOptionalLogs(agent), AgentDcAuditPlanService.SupportsNtlm(agent), AgentDcAuditPlanService.SupportsAuthSmb(agent),
            AgentDcAuditPlanService.SupportsAuthSmbManagement(agent), firewall);
        var normalized=new JsonObject();
        string[] extraDcGuids = [];
        var dcIntegrity = revision < current
            ? HostIntegrityAudit.PreviouslyReported((families["domain_controller"] as JsonObject)?["required"] as JsonArray)
            : hostIntegrity && families.ContainsKey("domain_controller")
                ? HostIntegrityAudit.ObserveDc(AgentPolicyAssignments.FindCurrent(agent["assigned_modules"]!.AsArray(), AdDcModule.ModuleId)?["config"] as JsonObject)
                : [];
        AuditRequirement[] dcFirewall = !firewall || !families.ContainsKey("domain_controller") ? [] : revision == current
            ? DcFirewallAudit.Observe(AgentPolicyAssignments.FindCurrent(agent["assigned_modules"]!.AsArray(), AdDcModule.ModuleId)?["config"] as JsonObject)
            : new[] { DcFirewallAudit.Rules, DcFirewallAudit.PolicyErrors, DcFirewallAudit.RejectedConnections }
                .Where(spec => (families["domain_controller"]?["required"] as JsonArray)?.OfType<JsonObject>()
                    .Any(row => row["subcategory"]?.ToString() == spec.Name
                        && (spec != DcFirewallAudit.RejectedConnections || Truthy(row["failure"]))) == true).ToArray();
        foreach(var family in families)
        {
            // Keep accepting reports from the previous agent while packages are updated.
            bool rootReported=family.Key=="domain_controller" && family.Value is JsonObject candidate && candidate["required"] is JsonArray reported
                && reported.Any(r=>r is JsonObject row && AgentDiagnosticRules.Text(row["subcategory"])==WindowsAuditManager.DomainRootRequirement.Name);
            var specs=family.Key=="domain_controller" && groups is not null ? DcAuditPlan.Requirements(groups) : WindowsAuditManager.Families[family.Key];
            if(groups is null && family.Key=="domain_controller" && family.Value is JsonObject dcResult && dcResult["required"] is JsonArray dcRows
                && !dcRows.Any(r=>WindowsAuditManager.AdditionalDcRequirements.Any(s=>AgentDiagnosticRules.Text(r?["subcategory"])==s.Name)))
                specs=specs.Except(WindowsAuditManager.AdditionalDcRequirements).ToArray();
            if (family.Key == "domain_controller" && (dcIntegrity.Length > 0 || dcFirewall.Length > 0))
            {
                var additions = dcIntegrity.Concat(dcFirewall).Where(row => specs.All(item => item.Guid != row.Guid)).ToArray();
                extraDcGuids = additions.Select(row => row.Guid).ToArray();
                specs = Truthy(value["windows_audit_v2"])
                    ? DcAuditPlan.MergeRequirements(specs.Concat(dcIntegrity).Concat(dcFirewall))
                    : [.. specs, .. additions];
            }
            if(rootReported) specs=specs.Append(WindowsAuditManager.DomainRootRequirement).ToArray();
            if(family.Key=="local_admins" && accountObservation) specs = [.. specs, WorkstationAuditPlan.AccountRequirement];
            if(family.Key==WorkstationSessions.Family && sessionObservation) specs = [.. specs, WorkstationSessions.Requirement];
            if(family.Key=="protection" && wsIntegrity.Length > 0) specs = [.. specs, .. wsIntegrity];
            if(family.Value is not JsonObject result||!AgentDiagnosticRules.Keys(result,"state","required","non_security_channels")
                ||AgentDiagnosticRules.Text(result["state"]) is not("ok" or "missing" or "managed_by_gpo" or "unknown")
                ||result["required"] is not JsonArray rows||rows.Count!=specs.Length)throw Invalid();
            var normalizedRows=new JsonArray();bool missing=false,unknown=false;
            for(int i=0;i<specs.Length;i++)
            {
                var spec=specs[i];
                string[] keys = family.Key=="domain_controller" ? ["subcategory","guid","success","failure","actual_success","actual_failure","state","detections","domain_changes","enabled_at","policy_name"]
                    : ["subcategory","guid","success","failure","actual_success","actual_failure"];
                if (family.Key == "domain_controller" && rows[i] is JsonObject auditRow && auditRow.ContainsKey("write_failure"))
                {
                    if (!Truthy(value["windows_audit_v2"]) || management != "blocked"
                        || spec.Name == WindowsAuditManager.DomainRootRequirement.Name
                        || AgentDiagnosticRules.Text(auditRow["state"]) != "missing" || auditRow["policy_name"] is not null
                        || auditRow["write_failure"] is not JsonObject writeFailure || !AgentDiagnosticRules.Keys(writeFailure, "reason", "observed_at")
                        || AgentDiagnosticRules.Text(writeFailure["reason"]) != "write"
                        || !JsonNode.DeepEquals(writeFailure["observed_at"], value["checked_at"])) throw Invalid();
                    keys = [.. keys, "write_failure"];
                }
                if(rows[i] is not JsonObject row||!AgentDiagnosticRules.Keys(row,keys)
                    ||AgentDiagnosticRules.Text(row["subcategory"])!=spec.Name||AgentDiagnosticRules.Text(row["guid"])!=spec.Guid
                    ||row["success"] is not JsonValue success||success.GetValueKind() is not(JsonValueKind.True or JsonValueKind.False)||success.GetValue<bool>()!=((spec.Mask&1)!=0)
                    ||row["failure"] is not JsonValue failure||failure.GetValueKind() is not(JsonValueKind.True or JsonValueKind.False)||failure.GetValue<bool>()!=((spec.Mask&2)!=0)
                    ||!BooleanOrNull(row["actual_success"])||!BooleanOrNull(row["actual_failure"])||(row["actual_success"] is null)!=(row["actual_failure"] is null))throw Invalid();
                if(family.Key=="domain_controller")
                {
                    var detections=new JsonArray((spec.Detections??[]).Select(n=>(JsonNode?)JsonValue.Create(n)).ToArray());
                    string? rowState=AgentDiagnosticRules.Text(row["state"]);
                    bool satisfied=((spec.Mask&1)==0||row["actual_success"]?.GetValue<bool>()==true)&&((spec.Mask&2)==0||row["actual_failure"]?.GetValue<bool>()==true);
                    bool root=spec.Name==WindowsAuditManager.DomainRootRequirement.Name;
                    if(rowState is not("ok" or "missing" or "managed_by_gpo" or "unknown" or "restored")
                        || management == "applied" && !extraDcGuids.Contains(spec.Guid)
                            && (rowState is not ("ok" or "managed_by_gpo") || !satisfied)
                        ||rowState=="restored"&&(!root||satisfied||row["actual_success"] is null)
                        ||root&&(rowState=="managed_by_gpo"||row["policy_name"] is not null||row["actual_failure"]?.GetValue<bool>()==true)
                        ||rowState=="ok"&&!satisfied||rowState=="missing"&&(satisfied||row["actual_success"] is null)
                        ||!JsonNode.DeepEquals(row["detections"],detections)||row["domain_changes"] is not JsonValue dc||!dc.TryGetValue<bool>(out var domainChanges)||domainChanges!=spec.DomainChanges
                        ||row["enabled_at"] is not null&&(rowState!="ok"||!Iso8601.TryParseUtc(AgentDiagnosticRules.Text(row["enabled_at"]),out var at)||at>Iso8601.ParseUtc(AgentDiagnosticRules.Text(value["checked_at"])))
                        ||row["policy_name"] is not null&&(AgentDiagnosticRules.Text(row["policy_name"]) is not string name||name.Length is <1 or >200||name.Any(char.IsControl)))throw Invalid();
                }
                unknown|=row["actual_success"] is null;
                missing|=(spec.Mask&1)!=0&&row["actual_success"]?.GetValue<bool>()==false||(spec.Mask&2)!=0&&row["actual_failure"]?.GetValue<bool>()==false;
                normalizedRows.Add(row.DeepClone());
            }
            string ownership=AgentDiagnosticRules.Text(result["state"])!;
            string state=family.Key=="domain_controller"
                ?normalizedRows.Any(r=>AgentDiagnosticRules.Text(r?["state"])=="managed_by_gpo")?"managed_by_gpo":normalizedRows.Any(r=>AgentDiagnosticRules.Text(r?["state"])=="unknown")?"unknown":missing?"missing":"ok"
                :ownership is "unknown" or "managed_by_gpo"?ownership:unknown?"unknown":missing?"missing":"ok";
            string[] channels=family.Key=="protection"?[WorkstationPolicy.Channels[1],WorkstationPolicy.Channels[2],WorkstationPolicy.Channels[3]]
                :family.Key=="usb"?[WorkstationPolicy.Channels[4],WorkstationPolicy.Channels[5]]:[];
            var expected=new JsonObject{["state"]=state,["required"]=normalizedRows,["non_security_channels"]=new JsonArray(channels.Select(s=>(JsonNode?)JsonValue.Create(s)).ToArray())};
            if(!PythonMetadataEquality.Equal(result,expected))throw Invalid();normalized[family.Key]=expected;
        }
        if (management == "applied")
        {
            if (revision == current && workstationReport && workstationConfig is not null && policy[WorkstationAuditPlan.GroupsKey] is JsonArray wsGroups
                && !families.ContainsKey("domain_controller"))
            {
                var ws = WorkstationPolicy.Parse(workstationConfig);
                var active = WorkstationAuditPlan.ReadGroups(wsGroups).Where(group => WorkstationAuditPlan.Allows(ws, group)).ToArray();
                if (active.Length == 0 || active.Any(group => !WorkstationAuditChecksAreSatisfied(group, normalized))
                    || Truthy(policy[WorkstationAuditPlan.CommandLineKey]) && active.Contains("processes") && value["command_line_enabled"]?.GetValue<bool>() != true)
                    throw Invalid();
            }
            // DC requirements were checked individually because ownership is independent of coverage.
            else if (normalized.Any(p => p.Key != "domain_controller" && AgentDiagnosticRules.Text(p.Value!["state"]) != "ok"
                    && !((p.Key == "protection" && wsIntegrity.Length > 0
                            && AgentDiagnosticRules.Text(p.Value!["state"]) == "missing"
                          || p.Key == WorkstationSessions.Family && sessionObservation)
                        && p.Value!["required"]!.AsArray().Take(WindowsAuditManager.Families[p.Key].Length).All(row =>
                            (!Truthy(row!["success"]) || Truthy(row["actual_success"]))
                            && (!Truthy(row["failure"]) || Truthy(row["actual_failure"])))))
                || revision == current && (!Truthy(policy["manage_windows_audit"]) || Truthy(policy["audit_process_command_line"])
                    && families.ContainsKey("processes") && value["command_line_enabled"]?.GetValue<bool>() != true)) throw Invalid();
        }
        var observation=(JsonObject)value.DeepClone();observation["families"]=normalized;observation["reported_at"]=AgentControlJson.Stamp(now,true);
        var previous=agent.ContainsKey("windows_audit")?agent["windows_audit"]!.AsObject():new JsonObject();
        BigInteger previousRevision=JsonRead.TryInteger(previous["policy_revision"],out var old)?old:BigInteger.Zero;
        bool write=revision>=previousRevision;
        if(revision==previousRevision&&Iso8601.TryParseUtc(AgentDiagnosticRules.Text(previous["checked_at"]),out var previousCheck)
            &&Iso8601.TryParseUtc(AgentDiagnosticRules.Text(value["checked_at"]),out var incomingCheck)&&incomingCheck<previousCheck)write=false;
        return new(write?observation:(JsonObject)previous.DeepClone(),write);
    }

    private static bool OptionalInteger(JsonNode? value, int minimum, int maximum) =>
        value is null || JsonRead.TryInteger(value, out var number) && number >= minimum && number <= maximum;

    private static void ValidateFolderAuditTargets(JsonNode? node, DateTimeOffset now)
    {
        if (node is not JsonArray targets || targets.Count > 32) throw Invalid();
        foreach (var item in targets)
        {
            if (item is not JsonObject row
                || row.Any(pair => pair.Key is not ("target_id" or "local_path" or "path" or "status" or "status_detail" or "detail" or "error" or "updated_at_utc"))
                || !JsonRead.TryString(row["target_id"], out var targetId)
                || !System.Text.RegularExpressions.Regex.IsMatch(targetId, @"\A[a-zA-Z0-9_.:-]{1,128}\z")
                || !JsonRead.TryString(row["status"], out var status)
                || status is not ("applied" or "active" or "error" or "removed" or "pending" or "skipped" or "blocked_path" or "gpo_conflict" or "path_not_found"))
                throw Invalid();

            bool hasPath = false;
            foreach (string pathKey in new[] { "local_path", "path" })
            {
                if (!row.ContainsKey(pathKey)) continue;
                if (!JsonRead.TryString(row[pathKey], out var p) || string.IsNullOrWhiteSpace(p) || p.Length > 4096 || p.Any(char.IsControl))
                    throw Invalid();
                hasPath = true;
            }
            if (!hasPath) throw Invalid();

            foreach (string detailKey in new[] { "status_detail", "detail", "error" })
            {
                if (row[detailKey] is null) continue;
                if (!JsonRead.TryString(row[detailKey], out var detail) || detail.Length > 1024 || detail.Any(char.IsControl))
                    throw Invalid();
            }

            if (row["updated_at_utc"] is not null)
            {
                if (!Iso8601.TryParseUtc(AgentDiagnosticRules.Text(row["updated_at_utc"]), out var updatedAt) || updatedAt > now.AddMinutes(5))
                    throw Invalid();
            }
        }
    }

    private static void ValidateFirewallObservation(JsonNode? value, bool permitted)
    {
        if (!permitted || value is not JsonObject observation || !AgentDiagnosticRules.Keys(observation, "checks")
            || observation["checks"] is not JsonArray rows || rows.Count != FirewallAuditPlan.Requirements.Count) throw Invalid();
        int index = 0;
        foreach (var requirement in FirewallAuditPlan.Requirements.Values)
        {
            if (rows[index++] is not JsonObject row || !AgentDiagnosticRules.Keys(row, "name", "mask", "state", "owned")
                || AgentDiagnosticRules.Text(row["name"]) != requirement.Name
                || !OptionalInteger(row["mask"], 0, requirement.Name == FirewallAuditPlan.ChannelSetting ? 1 : 3)
                || AgentDiagnosticRules.Text(row["state"]) is not { } state || !FirewallAuditPlan.StateNames.Contains(state)
                || row["owned"] is not JsonValue ownedNode || !ownedNode.TryGetValue<bool>(out bool owned)) throw Invalid();
            int? actual = row["mask"]?.GetValue<int>();
            bool supportedSetting = actual is int mask && (mask & requirement.Mask) == requirement.Mask;
            if ((state is "applied" or "ok") && !supportedSetting || state == "missing" && (actual is null || supportedSetting)
                || (state is "applied" or "conflict" or "restore_required") && !owned || state == "restored" && (owned || actual is null)) throw Invalid();
        }
    }

    private static bool WorkstationAuditChecksAreSatisfied(string group, JsonObject families)
    {
        var spec = WorkstationAuditPlan.Groups[group];
        return families[spec.Family]?["required"] is JsonArray observed && WorkstationAuditPlan.Requirements(group).All(item =>
            observed.OfType<JsonObject>().Any(row => AgentDiagnosticRules.Text(row["guid"]) == item.Guid
                && ((item.Mask & 1) == 0 || row["actual_success"]?.GetValue<bool>() == true)
                && ((item.Mask & 2) == 0 || row["actual_failure"]?.GetValue<bool>() == true)));
    }

    private static string[]? ReadDcPlan(JsonObject value, bool isDc, JsonObject? current, bool optionalLogs, bool ntlm, bool authSmb,
        bool authSmbManagement, bool firewall)
    {
        bool reportedGroups = value.TryGetPropertyValue("dc_audit_groups", out var groupJson);
        bool expectedGroups = current?.ContainsKey("dc_audit_groups") == true;
        if (!value.ContainsKey("dc_audit_support"))
        {
            if (value.ContainsKey("dc_settings") || reportedGroups || isDc && expectedGroups) throw Invalid();
            return null;
        }
        var names = ntlm ? DcAuditPlan.NtlmSettingNames : optionalLogs ? DcAuditPlan.ExtendedSettingNames : DcAuditPlan.SettingNames;
        if (authSmb) names = [.. names, .. DcAuditPlan.AuthSmbSettingNames];
        if (authSmbManagement) names = [.. names, .. DcAuthSmbSettings.ReportNames];
        // Older agents report the NTLM channel alone. Accept only a complete, ordered audit pair.
        if (ntlm && authSmbManagement && value["dc_settings"] is JsonArray rows
            && rows.Count > names.Length && rows[names.Length] is JsonObject first
            && first["name"]?.ToString() == DcAuthSmbSettings.NtlmDomain)
            names = [.. names, .. DcAuthSmbSettings.NtlmNames];
        if (firewall) names = [.. names, DcFirewallAudit.Channel];
        foreach (string group in new[] { DcAuditPlan.DpapiBackupKey, DcAuditPlan.CertificateTemplates })
        {
            bool selected = groupJson is JsonArray selection && selection.Any(entry => entry?.ToString() == group);
            if (selected || Truthy(value["windows_audit_v2"]) && value["dc_settings"] is JsonArray observed
                && observed.Count > names.Length && observed[names.Length] is JsonObject restore
                && AgentDiagnosticRules.Text(restore["name"]) == group
                && AgentDiagnosticRules.Text(restore["state"]) is "unknown" or "unavailable" or "access_denied" or "conflict" or "managed_by_gpo")
                names = [.. names, group];
        }
        if (!isDc || !AgentDcAuditPlanService.HasSupport(value) || value["dc_settings"] is not JsonArray settings
            || settings.Count != names.Length || current is not null && expectedGroups != reportedGroups) throw Invalid();
        for (int index = 0; index < settings.Count; index++)
        {
            if (settings[index] is not JsonObject item
                || AgentDiagnosticRules.Text(item["name"]) != names[index] || !BooleanOrNull(item["enabled"])) throw Invalid();
            string? state = AgentDiagnosticRules.Text(item["state"]);
            bool? enabled = item["enabled"]?.GetValue<bool>();
            if (item.ContainsKey("failure"))
            {
                if (!Truthy(value["windows_audit_v2"]) || state is not ("unknown" or "unavailable" or "access_denied" or "conflict")
                    || item["failure"] is not JsonObject failure
                    || !(AgentDiagnosticRules.Keys(failure, "reason", "native_code", "observed_at")
                        || AgentDiagnosticRules.Keys(failure, "reason", "observed_at"))
                    || AgentDiagnosticRules.Text(failure["reason"]) is not ("ownership" or "read" or "write" or "directory" or "search")
                    || failure["native_code"] is null && AgentDiagnosticRules.Text(failure["reason"]) is not ("ownership" or "write")
                    || failure["native_code"] is not null && (failure["native_code"] is not JsonValue code || !code.TryGetValue<int>(out var number) || number == 0)
                    || !JsonNode.DeepEquals(failure["observed_at"], value["checked_at"])) throw Invalid();
                item = item.DeepClone().AsObject();
                item.Remove("failure");
            }
            if (!AgentDiagnosticRules.Keys(item, "name", "state", "enabled")
                && !(names[index] == DcAuditPlan.DpapiBackupKey
                    && AgentDiagnosticRules.Keys(item, "name", "state", "enabled", DcBackupKeyAudit.Inventory)
                    && DcBackupKeyAudit.ReadInventory(item[DcBackupKeyAudit.Inventory]) is not null)
                && (names[index] is not (DcAuditPlan.CertificateTemplates or DcAuditPlan.GpoChildren or DcAuditPlan.ReplicationRights)
                    || enabled is not null || state is not ("unknown" or "access_denied" or "unavailable")
                    || !AgentDiagnosticRules.Keys(item, "name", "state", "enabled", "step", "hresult")
                    || !DcAuditPlan.TemplateStep(AgentDiagnosticRules.Text(item["step"]))
                    || item["hresult"] is not JsonValue result || !result.TryGetValue<int>(out _))) throw Invalid();
            if (state is not ("ok" or "missing" or "managed_by_gpo" or "access_denied" or "unavailable" or "unknown" or "conflict" or "restored")
                || state == "ok" && enabled != true || state == "missing" && enabled != false) throw Invalid();
        }
        if (!reportedGroups) return null;
        if (groupJson is null) throw Invalid();
        try
        {
            var groups = AgentDcAuditPlanService.ReadGroups(AgentControlJson.Element(groupJson));
            if (expectedGroups && !groups.SequenceEqual(AgentDcAuditPlanService.ReadGroups(AgentControlJson.Element(current!["dc_audit_groups"]!))))
                throw Invalid();
            return groups;
        }
        catch (AgentControlException)
        {
            throw Invalid();
        }
    }
}
