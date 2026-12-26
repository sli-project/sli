using System.Text.Json.Nodes;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

public sealed record CollectionControl(string State, int IntervalSeconds, int BatchSize, int RateLimitPerMinute,
    long SpoolMaxBytes, bool ManageWindowsAudit, bool AuditProcessCommandLine)
{
    public bool ManageDomainRootSacl { get; init; }
    public string[]? DcAuditGroups { get; init; }
    public bool AuditEventChannels { get; init; }
    public string[] DcAuditManagedEventChannels { get; init; } = [];
    public bool AuditPowershellScriptBlock { get; init; }
    public bool AuditPowershellModules { get; init; }
    public bool AuditGpoChildrenSacl { get; init; }
    public bool AuditCertificateTemplatesSacl { get; init; }
    public bool AuditDpapiBackupKeySacl { get; init; }
    public bool AuditReplicationRightsSacl { get; init; }
    public string[]? WorkstationAuditGroups { get; init; }
    public bool WorkstationAuditCommandLine { get; init; }
    public string[] DcAuthSmbSettings { get; init; } = [];
    public static CollectionControl Parse(JsonNode? node)
    {
        static AgentException Invalid() => new("agent_collection_policy_invalid");
        string[] allowed = ["state", "interval_seconds", "batch_size", "rate_limit_per_minute", "spool_max_bytes", "manage_windows_audit", "audit_process_command_line", "manage_domain_root_sacl",
            "dc_audit_groups", "audit_event_channels", "dc_audit_managed_event_channels", "audit_powershell_script_block",
            "audit_powershell_modules", "audit_gpo_children_sacl", "audit_replication_rights_sacl", DcAuditPlan.BackupKeyConsent, DcAuditPlan.TemplateConsent, DcAuditPlan.AdwsConsent,
            WorkstationAuditPlan.GroupsKey, WorkstationAuditPlan.CommandLineKey, .. Sli.Agent.Core.DcAuthSmbSettings.Consents.Keys];
        if (node is not JsonObject body || body.Any(item => !allowed.Contains(item.Key))) throw Invalid();
        long Number(string name, long minimum, long maximum, long fallback)
        {
            if (!body.ContainsKey(name)) return fallback;
            if (!JsonRead.TryInteger(body[name], out var number) || number < minimum || number > maximum) throw Invalid();
            return (long)number;
        }
        bool Flag(string name)
        {
            if (!body.ContainsKey(name)) return false;
            if (body[name] is not JsonValue value || !value.TryGetValue<bool>(out var flag)) throw Invalid();
            return flag;
        }
        var state = body.ContainsKey("state") && JsonRead.TryString(body["state"], out var text) ? text : body.ContainsKey("state") ? "" : "active";
        if (state is not ("active" or "paused" or "drain")) throw Invalid();
        string[]? groups = null;
        if (body.ContainsKey("dc_audit_groups"))
        {
            if (body["dc_audit_groups"] is not JsonArray entries || entries.Count > DcAuditPlan.Groups.Count) throw Invalid();
            groups = entries.Select(entry => JsonRead.TryString(entry, out var key) ? key : throw Invalid()).ToArray();
            if (groups.Any(DcAuditPlan.IsCollectionOnly)) throw Invalid();
            _ = DcAuditPlan.Requirements(groups); // exact identifiers, no duplicate or unknown group
        }
        string[] managed = [];
        if (body.ContainsKey("dc_audit_managed_event_channels"))
        {
            if (body["dc_audit_managed_event_channels"] is not JsonArray list || list.Count > DcAuditPlan.MaxManagedChannels) throw Invalid();
            managed = list.Select(item => JsonRead.TryString(item, out var channel) ? channel : throw Invalid()).ToArray();
            if (managed.Distinct().Count() != managed.Length
                || managed.Any(name => !DcAuditPlan.CanEnableWindowsChannel(name))
                || managed.Except(DcAuditPlan.Channels(groups ?? [])).Any()) throw Invalid();
        }
        if ((Flag("audit_powershell_script_block") || Flag("audit_powershell_modules")) && groups?.Contains("powershell") != true
            || Flag("audit_gpo_children_sacl") && groups?.Any(group => group is "group_policy" or "directory_changes") != true
            || Flag(DcAuditPlan.AdwsConsent) != (groups?.Contains(DcAuditPlan.Adws) == true)
            || Flag(DcAuditPlan.TemplateConsent) && groups?.Contains(DcAuditPlan.CertificateTemplates) != true
            || Flag(DcAuditPlan.BackupKeyConsent) && groups?.Contains(DcAuditPlan.DpapiBackupKey) != true
            || Flag("audit_replication_rights_sacl") && groups?.Contains("directory_changes") != true
            || Flag("audit_event_channels") != (managed.Length > 0))
            throw Invalid();
        var authSmb = Sli.Agent.Core.DcAuthSmbSettings.Consents.Where(item => Flag(item.Key)).ToArray();
        if (authSmb.Any(item => groups?.Contains(item.Value.Group) != true)) throw Invalid();
        var workstationGroups = body.ContainsKey(WorkstationAuditPlan.GroupsKey) ? WorkstationAuditPlan.ReadGroups(body[WorkstationAuditPlan.GroupsKey]) : null;
        bool workstationCommandLine = Flag(WorkstationAuditPlan.CommandLineKey);
        if (workstationCommandLine && workstationGroups?.Contains("processes") != true
            || body.ContainsKey(WorkstationAuditPlan.CommandLineKey) && workstationGroups is null)
            throw Invalid();
        return new(state, (int)Number("interval_seconds", 1, 86400, 60), (int)Number("batch_size", 1, 128, 32),
            (int)Number("rate_limit_per_minute", 1, 10000, 120), Number("spool_max_bytes", 65536, 1073741824, 67108864),
            Flag("manage_windows_audit"), Flag("audit_process_command_line")) {
                ManageDomainRootSacl = Flag("manage_domain_root_sacl"), DcAuditGroups = groups,
                AuditEventChannels = Flag("audit_event_channels"), DcAuditManagedEventChannels = managed,
                AuditPowershellScriptBlock = Flag("audit_powershell_script_block"),
                AuditPowershellModules = Flag("audit_powershell_modules"),
                AuditGpoChildrenSacl = Flag("audit_gpo_children_sacl"),
                AuditCertificateTemplatesSacl = Flag(DcAuditPlan.TemplateConsent),
                AuditDpapiBackupKeySacl = Flag(DcAuditPlan.BackupKeyConsent),
                AuditReplicationRightsSacl = Flag("audit_replication_rights_sacl"), WorkstationAuditGroups = workstationGroups,
                WorkstationAuditCommandLine = workstationCommandLine,
                DcAuthSmbSettings = authSmb.Select(item => item.Value.Setting).ToArray(),
            };
    }
}

public sealed record AgentPolicy(long Revision, CollectionControl Control, JsonArray Assignments, JsonObject? AdDc,
    JsonObject? Workstations, string? RightsProbeRequest)
{
    public const string ModuleReportingSupported = "module_reporting_supported";
    public const string UnsupportedModuleCode = "agent_module_unsupported";
    private const string HeartbeatModuleId = "sli.heartbeat";
    private static readonly string[] SupportedModules =
    [
        HeartbeatModuleId, AdDcModule.ModuleId, FilePacketQueue.HistoryModuleId, WorkstationsModule.ModuleId, SnapshotPolicy.Ad, SnapshotPolicy.Gpo,
        FileAuditPolicy.ModuleId, NpsPolicy.Nps, NpsPolicy.Accounting,
    ];

    public JsonObject? AdDcHistory { get; init; }
    public IReadOnlyList<string> UnsupportedModules { get; init; } = [];
    public IReadOnlyDictionary<string, string> ModuleConfigErrors { get; init; } = new Dictionary<string, string>();
    public IReadOnlyDictionary<string, SnapshotPolicy> Snapshots { get; init; } = new Dictionary<string, SnapshotPolicy>();
    public FileAuditPolicy? FileAudit { get; init; }
    public JsonObject? FileAuditRequest { get; init; }
    public bool FileAuditActivity { get; init; }
    public bool FileAuditRetryPagedApply { get; init; }
    public string? FileAuditRetryVersion { get; init; }
    public bool DcAuditReportV1 { get; init; }
    public bool WorkstationAuditReportV1 { get; init; }
    public bool HostIntegrityReport { get; init; }
    public bool FirewallAudit { get; init; }
    public bool FirewallAuditPlanSupported { get; init; }
    public string[]? FirewallAuditSelection { get; init; }
    public string? FirewallAuditRegistration { get; init; }
    public bool JournalLoss { get; init; }
    public bool SessionReport { get; init; }
    public bool NpsAuditReportV1 { get; init; }
    public bool NpsAuditManage { get; init; }
    public bool NtlmDcLog { get; init; }
    public bool AuthSmbDcLogs { get; init; }
    public bool AuthSmbManagement { get; init; }
    public bool OptionalDcLogs { get; init; }
    public bool DcLdapAuditReportV1 { get; init; }
    public bool WindowsAuditGroupOff { get; init; }
    public bool WindowsAuditV2 { get; init; }
    public string[] RemovedAuditGroups { get; init; } = [];
    public bool DcPatchReportV1 { get; init; }
    public static string AgentVersion { get; } = typeof(AgentPolicy).Assembly.GetName().Version!.ToString(3);
    public IReadOnlyDictionary<string,int> FileAuditMasks { get; init; } = new Dictionary<string,int>();
    public bool FileAuditManage { get; init; }
    public IReadOnlyDictionary<string,int>? FileAuditRebaseMasks { get; init; }
    public IReadOnlyDictionary<string, NpsPolicy> NpsModules { get; init; } = new Dictionary<string, NpsPolicy>();
    public RuntimeHandoff? Handoff { get; init; }

    public static AgentPolicy Parse(JsonObject body, string agentId, EventCatalog catalog)
    {
        if (!JsonRead.TryString(body["agent_id"], out var actual) || actual != agentId) throw new AgentException("agent_module_identity_mismatch");
        if (!JsonRead.TryInteger(body["policy_revision"], out var revision) || revision < 1 || revision > 9007199254740991)
            throw new AgentException("agent_policy_revision_invalid");
        var control = CollectionControl.Parse(body["collection_policy"]);
        bool supportsDcAudit = body["dc_audit_report_v1"] is JsonValue flag && flag.TryGetValue<bool>(out var supported) && supported;
        bool supportsLdapAudit = supportsDcAudit && body["dc_ldap_audit_report_v1"] is JsonValue ldap
            && ldap.TryGetValue<bool>(out var supportsLdap) && supportsLdap;
        bool supportsNpsAudit = body[NpsWindowsAudit.Capability] is JsonValue npsFlag && npsFlag.TryGetValue<bool>(out var npsSupported) && npsSupported;
        bool manageNpsAudit = body[NpsWindowsAudit.Consent] is JsonValue command && command.TryGetValue<bool>(out var manageNps) && manageNps;
        bool optionalLogs = supportsDcAudit && body["dc_optional_logs"] is JsonValue extra && extra.TryGetValue<bool>(out var capable) && capable;
        bool ntlm = optionalLogs && body["dc_ntlm_v1"] is JsonValue v && v.TryGetValue<bool>(out var log) && log;
        bool authSmb = optionalLogs && body[DcAuditPlan.AuthSmbCapability] is JsonValue a && a.TryGetValue<bool>(out var auditLogs) && auditLogs;
        bool firewall = optionalLogs && body[DcFirewallAudit.Capability] is JsonValue firewallFlag
            && firewallFlag.TryGetValue<bool>(out var firewallAudit) && firewallAudit;
        bool firewallPlan = body[FirewallAuditPlan.Capability] is JsonValue planFlag && planFlag.TryGetValue<bool>(out var planSupported) && planSupported;
        string[]? firewallSelection = body.ContainsKey(FirewallAuditPlan.Selection)
            ? firewallPlan ? FirewallAuditPlan.ReadManagementGroups(body[FirewallAuditPlan.Selection]) : throw new AgentException("agent_firewall_audit_invalid")
            : null;
        bool authSmbManagement = authSmb && body[DcAuthSmbSettings.Capability] is JsonValue mgmt && mgmt.TryGetValue<bool>(out var manages) && manages;
        if (!authSmbManagement && (control.DcAuthSmbSettings.Length > 0 || control.DcAuditGroups?.Any(group => DcAuthSmbSettings.OwnsGroup(group)) == true))
            throw new AgentException("agent_collection_policy_invalid");
        bool UnsupportedChannel(string name) => !optionalLogs && DcCursor.Optional(name)
            || !ntlm && name == DcCursor.Ntlm || !authSmb && DcCursor.AuthSmbLog(name) || !firewall && name == DcFirewallAudit.Channel;
        if (control.DcAuditGroups is not null && (!supportsDcAudit || DcAuditPlan.Channels(control.DcAuditGroups).Any(UnsupportedChannel)))
            throw new AgentException("agent_collection_policy_invalid");
        bool supportsWorkstationAudit = body["workstation_audit_report_v1"] is JsonValue wsFlag && wsFlag.TryGetValue<bool>(out var wsSupported) && wsSupported;
        bool sessions = supportsWorkstationAudit && body[WorkstationSessions.Capability] is JsonValue sessionFlag
            && sessionFlag.TryGetValue<bool>(out var enabledSessions) && enabledSessions;
        if (control.WorkstationAuditGroups?.Contains(WorkstationSessions.Group) == true && !sessions)
            throw new AgentException("agent_collection_policy_invalid");
        if (control.WorkstationAuditGroups is not null && !supportsWorkstationAudit)
            throw new AgentException("agent_collection_policy_invalid");
        if (body["assigned_modules"] is not JsonArray modules || modules.Count > 64) throw new AgentException("agent_module_config_invalid");
        JsonObject? dc = null, dcHistoryRaw = null, workstation = null;
        FileAuditPolicy? fileAudit = null;
        var snapshots = new Dictionary<string, SnapshotPolicy>();
        var nps = new Dictionary<string, NpsPolicy>();
        var seen = new HashSet<string>();
        var unsupported = new List<string>();
        foreach (var node in modules)
        {
            if (node is not JsonObject item || !JsonRead.TryString(item["module_id"], out var moduleId)
                || !Envelope.IsModuleId(moduleId) || !seen.Add(moduleId)
                || item["enabled"] is not JsonValue enabled || !enabled.TryGetValue<bool>(out var on)) throw new AgentException("agent_module_config_invalid");
            if (!on) continue;
            if (moduleId == HeartbeatModuleId) continue;
            if (item["config"] is not JsonObject settings) throw new AgentException("agent_module_config_invalid");
            if (!SupportedModules.Contains(moduleId))
            {
                unsupported.Add(moduleId);
                continue;
            }
            var config = (JsonObject)settings.DeepClone();
            if (moduleId == AdDcModule.ModuleId)
            {
                var parsed = AdDcConfig.Parse(config, catalog);
                if (parsed.Channels.Keys.Any(UnsupportedChannel) || !authSmb && parsed.AllowEventIds?.Any(DcAuditPlan.AuthSmbNewIds.Contains) == true)
                    throw new AgentException("agent_ad_dc_config_invalid");
                if (parsed.AllowEventIds?.Contains(5156) == true
                    && (!control.ManageWindowsAudit || control.DcAuditGroups?.Contains(DcAuditPlan.Adws) != true))
                    throw new AgentException("agent_ad_dc_config_invalid");
                if (!firewall && parsed.AllowEventIds?.Any(DcFirewallAudit.EventIds.Contains) == true)
                    throw new AgentException("agent_ad_dc_config_invalid");
                config["batch_size"] = Math.Min(parsed.BatchSize, control.BatchSize);
                dc = config;
            }
            else if (moduleId == FilePacketQueue.HistoryModuleId)
            {
                dcHistoryRaw = config;
            }
            else if (moduleId == WorkstationsModule.ModuleId)
            {
                var parsed = WorkstationPolicy.Parse(config);
                if (!sessions && WorkstationSessions.EventIds.Any(parsed.SessionEnabled))
                    throw new AgentException("agent_collection_policy_invalid");
                if (parsed.UsesFirewallWire && (!firewallPlan || !supportsWorkstationAudit))
                    throw new AgentException("agent_workstations_config_invalid");
                config["batch_size"] = Math.Min(parsed.BatchSize, control.BatchSize);
                workstation = config;
            }
            else if (moduleId is SnapshotPolicy.Ad or SnapshotPolicy.Gpo)
                snapshots[moduleId] = SnapshotPolicy.Parse(moduleId, config);
            else if (moduleId == FileAuditPolicy.ModuleId) fileAudit = FileAuditPolicy.Parse(config);
            else if (moduleId is NpsPolicy.Nps or NpsPolicy.Accounting)
            {
                var parsed = NpsPolicy.Parse(moduleId, config);
                // A tighter collection-wide limit is also valid under the owner's module batch bound.
                parsed.Value["batch_size"] = Math.Min(parsed.BatchSize, control.BatchSize);
                if (parsed.Active) nps[moduleId] = parsed;
            }
            else throw new AgentException(UnsupportedModuleCode);
        }
        if (dc is not null && workstation is not null) throw new AgentException("agent_channel_owner_conflict");
        JsonObject? dcHistory = null;
        var configErrors = new Dictionary<string, string>();
        if (dc is not null && dcHistoryRaw is not null)
        {
            try
            {
                var parsed = AdDcConfig.ParseHistory(dcHistoryRaw, catalog);
                dcHistoryRaw["batch_size"] = Math.Min(Math.Min(parsed.BatchSize, control.BatchSize), AdDcConfig.HistoryMaxBatchSize);
                dcHistory = dcHistoryRaw;
            }
            catch (AgentException exception)
            {
                configErrors[FilePacketQueue.HistoryModuleId] = exception.Code;
            }
        }
        if (firewallPlan && !(supportsDcAudit || supportsWorkstationAudit)
            || firewallSelection is not null && (!Guid.TryParseExact(agentId, "D", out var registration) || registration == Guid.Empty)
            || firewallSelection is { Length: > 0 } && !(dc is not null && firewall || workstation is not null && supportsWorkstationAudit))
            throw new AgentException("agent_firewall_audit_invalid");
        var fileRequest = body["file_audit"] is JsonObject file ? FileAuditPolicy.ParseRequest(file) : null;
        if (body["file_audit"] is not null && fileRequest is null) throw new AgentException("file_audit_request_invalid");
        if (manageNpsAudit && (!supportsNpsAudit || !nps.ContainsKey(NpsPolicy.Nps))) throw new AgentException("agent_collection_policy_invalid");
        string? request = null;
        if (body["rights_probe_request"] is JsonObject probe)
        {
            if (!JsonRead.TryString(probe["request_id"], out request) || !Guid.TryParseExact(request, "D", out _))
                throw new AgentException("agent_rights_probe_invalid");
        }
        return new((long)revision, control, (JsonArray)modules.DeepClone(), dc, workstation, request) {
            DcAuditReportV1 = supportsDcAudit, OptionalDcLogs = optionalLogs, NtlmDcLog = ntlm, AuthSmbDcLogs = authSmb, AuthSmbManagement = authSmbManagement, WorkstationAuditReportV1 = supportsWorkstationAudit,
            JournalLoss = body[JournalBoundary.Capability]?.GetValueKind() == System.Text.Json.JsonValueKind.True,
            SessionReport = sessions,
            FirewallAudit = firewall,
            FirewallAuditPlanSupported = firewallPlan, FirewallAuditSelection = firewallSelection, FirewallAuditRegistration = agentId,
            HostIntegrityReport = body[HostIntegrityAudit.CapabilityKey] is JsonValue integrityFlag && integrityFlag.TryGetValue<bool>(out var integrity) && integrity,
            NpsAuditReportV1 = supportsNpsAudit, NpsAuditManage = manageNpsAudit,
            DcLdapAuditReportV1 = supportsLdapAudit,
            WindowsAuditGroupOff = body[WindowsAuditManager.GroupOffCapability]?.GetValueKind() == System.Text.Json.JsonValueKind.True,
            WindowsAuditV2 = body["windows_audit_v2"]?.GetValueKind() == System.Text.Json.JsonValueKind.True,
            RemovedAuditGroups = body["windows_audit_v2"]?.GetValueKind() == System.Text.Json.JsonValueKind.True
                && body["audit_group_removal"] is JsonArray removed
                ? dc is not null && control.DcAuditGroups is not null
                    ? removed.Select(item => item?.ToString() is string group && DcAuditPlan.Groups.ContainsKey(group)
                        ? group : throw new AgentException("agent_collection_policy_invalid")).ToArray()
                    : control.WorkstationAuditGroups is not null ? WorkstationAuditPlan.ReadGroups(removed) : []
                : [],
            DcPatchReportV1 = supportsDcAudit && body["dc_patch_report_v1"] is JsonValue patch
                && patch.TryGetValue<bool>(out var supportsPatch) && supportsPatch,
            Snapshots = snapshots, FileAudit = fileAudit, FileAuditRequest = fileRequest, AdDcHistory = dcHistory,
            UnsupportedModules = unsupported, ModuleConfigErrors = configErrors,
            FileAuditActivity = body["file_audit_activity"] is JsonValue activity
                && activity.TryGetValue<bool>(out var enabledActivity) && enabledActivity,
            FileAuditRetryPagedApply = body["file_audit_retry_paged_apply"] is JsonValue retryApply
                && retryApply.TryGetValue<bool>(out var retryPagedApply) && retryPagedApply,
            FileAuditRetryVersion = JsonRead.TryString(body["file_audit_retry_version"], out var retryVersion) ? retryVersion : null,
            NpsModules = nps, Handoff = RuntimeHandoff.Parse(body["runtime_handoff"])
        };
    }

    public JsonObject Report(string state, string rightsStatus = "unavailable", bool reportModules = false)
    {
        var body = new JsonObject { ["applied_policy_revision"] = Revision, ["collection_state"] = state, ["runtime_handoff_supported"] = true };
        body["agent_version"]=AgentVersion;
        if (reportModules)
        {
            body["supported_modules"] = new JsonArray(SupportedModules.Select(module => (JsonNode?)JsonValue.Create(module)).ToArray());
            body["module_errors"] = ModuleErrors();
        }
        if (RightsProbeRequest is not null) body["rights_probe"] = new JsonObject { ["request_id"] = RightsProbeRequest, ["status"] = rightsStatus };
        return body;
    }

    public JsonObject ModuleErrors()
    {
        var errors = new JsonObject();
        foreach (var module in UnsupportedModules) errors[module] = UnsupportedModuleCode;
        foreach (var (module, code) in ModuleConfigErrors) errors[module] = code;
        return errors;
    }
}
