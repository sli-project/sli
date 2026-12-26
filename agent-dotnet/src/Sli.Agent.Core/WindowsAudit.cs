using System.Text.Json.Nodes;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

public interface IWindowsAudit
{
    string? ReadbackError => null;
    JsonObject Reconcile(AgentPolicy policy, DateTimeOffset now);
    // A read without any change, for a capture that has no report.
    Guid[]? BackupKeyObjects() => null;
}

public interface IWindowsAuditApi
{
    DomainRootAuditSnapshot? ReadDomainRootAudit() => null;
    string WithDomainRootAudit(string sddl) => throw new AgentException("agent_domain_audit_unavailable");
    void SetDomainRootAudit(string domain, string expected, string sddl) => throw new AgentException("agent_domain_audit_unavailable");
    Dictionary<string, int> Query(IReadOnlyCollection<string> guids);
    void Set(IReadOnlyDictionary<string, int> changes);
    bool? DomainAuditPolicy();
    string Ownership();
    string Ownership(IReadOnlyCollection<string> guids) => Ownership();
    bool IsSystem { get; }
    bool InheritedBackupKeyAudit(string name) => false;
    int? SettingOwnershipError => null;
    Guid[] BackupKeyObjects() => throw new NotSupportedException();
    int? ReadDcSetting(string name) => throw new NotSupportedException();
    DcLdapAudit.RegistryObservation ReadLdapAudit() => new(null, null, null);
    (int Build, int Ubr)? ReadDcPatch() => null;
    string DcSettingIdentity(string name) => name;
    string DcSettingOwnership(string name) => "unknown";
    void SetDcSetting(string name, int? expected, int? value) => throw new NotSupportedException();
    int? CommandLine { get; set; }
    string CommandLineOwnership();
    IReadOnlyDictionary<string, string> PolicyNames(IReadOnlyCollection<string> guids) => new Dictionary<string, string>();
    JsonObject PowershellLogging() => new() { ["channel_enabled"] = null, ["script_block_logging_enabled"] = null };
}

public sealed record AuditRequirement(string Name, string Guid, int Mask, int[]? Detections = null, bool DomainChanges = false);
public sealed record DomainRootAuditSnapshot(string Domain, string Sddl, bool Configured);

/// <summary>Write intent before mutation, retain original values, verify readback and stop on external drift.</summary>
public sealed class WindowsAuditManager(string directory, IDurableFiles files, IWindowsAuditApi api) : IWindowsAudit
{
    // V1 accepts step and HRESULT only on template errors, with a restricted state.
    // The local read-back diagnostic retains every failed directory target.
    public static void PrepareDirectorySettingsForV1(JsonArray settings)
    {
        foreach (var row in settings.OfType<JsonObject>())
        {
            if (!row.ContainsKey("step")) continue;
            if (row["name"]?.ToString() is DcAuditPlan.GpoChildren or DcAuditPlan.ReplicationRights)
            {
                row.Remove("step");
                row.Remove("hresult");
            }
            else if (row["name"]?.ToString() == DcAuditPlan.CertificateTemplates && row["state"]?.ToString() == "unavailable")
                row["state"] = "unknown";
        }
    }

    public static readonly AuditRequirement DomainRootRequirement = new("domain_root_sacl", "domain_root_sacl", 1, DomainChanges: true);
    private static AuditRequirement Spec(string name, string suffix, int mask) => new(name, $"0cce{suffix}-69ae-11d9-bed3-505054503030", mask);
    public static readonly AuditRequirement[] AdditionalDcRequirements = [
        // Directory Service Access is high-volume without the agent's 4662 replication-rights filter.
        Spec("directory_service_access", "923b", 1), // 4662
        Spec("other_account_management", "923a", 3), // 4765, 4766, 4794
        Spec("authentication_policy_change", "9230", 1), // 4706, 4707, 4713, 4716, 4739
        Spec("authorization_policy_change", "9231", 1),
    ];
    public static readonly IReadOnlyDictionary<string, AuditRequirement[]> Families = new Dictionary<string, AuditRequirement[]>
    {
        ["logons"] = [Spec("logon", "9215", 3), Spec("logoff", "9216", 1)],
        ["processes"] = [Spec("process_creation", "922b", 1)],
        ["local_admins"] = [Spec("security_group_management", "9237", 1)],
        ["protection"] = [Spec("security_system_extension", "9211", 1), Spec("other_object_access", "9227", 1), Spec("audit_policy_change", "922f", 1)],
        ["usb"] = [Spec("pnp_activity", "9248", 1)],
        ["domain_controller"] = [
            Spec("kerberos_authentication_service", "9242", 3) with { Detections = [1, 2, 5] },
            Spec("kerberos_service_ticket_operations", "9240", 1) with { Detections = [4] },
            Spec("credential_validation", "923f", 3) with { Detections = [1, 2] },
            Spec("logon", "9215", 3) with { Detections = [1, 2, 3] },
            Spec("user_account_management", "9235", 1) with { Detections = [1], DomainChanges = true },
            Spec("security_group_management", "9237", 1) with { Detections = [6] },
            Spec("computer_account_management", "9236", 1) with { DomainChanges = true },
            Spec("audit_policy_change", "922f", 1) with { Detections = [8] },
            Spec("other_object_access", "9227", 1) with { Detections = [10] },
            Spec("directory_service_changes", "923c", 1) with { DomainChanges = true },
            ..AdditionalDcRequirements,
        ],
    };
    private static readonly string[] KnownGuids = Families.Values.SelectMany(value => value).Select(value => value.Guid)
        .Concat(DcAuditPlan.Requirements(DcAuditPlan.Groups.Keys).Select(item => item.Guid))
        .Concat(new[] {"921d","9224","9244","9223"}.Select(s => $"0cce{s}-69ae-11d9-bed3-505054503030")).Distinct().ToArray();
    private string StatePath => Path.Combine(directory, "state.json");
    private string RootStatePath => Path.Combine(directory, "domain-root-sacl.json");
    // An older MSI rejects unknown subcategories in state.json. Keep the new
    // rollback record separate so older releases can still reconcile their own masks.
    private string SessionStatePath => Path.Combine(directory, "workstation-sessions.json");
    private void Save(JsonObject state)
    {
        if (state["subcategories"]?[WorkstationSessions.Requirement.Guid] is JsonObject saved)
        {
            var legacy = state.DeepClone().AsObject();
            legacy["subcategories"]!.AsObject().Remove(WorkstationSessions.Requirement.Guid);
            files.WriteAtomic(SessionStatePath,CanonicalJson.ToBytes(saved));
            files.WriteAtomic(StatePath,CanonicalJson.ToBytes(legacy));
            return;
        }
        files.WriteAtomic(StatePath,CanonicalJson.ToBytes(state));
        if (files.ReadAll(SessionStatePath) is not null) files.Delete(SessionStatePath);
    }
    private JsonObject? _cached;
    public void RefreshPolicyReadback() => _cached = null;
    private long _revision;
    private bool _ldapSupported, _hostIntegrityReport, _sessionReport, _firewallReport, _firewallPlanReport;
    public const string GroupOffHeader = "X-SLI-Windows-Audit-Group-Off";
    public const string GroupOffCapability = "windows_audit_group_off_v1";
    private bool _patchSupported, _auditV2, _groupOff;
    private string[] _removedGroups = [];
    private string? _firewallRegistration;
    private string[]? _firewallSelection;
    private DateTimeOffset _checkedAt, _verifyUntil;
    private bool _backupKeyConsent;
    private bool _templateConsent;
    private bool _optionalLogs, _ntlm, _authSmb, _authSmbManagement;

    public Guid[]? BackupKeyObjects() => api.BackupKeyObjects();

    public static void SignDcPatchReport(JsonObject body, IPacketSigner signer)
    {
        if (body["windows_audit"] is JsonObject audit && (audit.ContainsKey("dc_patch") || audit.ContainsKey("dc_health")
            || audit.ContainsKey(DcAuditPolicyCommand.Capability)))
            body["signature"] = Convert.ToBase64String(signer.Sign(CanonicalJson.ToBytes(audit)));
    }

    public JsonObject Reconcile(AgentPolicy policy, DateTimeOffset now)
    {
        // Restart, changed assignment and command always force a fresh native read.
        // Brief readback checks also catch the next group-policy refresh after an apply.
        var inventory = new Lazy<Guid[]>(api.BackupKeyObjects);
        var cacheable = policy.AdDc is not null && policy.FileAuditMasks.Count == 0;
        var maxAge = policy.Control.DcAuditGroups is not null || policy.DcLdapAuditReportV1 || policy.AuthSmbDcLogs || policy.HostIntegrityReport
            || policy.SessionReport || policy.FirewallAudit || policy.FirewallAuditPlanSupported || policy.DcPatchReportV1
            ? TimeSpan.FromMinutes(10) : TimeSpan.FromDays(1);
        if (cacheable && _cached is not null && _optionalLogs == policy.OptionalDcLogs && _ntlm == policy.NtlmDcLog && _authSmb == policy.AuthSmbDcLogs && _authSmbManagement == policy.AuthSmbManagement && _revision == policy.Revision && _ldapSupported == policy.DcLdapAuditReportV1 && _hostIntegrityReport == policy.HostIntegrityReport && _sessionReport == policy.SessionReport
            && _auditV2 == policy.WindowsAuditV2 && _groupOff == policy.WindowsAuditGroupOff && _removedGroups.SequenceEqual(policy.RemovedAuditGroups)
            && _patchSupported == policy.DcPatchReportV1
            && _firewallReport == policy.FirewallAudit && _firewallPlanReport == policy.FirewallAuditPlanSupported
            && _backupKeyConsent == policy.Control.AuditDpapiBackupKeySacl
            && _templateConsent == policy.Control.AuditCertificateTemplatesSacl
            && _firewallRegistration == policy.FirewallAuditRegistration
            && (_firewallSelection is null ? policy.FirewallAuditSelection is null
                : policy.FirewallAuditSelection is { } selectedFirewall && _firewallSelection.SequenceEqual(selectedFirewall))
            && now >= _checkedAt && now > _verifyUntil && now - _checkedAt < maxAge)
        {
            var cached = (JsonObject)_cached.DeepClone();
            if (policy.Control.DcAuditGroups?.Contains(DcAuditPlan.DpapiBackupKey) != true) return cached;
            // Keep the expensive audit checks cached, but resolve new keys before each capture.
            var setting = DcBackupKeyAudit.Setting(cached);
            if (setting?[DcBackupKeyAudit.Inventory] is JsonArray)
            {
                try
                {
                    setting[DcBackupKeyAudit.Inventory] = DcBackupKeyAudit.Report(inventory.Value);
                    return cached;
                }
                catch (Exception error) when (error is not OperationCanceledException)
                {
                    // Retry through reconciliation to report the safe step and HRESULT.
                }
            }
        }
        if (_cached is null || _revision != policy.Revision) _verifyUntil = now.AddMinutes(2);
        var report = ReconcileNow(policy, now, inventory);
        _auditV2 = policy.WindowsAuditV2;
        _groupOff = policy.WindowsAuditGroupOff;
        _removedGroups = policy.RemovedAuditGroups;
        _cached = !cacheable || report["windows_audit"]?["management_state"]?.ToString() == "unknown" ? null : (JsonObject)report.DeepClone();
        _revision = policy.Revision; _checkedAt = now;
        _ldapSupported = policy.DcLdapAuditReportV1;
        _patchSupported = policy.DcPatchReportV1;
        _hostIntegrityReport = policy.HostIntegrityReport;
        _sessionReport = policy.SessionReport;
        _firewallReport = policy.FirewallAudit;
        _firewallPlanReport = policy.FirewallAuditPlanSupported;
        _backupKeyConsent = policy.Control.AuditDpapiBackupKeySacl;
        _templateConsent = policy.Control.AuditCertificateTemplatesSacl;
        _firewallRegistration = policy.FirewallAuditRegistration;
        _firewallSelection = policy.FirewallAuditSelection;
        _optionalLogs = policy.OptionalDcLogs; _ntlm = policy.NtlmDcLog; _authSmb = policy.AuthSmbDcLogs; _authSmbManagement = policy.AuthSmbManagement;
        return report;
    }

    private JsonObject ReconcileNow(AgentPolicy policy, DateTimeOffset now, Lazy<Guid[]> inventory)
    {
        var workstationProfile = policy.AdDc is null ? policy.Control.WorkstationAuditGroups : null;
        var scopedAudit = policy.AdDc is not null || workstationProfile is not null;
        var ws = policy.Workstations is null ? null : WorkstationPolicy.Parse(policy.Workstations);
        var required = Families.Where(pair => pair.Key == "domain_controller" ? policy.AdDc is not null : ws?.FamilyEnabled(pair.Key) == true).ToDictionary(pair => pair.Key, pair => pair.Value);
        var profile = policy.AdDc is not null ? policy.Control.DcAuditGroups : null;
        if (profile is not null)
            required["domain_controller"] = DcAuditPlan.Requirements(profile);
        if (ws is not null && WorkstationAuditPlan.Allows(ws, WorkstationAuditPlan.Accounts)
            && required.TryGetValue("local_admins", out var admins))
            required["local_admins"] = [.. admins, WorkstationAuditPlan.AccountRequirement];
        var workstationTargets = workstationProfile?.Where(group => ws is not null && WorkstationAuditPlan.Allows(ws, group)
            && (group != WorkstationSessions.Group || policy.SessionReport)).ToArray() ?? [];
        var unavailable = workstationProfile?.Except(workstationTargets).SelectMany(WorkstationAuditPlan.Requirements).Select(item => item.Guid).ToHashSet();
        var auditTargets = workstationProfile is null ? required.Values.SelectMany(value => value).ToArray()
            : workstationTargets.SelectMany(WorkstationAuditPlan.Requirements).ToArray();
        if (policy.WorkstationAuditReportV1 && policy.SessionReport && ws is not null
            && WorkstationAuditPlan.Allows(ws, WorkstationSessions.Group)
            && required.TryGetValue(WorkstationSessions.Family, out var logons))
            required[WorkstationSessions.Family] = [.. logons, WorkstationSessions.Requirement];
        if (policy.WorkstationAuditReportV1 && policy.HostIntegrityReport && ws is not null
            && required.TryGetValue("protection", out var protection))
            required["protection"] = [.. protection, .. WorkstationAuditPlan.IntegrityObservation(ws)];
        if (policy.HostIntegrityReport && policy.AdDc is not null && required.TryGetValue("domain_controller", out var dc))
            required["domain_controller"] = [.. dc, .. HostIntegrityAudit.ObserveDc(policy.AdDc).Where(row => dc.All(item => item.Guid != row.Guid))];
        AuditRequirement[] firewallObservations = [];
        if (policy.FirewallAudit && policy.AdDc is not null && required.TryGetValue("domain_controller", out var firewall))
        {
            var observed = DcFirewallAudit.Observe(policy.AdDc);
            firewallObservations = observed.Where(row => firewall.All(item => item.Guid != row.Guid)).ToArray();
            // Merge only the reported need. The firewall journal still owns failure independently.
            required["domain_controller"] = policy.WindowsAuditV2
                ? DcAuditPlan.MergeRequirements(firewall.Concat(observed)) : [.. firewall, .. firewallObservations];
        }
        var folderAuditMask = policy.AdDc is null && ws is not null ? WorkstationFolderAudit.RequiredFileSystemAuditMask(ws.FolderAuditTargets) : 0;
        var manageFolderAudit = folderAuditMask > 0 && policy.Control.State == "active";
        var manageAudit = policy.Control.ManageWindowsAudit || workstationTargets.Length > 0;
        var controlled = workstationProfile is not null ? workstationTargets.Length > 0 : manageAudit;
        var needed = auditTargets.GroupBy(value => value.Guid).ToDictionary(group => group.Key, group => group.Aggregate(0, (mask, item) => mask | item.Mask));
        foreach (var pair in policy.FileAuditMasks) needed[pair.Key] = needed.GetValueOrDefault(pair.Key) | pair.Value;
        if (manageFolderAudit)
            needed[WorkstationFolderAudit.FileSystemAuditGuid] = needed.GetValueOrDefault(WorkstationFolderAudit.FileSystemAuditGuid) | folderAuditMask;
        var readGuids = required.Values.SelectMany(value => value).Select(item => item.Guid).Union(needed.Keys).ToArray();
        var actual = new Dictionary<string, int>();
        var ownership = "unknown";
        var management = "unknown";
        int? command = null;
        var commandKnown = false;
        var saved = new JsonObject();
        IReadOnlyDictionary<string, string> policyNames = new Dictionary<string, string>();
        var policyGuids = new HashSet<string>();
        var ignoredWrites = new HashSet<string>();
        try
        {
            var raw = files.ReadAll(StatePath);
            var state = raw is null ? new JsonObject { ["subcategories"] = new JsonObject(), ["command_line"] = null } : JsonNode.Parse(raw)!.AsObject();
            if (raw?.Length > 16384 || !JsonRead.HasExactly(state, "subcategories", "command_line") || state["subcategories"] is not JsonObject subcategories
                || subcategories.Any(item => !KnownGuids.Contains(item.Key))) throw new AgentException("agent_audit_state_invalid");
            if (files.ReadAll(SessionStatePath) is { } session)
            {
                if (session.Length > 1024 || JsonNode.Parse(session) is not JsonObject savedSession)
                    throw new AgentException("agent_audit_state_invalid");
                subcategories[WorkstationSessions.Requirement.Guid] = savedSession;
            }
            foreach (var item in subcategories) ValidateSaved(item.Value, command: false);
            if (state["command_line"] is not null) ValidateSaved(state["command_line"], command: true);
            saved = subcategories;
            var inspectGuids = readGuids.Union(saved.Select(item => item.Key)).ToArray();
            actual = api.Query(inspectGuids);
            if (!policy.FileAuditManage)
            {
                // Observation preserves existing file bits, but cannot enable a missing file-only bit.
                foreach (var (guid, mask) in policy.FileAuditMasks)
                {
                    var own = auditTargets.Where(item => item.Guid == guid).Aggregate(0, (bits, item) => bits | item.Mask);
                    if (guid == WorkstationFolderAudit.FileSystemAuditGuid && manageFolderAudit) own |= folderAuditMask;
                    needed[guid] = own | (actual[guid] & mask);
                }
            }
            ownership = scopedAudit ? api.Ownership(inspectGuids) : api.Ownership();
            if (scopedAudit || policy.WorkstationAuditReportV1 && ws is not null) policyNames = api.PolicyNames(inspectGuids);
            if (scopedAudit) policyGuids.UnionWith(policyNames.Keys);
            // A domain refresh resets even GUIDs omitted from every audit.csv.
            var domain = api.DomainAuditPolicy();
            bool freezeMasks = domain != false;
            if (freezeMasks) ownership = domain == true ? "managed_by_gpo" : "unknown";
            command = api.CommandLine;
            commandKnown = true;
            var wantCommand = workstationProfile is not null && policy.AdDc is null
                ? policy.Control.WorkstationAuditCommandLine && workstationTargets.Contains("processes")
                : policy.Control.ManageWindowsAudit && policy.Control.AuditProcessCommandLine
                    && (required.ContainsKey("processes") || profile?.Contains("processes") == true);
            var commandOwner = wantCommand || state["command_line"] is not null ? api.CommandLineOwnership() : "ok";
            if (!freezeMasks && !scopedAudit && commandOwner != "ok") ownership = commandOwner;
            management = controlled ? "blocked" : "disabled";
            bool canManage = api.IsSystem && !(workstationProfile is not null && ws is not null && policy.Control.State != "active");
            var hadPrevious = saved.Count > 0 || state["command_line"] is not null;
            var conflict = false;
            if (canManage && ownership == "ok")
            {
                // The file manager has checked the folder and the original masks. Re-read
                // under the normal ownership guards and never release a DC group's settings.
                var release = new HashSet<string>();
                if (policy.FileAuditRebaseMasks is { } baseline)
                {
                    if (baseline.Any(pair => !policy.FileAuditMasks.ContainsKey(pair.Key)
                        || !actual.TryGetValue(pair.Key, out var current) || current != pair.Value))
                        throw new AgentException("file_audit_policy_changed");
                    foreach (var guid in baseline.Keys)
                        if (!auditTargets.Any(target => target.Guid == guid)) release.Add(guid);
                }
                var removed = (profile is not null ? DcAuditPlan.Requirements(policy.RemovedAuditGroups)
                    : policy.RemovedAuditGroups.SelectMany(WorkstationAuditPlan.Requirements)).Select(item => item.Guid).ToHashSet();
                var changes = new Dictionary<string, int>();
                var restoring = new List<string>();
                foreach (var pair in saved)
                {
                    if (release.Contains(pair.Key)) continue;
                    // A targeted apply cannot revoke settings that SLI manages for another group.
                    // Switching management off still restores the recorded original masks.
                    if (!removed.Contains(pair.Key) && profile is not null && policy.Control.ManageWindowsAudit && !needed.ContainsKey(pair.Key)
                        && pair.Key != DcFirewallAudit.RejectedConnections.Guid) continue;
                    if (!removed.Contains(pair.Key) && workstationTargets.Length > 0 && !needed.ContainsKey(pair.Key) && unavailable?.Contains(pair.Key) != true
                        && pair.Key != WorkstationFolderAudit.FileSystemAuditGuid) continue;
                    if (pair.Key == WorkstationFolderAudit.FileSystemAuditGuid && folderAuditMask > 0 && policy.Control.State != "active") continue;
                    var spec = pair.Value!.AsObject();
                    var previous = spec["previous"]!.GetValue<int>();
                    var applied = spec["applied"]!.GetValue<int>();
                    // ADWS owns success only. Preserve the current failure bit, including
                    // changes made independently by the firewall audit plan.
                    if (pair.Key == DcFirewallAudit.RejectedConnections.Guid)
                    {
                        int failures = actual[pair.Key] & 2;
                        previous = (previous & 1) | failures;
                        applied = (applied & 1) | failures;
                        spec["previous"] = previous;
                        spec["applied"] = applied;
                    }
                    var phase = spec["phase"]!.GetValue<string>();
                    var target = previous | (manageAudit || pair.Key == WorkstationFolderAudit.FileSystemAuditGuid && manageFolderAudit
                        ? needed.GetValueOrDefault(pair.Key) : policy.FileAuditMasks.GetValueOrDefault(pair.Key) & actual[pair.Key]);
                    var current = actual[pair.Key];
                    if (policyGuids.Contains(pair.Key)) { conflict = true; continue; }
                    if (phase == "conflict" || phase == "confirmed" && current != applied || current != previous && current != applied && !(phase == "restoring" && current == target))
                    {
                        spec["phase"] = "conflict";
                        conflict = true;
                        continue;
                    }
                    if (target != applied)
                    {
                        spec["phase"] = "restoring";
                        if (current != target) changes[pair.Key] = target;
                        if (target == previous) restoring.Add(pair.Key);
                        else if (phase == "restoring" && current == target)
                        {
                            // Set completed before the restart. Confirm the observed partial restore atomically.
                            spec["applied"] = target;
                            spec["phase"] = "confirmed";
                        }
                    }
                }
                if (conflict && !scopedAudit) { Save(state); ownership = "managed_by_gpo"; management = "blocked"; }
                else
                {
                    foreach (var guid in release) saved.Remove(guid);
                    if (manageAudit || manageFolderAudit)
                        foreach (var pair in needed)
                        {
                            if (!manageAudit && pair.Key != WorkstationFolderAudit.FileSystemAuditGuid) continue;
                            if (policyGuids.Contains(pair.Key) || saved[pair.Key]?["phase"]?.ToString() == "conflict") continue;
                            if (policy.FileAuditMasks.ContainsKey(pair.Key) && !policy.FileAuditManage && !auditTargets.Any(v => v.Guid == pair.Key)
                                && !(pair.Key == WorkstationFolderAudit.FileSystemAuditGuid && manageFolderAudit)) continue;
                            if (saved[pair.Key]?["phase"]?.GetValue<string>() == "restoring") continue;
                            var previous = saved[pair.Key]?["previous"]?.GetValue<int>() ?? actual[pair.Key];
                            var target = previous | pair.Value;
                            if (target != actual[pair.Key])
                            {
                                saved[pair.Key] = new JsonObject { ["previous"] = previous, ["applied"] = target, ["phase"] = "pending" };
                                changes[pair.Key] = target;
                            }
                        }
                    Save(state);
                    if (changes.Count > 0)
                    {
                        api.Set(changes);
                        actual = api.Query(inspectGuids);
                        if (changes.Any(pair => actual[pair.Key] != pair.Value))
                        {
                            foreach (var pair in changes)
                            {
                                bool confirmed = scopedAudit && actual[pair.Key] == pair.Value;
                                var entry = saved[pair.Key]!;
                                if (scopedAudit && !confirmed && entry["phase"]?.ToString() == "pending"
                                    && actual[pair.Key] == entry["previous"]!.GetValue<int>())
                                {
                                    ignoredWrites.Add(pair.Key);
                                    continue;
                                }
                                if (!confirmed && entry["phase"]?.ToString() == "restoring"
                                    && actual[pair.Key] == entry["applied"]!.GetValue<int>()) continue;
                                if (confirmed && restoring.Contains(pair.Key)) { saved.Remove(pair.Key); continue; }
                                entry["phase"] = confirmed ? "confirmed" : "conflict";
                                if (confirmed)
                                {
                                    saved[pair.Key]!["applied"] = pair.Value;
                                    saved[pair.Key]!["enabled_at"] = Iso8601.Format(now);
                                }
                            }
                            Save(state);
                            if (!scopedAudit) ownership = "managed_by_gpo";
                            throw new AgentException("agent_audit_readback_failed");
                        }
                        foreach (var pair in changes)
                        {
                            saved[pair.Key]!["applied"] = pair.Value;
                            if (policy.AdDc is not null && required["domain_controller"].Any(s => s.Guid == pair.Key)) saved[pair.Key]!["enabled_at"] = Iso8601.Format(now);
                        }
                    }
                    foreach (var guid in restoring) saved.Remove(guid);
                    foreach (var pair in saved.Where(p => !policyGuids.Contains(p.Key) && p.Value?["phase"]?.ToString() != "conflict"))
                        if ((profile is null || !policy.Control.ManageWindowsAudit || needed.ContainsKey(pair.Key))
                            && (workstationTargets.Length == 0 || needed.ContainsKey(pair.Key)))
                            pair.Value!["phase"] = "confirmed";
                    Save(state);
                }
            }
            if (canManage && (ownership == "ok" || freezeMasks))
            {
                var savedCommand = state["command_line"] as JsonObject;
                if (commandOwner != "ok") management = "blocked";
                else if (savedCommand is not null && (savedCommand["phase"]!.GetValue<string>() == "conflict"
                    || savedCommand["phase"]!.GetValue<string>() == "confirmed" && command != savedCommand["applied"]!.GetValue<int>()
                    || command != savedCommand["previous"]?.GetValue<int>() && command != savedCommand["applied"]!.GetValue<int>()))
                {
                    savedCommand["phase"] = "conflict";
                    Save(state);
                    if (!scopedAudit) ownership = "managed_by_gpo";
                    management = "blocked";
                }
                else
                {
                    if (wantCommand && command != 1)
                    {
                        state["command_line"] = new JsonObject { ["previous"] = command, ["applied"] = 1, ["phase"] = "pending" };
                        Save(state);
                        api.CommandLine = 1;
                        command = api.CommandLine;
                        state["command_line"]!["phase"] = command == 1 ? "confirmed" : "conflict";
                        Save(state);
                        if (command != 1) throw new AgentException("agent_audit_readback_failed");
                    }
                    else if (!wantCommand && savedCommand is not null)
                    {
                        savedCommand["phase"] = "restoring";
                        Save(state);
                        api.CommandLine = savedCommand["previous"]?.GetValue<int>();
                        command = api.CommandLine;
                        if (command != savedCommand["previous"]?.GetValue<int>())
                        {
                            if (command != savedCommand["applied"]!.GetValue<int>())
                            {
                                savedCommand["phase"] = "conflict";
                                Save(state);
                            }
                            throw new AgentException("agent_audit_readback_failed");
                        }
                        state["command_line"] = null;
                        Save(state);
                    }
                    bool blocked = conflict || freezeMasks && (saved.Count > 0 && !controlled
                        || needed.Any(pair => (actual[pair.Key] & pair.Value) != pair.Value)) || (workstationProfile is not null
                        ? policyGuids.Any(needed.ContainsKey)
                        : !policy.WindowsAuditV2
                            ? policyGuids.Any(guid => firewallObservations.All(item => item.Guid != guid))
                            : auditTargets.Any(item => policyGuids.Contains(item.Guid)
                                && (actual[item.Guid] & item.Mask) != item.Mask));
                    management = blocked ? "blocked" : controlled ? "applied" : hadPrevious ? "restored" : "disabled";
                }
            }
            else if (saved.Count > 0 || state["command_line"] is not null) management = "blocked";
        }
        catch (Exception exception) when (exception is not OperationCanceledException) { management = ignoredWrites.Count > 0 || ownership == "managed_by_gpo" || saved.Any(p => p.Value?["phase"]?.ToString() == "conflict") ? "blocked" : "unknown"; }
        var rootAudit = policy.AdDc is not null || files.ReadAll(RootStatePath) is not null ? ReconcileDomainRoot(policy, now) : null;
        var families = new JsonObject();
        foreach (var family in required)
        {
            var rows = new JsonArray();
            var missing = false;
            var unknown = false;
            foreach (var spec in family.Value)
            {
                var known = actual.TryGetValue(spec.Guid, out var mask);
                unknown |= !known;
                missing |= known && (mask & spec.Mask) != spec.Mask;
                var row = new JsonObject { ["subcategory"] = spec.Name, ["guid"] = spec.Guid, ["success"] = (spec.Mask & 1) != 0,
                    ["failure"] = (spec.Mask & 2) != 0, ["actual_success"] = known ? (mask & 1) != 0 : null, ["actual_failure"] = known ? (mask & 2) != 0 : null };
                if (family.Key == "domain_controller")
                {
                    if (management == "applied" && spec.Guid == DcFirewallAudit.RejectedConnections.Guid
                        && (mask & spec.Mask) != spec.Mask) management = "blocked";
                    bool unmet = known && (mask & spec.Mask) != spec.Mask;
                    row["state"] = policyGuids.Contains(spec.Guid) || ownership == "managed_by_gpo" && unmet
                        ? "managed_by_gpo" : !known || ownership == "unknown" ? "unknown" : unmet ? "missing" : "ok";
                    if (policy.WindowsAuditGroupOff && policy.WindowsAuditV2 && ignoredWrites.Contains(spec.Guid) && row["state"]!.ToString() == "missing")
                        row["write_failure"] = new JsonObject { ["reason"] = "write", ["observed_at"] = Iso8601.Format(now) };
                    row["detections"] = new JsonArray((spec.Detections ?? []).Select(n => (JsonNode?)JsonValue.Create(n)).ToArray());
                    row["domain_changes"] = spec.DomainChanges;
                    row["enabled_at"] = row["state"]!.ToString() == "ok" ? saved[spec.Guid]?["enabled_at"]?.DeepClone() : null;
                    row["policy_name"] = policyNames.GetValueOrDefault(spec.Guid);
                }
                rows.Add(row);
            }
            if (family.Key == "domain_controller" && (profile is null || policy.Control.ManageDomainRootSacl))
            {
                var root = rootAudit!;
                rows.Add(root);
                unknown |= root["actual_success"] is null;
                missing |= root["actual_success"]?.GetValue<bool>() == false;
                if (management == "applied" && root["state"]!.ToString() != "ok") management = "blocked";
            }
            string[] channels = family.Key == "protection" ? [WorkstationPolicy.Channels[1], WorkstationPolicy.Channels[2], WorkstationPolicy.Channels[3]]
                : family.Key == "usb" ? [WorkstationPolicy.Channels[4], WorkstationPolicy.Channels[5]] : [];
            string familyState = unknown ? "unknown" : missing ? "missing" : "ok";
            if (family.Key == "domain_controller")
            {
                if (rows.Any(r => r?["state"]?.ToString() == "managed_by_gpo")) familyState = "managed_by_gpo";
                else if (rows.Any(r => r?["state"]?.ToString() == "unknown")) familyState = "unknown";
            }
            else if (ownership != "ok" && rows.Count != 0) familyState = ownership;
            families[family.Key] = new JsonObject { ["state"] = familyState,
                ["required"] = rows, ["non_security_channels"] = new JsonArray(channels.Select(s => (JsonNode?)JsonValue.Create(s)).ToArray()) };
        }
        var report = new JsonObject { ["policy_revision"] = policy.Revision, ["management_state"] = management,
            ["command_line_enabled"] = commandKnown ? command == 1 : null, ["families"] = families };
        if (policy.FirewallAuditPlanSupported)
        {
            report["checked_at"] = Iso8601.Format(now);
            report[FirewallAuditPlan.Observation] = new FirewallAuditManager(directory, files, api).Reconcile(policy);
        }
        var settings = new DcAuditSettings(directory, files, api, inventory, policy.WindowsAuditV2 ? now : null,
            policy.WindowsAuditV2 && policy.WindowsAuditGroupOff).Reconcile(policy.AdDc is null ? null : policy.Control,
            policy.OptionalDcLogs, policy.NtlmDcLog, policy.AuthSmbDcLogs, policy.AuthSmbManagement, policy.FirewallAudit);
        if (settings.Blocked && management != "unknown") report["management_state"] = "blocked";
        if (policy.AdDc is not null)
        {
            report["checked_at"] = Iso8601.Format(now);
            report["dc_audit_support"] = "v1";
            if (profile is not null)
                report["dc_audit_groups"] = new JsonArray(profile.Select(s => (JsonNode?)JsonValue.Create(s)).ToArray());
            if (!policy.WindowsAuditV2) PrepareDirectorySettingsForV1(settings.Rows);
            report["dc_settings"] = settings.Rows;
            if (policy.DcPatchReportV1 && api.ReadDcPatch() is { } patch)
                report["dc_patch"] = new JsonObject { ["build"] = patch.Build, ["ubr"] = patch.Ubr };
            if (policy.DcLdapAuditReportV1)
            {
                var ldap = api.ReadLdapAudit();
                report[DcLdapAudit.ReportKey] = new JsonObject
                {
                    ["interface_events"] = ldap.InterfaceEvents,
                    ["signing"] = ldap.Signing,
                    ["channel_binding"] = ldap.ChannelBinding,
                };
            }
        }
        if (ws is not null && policy.WorkstationAuditReportV1)
        {
            report["checked_at"] = Iso8601.Format(now);
            report[WorkstationAuditPlan.ReportKey] = "v1";
            var workstationGuids = required.Where(item => item.Key != "domain_controller")
                .SelectMany(item => item.Value).Select(item => item.Guid).ToHashSet();
            report["workstation_audit_gpos"] = new JsonObject(policyNames.Where(item => workstationGuids.Contains(item.Key))
                .Select(item => KeyValuePair.Create(item.Key, (JsonNode?)JsonValue.Create(item.Value))));
            if (report["management_state"]?.ToString() == "applied" && workstationProfile is not null
                && workstationTargets.SelectMany(WorkstationAuditPlan.Requirements)
                    .Any(spec => (actual.GetValueOrDefault(spec.Guid) & spec.Mask) != spec.Mask))
                report["management_state"] = "blocked";
        }
        if (policy.WindowsAuditV2 && (report.ContainsKey("dc_audit_support") || report.ContainsKey(WorkstationAuditPlan.ReportKey)))
        {
            report["windows_audit_v2"] = true;
            if (policy.WindowsAuditGroupOff) report[GroupOffCapability] = true;
        }
        if (required.ContainsKey("protection"))
        {
            report["powershell_logging"] = new JsonObject { ["channel_enabled"] = null, ["script_block_logging_enabled"] = null };
            try { report["powershell_logging"] = api.PowershellLogging(); }
            catch (Exception exception) when (exception is not OperationCanceledException) { }
        }
        return new JsonObject { ["windows_audit"] = report };
    }

    private JsonObject ReconcileDomainRoot(AgentPolicy policy, DateTimeOffset now)
    {
        var row = new JsonObject { ["subcategory"] = DomainRootRequirement.Name, ["guid"] = DomainRootRequirement.Guid,
            ["success"] = true, ["failure"] = false, ["actual_success"] = null, ["actual_failure"] = null,
            ["state"] = "unknown", ["detections"] = new JsonArray(), ["domain_changes"] = true, ["enabled_at"] = null, ["policy_name"] = null };
        var path = RootStatePath;
        void Persist(JsonObject value) => files.WriteAtomic(path, CanonicalJson.ToBytes(value));
        try
        {
            var current = api.ReadDomainRootAudit();
            if (current is null) return row;
            var raw = files.ReadAll(path);
            JsonObject? state = raw is null ? null : JsonNode.Parse(raw)!.AsObject();
            if (state is not null && (raw!.Length > 1024 * 1024
                || !JsonRead.HasExactly(state, "domain", "previous", "applied", "phase", "enabled_at")
                || new[] { "domain", "previous", "applied" }.Any(k => !JsonRead.TryString(state[k], out var text) || text.Length > 262144)
                || state["phase"]?.ToString() is not ("pending" or "confirmed" or "restoring" or "restored" or "conflict")
                || state["enabled_at"] is not null && !Iso8601.TryParseUtc(state["enabled_at"]?.ToString(), out _)))
                throw new AgentException("agent_audit_state_invalid");
            bool enable = policy.AdDc is not null && policy.Control.ManageWindowsAudit && policy.Control.ManageDomainRootSacl;
            if (state is not null)
            {
                var phase = state["phase"]!.ToString();
                var previous = state["previous"]!.ToString();
                var applied = state["applied"]!.ToString();
                // Never replace changes made by another administrator, even after a restart.
                if (current.Domain != state["domain"]!.ToString() || phase == "conflict"
                    || phase == "confirmed" && current.Sddl != applied
                    || phase == "restored" && current.Sddl != previous
                    || current.Sddl != previous && current.Sddl != applied)
                {
                    state["phase"] = "conflict";
                    Persist(state);
                }
                else if (api.IsSystem && (!enable || phase == "restoring") && phase != "restored")
                {
                    state["phase"] = "restoring"; Persist(state);
                    if (current.Sddl != previous) api.SetDomainRootAudit(current.Domain, current.Sddl, previous);
                    current = api.ReadDomainRootAudit() ?? throw new AgentException("agent_audit_readback_failed");
                    if (current.Domain != state["domain"]!.ToString() || current.Sddl != previous) throw new AgentException("agent_audit_readback_failed");
                    state["phase"] = "restored"; state["enabled_at"] = null; Persist(state);
                }
                else if (api.IsSystem && enable && phase == "pending")
                {
                    if (current.Sddl != applied) api.SetDomainRootAudit(current.Domain, current.Sddl, applied);
                    current = api.ReadDomainRootAudit() ?? throw new AgentException("agent_audit_readback_failed");
                    if (current.Sddl != applied || current.Domain != state["domain"]!.ToString() || !current.Configured) throw new AgentException("agent_audit_readback_failed");
                    state["phase"] = "confirmed"; state["enabled_at"] = Iso8601.Format(now); Persist(state);
                }
            }
            if (api.IsSystem && enable && !current.Configured && (state is null || state["phase"]!.ToString() == "restored"))
            {
                var applied = api.WithDomainRootAudit(current.Sddl);
                state = new JsonObject { ["domain"] = current.Domain, ["previous"] = current.Sddl, ["applied"] = applied,
                    ["phase"] = "pending", ["enabled_at"] = null };
                Persist(state);
                api.SetDomainRootAudit(current.Domain, current.Sddl, applied);
                current = api.ReadDomainRootAudit() ?? throw new AgentException("agent_audit_readback_failed");
                if (current.Domain != state["domain"]!.ToString() || current.Sddl != applied || !current.Configured) throw new AgentException("agent_audit_readback_failed");
                state["phase"] = "confirmed"; state["enabled_at"] = Iso8601.Format(now); Persist(state);
            }
            row["actual_success"] = current.Configured; row["actual_failure"] = false;
            row["state"] = current.Configured ? "ok" : state?["phase"]?.ToString() == "restored" ? "restored" : "missing";
            if (current.Configured && state?["phase"]?.ToString() == "confirmed") row["enabled_at"] = state["enabled_at"]?.DeepClone();
        }
        catch (Exception exception) when (exception is not OperationCanceledException) { }
        return row;
    }

    private static void ValidateSaved(JsonNode? node, bool command)
    {
        if (node is not JsonObject value || !JsonRead.HasExactly(value, value.ContainsKey("enabled_at") ? ["previous", "applied", "phase", "enabled_at"] : ["previous", "applied", "phase"])
            || value.ContainsKey("enabled_at") && (!JsonRead.TryString(value["enabled_at"], out var stamp) || !DateTimeOffset.TryParse(stamp, out _))
            || !JsonRead.TryString(value["phase"], out var phase) || phase is not ("pending" or "confirmed" or "restoring" or "conflict")) throw new AgentException("agent_audit_state_invalid");
        foreach (var key in new[] { "previous", "applied" })
            if (!(command && key == "previous" && value[key] is null) && (!JsonRead.TryInteger(value[key], out var mask) || mask < 0 || mask > (command ? 1 : 3)))
                throw new AgentException("agent_audit_state_invalid");
    }
}
