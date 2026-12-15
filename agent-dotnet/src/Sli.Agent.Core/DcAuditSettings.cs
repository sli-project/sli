using System.Text.Json.Nodes;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

// Separate from the legacy audit backup. Missing DWORD and explicit zero must
// remain distinct on restoration. Channels have a boolean native value.
internal sealed class DcAuditSettings(string directory, IDurableFiles files, IWindowsAuditApi api)
{
    private readonly string _path = Path.Combine(directory, "dc-settings.json");

    private static bool Writable(string name) =>
        DcAuditPlan.IsBackupKeyObject(name) || DcAuditPlan.CanEnableWindowsChannel(name) || DcAuthSmbSettings.CanManage(name) || name is DcAuditPlan.ScriptBlock
            or DcAuditPlan.CertificateTemplates or DcAuditPlan.GpoChildren or DcAuditPlan.ReplicationRights or DcAuditPlan.ModuleLogging;

    // Bits describe individual, exact audit entries. An explicit disabled
    // module-logging DWORD (bit 3) differs from an absent value.
    private static int Target(string name) => name switch
    {
        DcAuditPlan.GpoChildren => 3,
        DcAuditPlan.ReplicationRights or DcAuditPlan.ModuleLogging => 7,
        _ => 1
    };

    private static bool Valid(string name, int? value) =>
        value is null ? name == DcAuditPlan.ScriptBlock :
        value >= 0 && (value <= Target(name) || name == DcAuditPlan.ModuleLogging && value is >= 8 and <= 11);

    private JsonObject Load()
    {
        var raw = files.ReadAll(_path);
        if (raw is null) return new JsonObject();
        if (raw.Length > MaxStateBytes || JsonNode.Parse(raw) is not JsonObject state) throw new InvalidDataException();
        foreach (var (name, entry) in state)
        {
            if (!Writable(name) || entry is not JsonObject saved || !JsonRead.HasExactly(saved, "previous", "phase", "scope")
                || !JsonRead.TryString(saved["scope"], out var scope) || scope.Length is < 1 or > 128
                || saved["phase"]?.ToString() is not ("pending" or "confirmed" or "restoring" or "conflict")
                || !Valid(name, saved["previous"]?.GetValue<int>()) || saved["previous"]?.GetValue<int>() == Target(name))
                throw new InvalidDataException();
        }
        return state;
    }

    // One durable ownership record per secret. Refuse a write before it can
    // outgrow the restart reader, even with an unexpectedly large directory.
    private const int MaxStateBytes = 65536;
    private void Save(JsonObject state)
    {
        var bytes = CanonicalJson.ToBytes(state);
        if (bytes.Length > MaxStateBytes) throw new InvalidDataException();
        files.WriteAtomic(_path, bytes);
    }

    // A revoked DC role can only restore this agent's saved changes. Do not
    // inspect other channels or directory settings on a non-DC assignment.
    internal (JsonArray Rows, bool Blocked) Reconcile(CollectionControl? control, bool optionalLogs = false, bool ntlm = false,
        bool authSmb = false, bool authSmbManagement = false, bool firewall = false)
    {
        var rows = new JsonArray();
        var channels = DcAuditPlan.Channels(control?.DcAuditGroups ?? []);
        JsonObject? state;
        try { state = Load(); }
        catch (Exception error) when (error is not OperationCanceledException) { state = null; }
        var blocked = state is null;
        foreach (string name in DcAuditPlan.NtlmSettingNames.Concat(DcAuditPlan.AuthSmbSettingNames).Concat(DcAuthSmbSettings.ReportNames).Append(DcFirewallAudit.Channel))
        {
            bool inspect = control is not null && (optionalLogs || !DcCursor.Optional(name)) && (name != DcCursor.Ntlm || ntlm)
                && (!DcCursor.AuthSmbLog(name) || authSmb) && (authSmbManagement || !DcAuthSmbSettings.ReportNames.Contains(name))
                && (name != DcFirewallAudit.Channel || firewall);
            if (!inspect && state?.ContainsKey(name) != true) continue;
            bool selected = inspect && control is { ManageWindowsAudit: true, DcAuditGroups: not null }
                && (name switch {
                    _ when DcAuthSmbSettings.CanManage(name) => authSmbManagement && DcAuthSmbSettings.Selected(control, name),
                    DcAuditPlan.ScriptBlock => control.AuditPowershellScriptBlock && control.DcAuditGroups.Contains("powershell"),
                    DcAuditPlan.ModuleLogging => control.AuditPowershellModules && control.DcAuditGroups.Contains("powershell"),
                    DcAuditPlan.GpoChildren => control.AuditGpoChildrenSacl && control.DcAuditGroups.Any(group => group is "group_policy" or "directory_changes"),
                    DcAuditPlan.ReplicationRights => control.AuditReplicationRightsSacl && control.DcAuditGroups.Contains("directory_changes"),
                    _ => control.AuditEventChannels && control.DcAuditManagedEventChannels.Contains(name) && channels.Contains(name)
                });
            bool managed = selected || state?.ContainsKey(name) == true;
            bool? enabled = null;
            string status;
            try
            {
                int? value = api.ReadDcSetting(name);
                if (!Valid(name, value))
                    throw new InvalidDataException();
                enabled = value == Target(name);
                status = enabled == true ? "ok" : "missing";
                if (authSmbManagement && DcAuthSmbSettings.CanManage(name) && !managed)
                {
                    string owner = api.IsSystem ? api.DcSettingOwnership(name) : "access_denied";
                    if (owner != "ok") status = owner is "managed_by_gpo" or "unavailable" or "access_denied" ? owner : "unknown";
                }
                if (name == DcFirewallAudit.Channel && !enabled.GetValueOrDefault() && api.IsSystem
                    && api.DcSettingOwnership(name) == "managed_by_gpo") status = "managed_by_gpo";
                if (Writable(name) && state is null) status = "unknown";
                else if (Writable(name) && managed)
                {
                    status = Apply(state!, name, selected, value, out enabled);
                }
            }
            catch (UnauthorizedAccessException) { status = "access_denied"; }
            catch (NotSupportedException) { status = "unavailable"; }
            catch (Exception error) when (error is not OperationCanceledException) { status = "unknown"; }
            if (managed && status is not ("ok" or "restored")) blocked = true;
            if (inspect)
                rows.Add(new JsonObject { ["name"] = name, ["state"] = status, ["enabled"] = enabled });
        }
        bool inspectKeys = control?.DcAuditGroups?.Contains(DcAuditPlan.DpapiBackupKey) == true;
        bool enableKeys = inspectKeys && control is { ManageWindowsAudit: true, AuditDpapiBackupKeySacl: true };
        bool ownsKeys = state?.Any(entry => DcAuditPlan.IsBackupKeyObject(entry.Key)) == true;
        var diagnostics = api as IBackupKeyAuditDiagnostics;
        diagnostics?.RecordBackupKeyError(null);
        if (inspectKeys || ownsKeys)
        {
            string status;
            bool? enabled = null;
            string step = "journal";
            try
            {
                if (state is null) throw new InvalidDataException();
                step = "search";
                var keys = api.BackupKeyObjects().Select(id => $"{DcAuditPlan.DpapiBackupKey}/{id:D}").ToHashSet();
                // Never apply a saved removal to a replacement with the same CN.
                bool missing = state.Any(entry => DcAuditPlan.IsBackupKeyObject(entry.Key) && !keys.Contains(entry.Key));
                status = missing ? "conflict" : keys.Count == 0 ? "unavailable" : "ok";
                if (keys.Count == 0) diagnostics?.RecordBackupKeyError("DPAPI backup key not found.");
                bool all = keys.Count > 0;
                foreach (var key in keys)
                {
                    bool owned = state.ContainsKey(key);
                    if (!inspectKeys && !owned) continue;
                    step = "SACL read";
                    int? current = api.ReadDcSetting(key);
                    if (!Valid(key, current)) throw new InvalidDataException();
                    bool? present = current == 1;
                    step = "SACL write";
                    var result = enableKeys || owned ? Apply(state, key, enableKeys, current, out present)
                        : present == true ? "ok" : "missing";
                    all &= present == true;
                    if (result is not ("ok" or "restored" or "missing")) status = result;
                }
                if (status == "ok")
                {
                    enabled = all;
                    if (!all) status = ownsKeys && !enableKeys ? "restored" : "missing";
                }
            }
            catch (Exception error) when (error is not OperationCanceledException)
            {
                string type = BackupKeyAuditException.SafeType(error.GetType().Name);
                int result = error.HResult;
                if (error is BackupKeyAuditException failure)
                {
                    type = failure.ExceptionType;
                    result = failure.Result;
                    if (failure.Step is "bind" or "search" or "SACL read" or "SACL write" or "privilege" or "helper start" or "helper exit")
                        step = failure.Step;
                }
                diagnostics?.RecordBackupKeyError($"Windows audit read-back failed. DPAPI backup key {step} ({type}, HRESULT 0x{result:X8}).");
                status = result == unchecked((int)0x80070005) ? "access_denied"
                    : "unknown";
            }
            if ((enableKeys || ownsKeys) && status is not ("ok" or "restored")) blocked = true;
            if (inspectKeys)
                rows.Add(new JsonObject { ["name"] = DcAuditPlan.DpapiBackupKey, ["state"] = status, ["enabled"] = enabled });
        }
        const string templates = DcAuditPlan.CertificateTemplates;
        bool inspectTemplates = control?.DcAuditGroups?.Contains(templates) == true;
        bool enableTemplates = inspectTemplates && control is { ManageWindowsAudit: true, AuditCertificateTemplatesSacl: true };
        bool ownsTemplates = state?.ContainsKey(templates) == true;
        if (inspectTemplates || ownsTemplates)
        {
            var row = new JsonObject { ["name"] = templates };
            string step = "journal";
            string status;
            bool? present = null;
            try
            {
                if (state is null) throw new InvalidDataException();
                step = "SACL read";
                int? current = api.ReadDcSetting(templates);
                if (!Valid(templates, current)) throw new InvalidDataException();
                present = current == Target(templates);
                step = "SACL write";
                status = enableTemplates || ownsTemplates ? Apply(state, templates, enableTemplates, current, out present)
                    : present == true ? "ok" : "missing";
            }
            catch (Exception error) when (error is not OperationCanceledException)
            {
                int result = error.HResult;
                if (error is BackupKeyAuditException failure)
                {
                    if (DcAuditPlan.TemplateStep(failure.Step)) step = failure.Step;
                    result = failure.Result;
                }
                // Send only bounded fields. The local status file is not sent to the server.
                row["step"] = step;
                row["hresult"] = result;
                status = result == unchecked((int)0x80070005) ? "access_denied" : "unknown";
                present = null;
            }
            if ((enableTemplates || ownsTemplates) && status is not ("ok" or "restored")) blocked = true;
            row["state"] = status;
            row["enabled"] = present;
            if (inspectTemplates) rows.Add(row);
        }
        return (rows, blocked);
    }

    private string Apply(JsonObject state, string name, bool selected, int? current, out bool? enabled)
    {
        enabled = current == Target(name);
        var saved = state[name] as JsonObject;
        if (DcAuthSmbSettings.CanManage(name) && !api.IsSystem) return "access_denied";
        if (saved is null && current == Target(name)) return "ok"; // already enabled by another owner
        if (!api.IsSystem) return "access_denied";
        string ownership = api.DcSettingOwnership(name);
        if (ownership != "ok") return ownership is "managed_by_gpo" or "unavailable" or "access_denied" ? ownership : "unknown";
        string scope = api.DcSettingIdentity(name);
        if (scope.Length is < 1 or > 128) return "unknown";
        if (saved is null)
        {
            saved = new JsonObject { ["previous"] = current, ["phase"] = "pending", ["scope"] = scope };
            state[name] = saved;
            Save(state);
        }
        var previous = saved["previous"]?.GetValue<int>();
        string phase = saved["phase"]!.ToString();
        if (saved["scope"]!.ToString() != scope || phase == "conflict" || phase == "confirmed" && current != Target(name)
            || current != previous && current != Target(name))
        {
            saved["phase"] = "conflict";
            Save(state);
            return "conflict";
        }
        int? target = selected ? Target(name) : previous;
        if (current != target)
        {
            saved["phase"] = selected ? "pending" : "restoring";
            Save(state);
            enabled = null;
            try { api.SetDcSetting(name, current, target); }
            catch (InvalidDataException) when (DcAuthSmbSettings.CanManage(name))
            {
                saved["phase"] = "conflict";
                Save(state);
                return "conflict";
            }
            int? verified = api.ReadDcSetting(name);
            enabled = verified == Target(name);
            if (verified != target || api.DcSettingIdentity(name) != scope)
            {
                saved["phase"] = "conflict";
                Save(state);
                return "conflict";
            }
        }
        if (selected && phase == "confirmed") return "ok";
        if (selected) saved["phase"] = "confirmed";
        else state.Remove(name);
        Save(state);
        return selected ? "ok" : "restored";
    }
}
