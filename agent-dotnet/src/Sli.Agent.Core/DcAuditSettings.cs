using System.Text.Json.Nodes;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

// Separate from the legacy audit backup. Missing DWORD and explicit zero must
// remain distinct on restoration. Channels have a boolean native value.
internal sealed class DcAuditSettings(string directory, IDurableFiles files, IWindowsAuditApi api, Lazy<Guid[]> inventory, DateTimeOffset? observedAt = null, bool reportRemoved = false)
{
    private static int NativeCode(Exception error)
    {
        while (error.InnerException is { } inner) error = inner;
        return error switch
        {
            System.ComponentModel.Win32Exception native => native.NativeErrorCode,
            BackupKeyAuditException directoryError => directoryError.Result,
            _ => error.HResult
        };
    }

    private void Failure(JsonObject row, string reason, int? code)
    {
        if (observedAt is { } at)
        {
            var failure = new JsonObject { ["reason"] = reason, ["observed_at"] = Iso8601.Format(at) };
            if (code.HasValue) failure["native_code"] = code.Value;
            row["failure"] = failure;
        }
    }

    private readonly string _path = Path.Combine(directory, "dc-settings.json");

    private static bool Writable(string name) =>
        DcAuditPlan.IsBackupKeySetting(name) || DcAuditPlan.CanEnableWindowsChannel(name) || DcAuthSmbSettings.CanManage(name) || name is DcAuditPlan.ScriptBlock
            or DcAuditPlan.CertificateTemplates or DcAuditPlan.GpoChildren or DcAuditPlan.ReplicationRights or DcAuditPlan.ModuleLogging;

    // Bits describe individual, exact audit entries. An explicit disabled
    // module-logging DWORD (bit 3) differs from an absent value.
    private static int Target(string name) => name switch
    {
        DcAuthSmbSettings.NtlmIncoming => 2,
        DcAuthSmbSettings.NtlmDomain => 7,
        DcAuditPlan.GpoChildren => 3,
        DcAuditPlan.ReplicationRights or DcAuditPlan.ModuleLogging => 7,
        _ => 1
    };

    private static bool Valid(string name, int? value) =>
        value is null ? name == DcAuditPlan.ScriptBlock || DcAuthSmbSettings.NtlmNames.Contains(name) :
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

    // Include per-secret ownership records. Refuse a write before it can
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
        var directoryErrors = new List<string>();
        string DirectoryFailure(string target, string step, Exception error, JsonObject? row = null)
        {
            int result = error.HResult;
            string type = BackupKeyAuditException.SafeType(error.GetType().Name);
            if (error is BackupKeyAuditException failure)
            {
                result = failure.Result;
                type = failure.ExceptionType;
                if (DcAuditPlan.TemplateStep(failure.Step) || row is null && failure.Step == "search")
                    step = failure.Step;
            }
            directoryErrors.Add($"{target} {step} ({type}, HRESULT 0x{result:X8}).");
            if (row is not null)
            {
                Failure(row, step switch { "SACL read" => "read", "SACL write" => "write", "search" => "search", _ => "directory" }, NativeCode(error));
                row["step"] = step;
                row["hresult"] = result;
            }
            if (result == unchecked((int)0x80070005)) return "access_denied";
            return row is null ? "unknown" : "unavailable";
        }

        var channels = DcAuditPlan.Channels(control?.DcAuditGroups ?? []);
        JsonObject? state;
        try { state = Load(); }
        catch (Exception error) when (error is not OperationCanceledException) { state = null; }
        var blocked = state is null;
        foreach (string name in DcAuditPlan.NtlmSettingNames.Concat(DcAuditPlan.AuthSmbSettingNames).Concat(DcAuthSmbSettings.ReportNames).Concat(DcAuthSmbSettings.NtlmNames).Append(DcFirewallAudit.Channel))
        {
            bool inspect = control is not null && (optionalLogs || !DcCursor.Optional(name)) && (name != DcCursor.Ntlm || ntlm)
                && (!DcCursor.AuthSmbLog(name) || authSmb) && (authSmbManagement || !DcAuthSmbSettings.ReportNames.Contains(name))
                && (!DcAuthSmbSettings.NtlmNames.Contains(name) || ntlm && authSmbManagement)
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
            var row = new JsonObject { ["name"] = name };
            string step = "SACL read";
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
                    step = "SACL write";
                    status = Apply(state!, name, selected, value, out enabled, ref step, row);
                }
            }
            catch (Exception error) when (error is not OperationCanceledException && name is DcAuditPlan.GpoChildren or DcAuditPlan.ReplicationRights)
            {
                enabled = null;
                status = DirectoryFailure(name == DcAuditPlan.GpoChildren ? "GPO children" : "Replication rights", step, error, row);
            }
            catch (Exception error) when (error is not OperationCanceledException)
            {
                status = error is UnauthorizedAccessException ? "access_denied" : error is NotSupportedException ? "unavailable" : "unknown";
                Failure(row, step == "SACL read" ? "read" : "write",
                    NativeCode(error));
            }
            if (managed && status is not ("ok" or "restored")) blocked = true;
            if (inspect)
            {
                row["state"] = status;
                row["enabled"] = enabled;
                rows.Add(row);
            }
        }
        bool inspectKeys = control?.DcAuditGroups?.Contains(DcAuditPlan.DpapiBackupKey) == true;
        bool enableKeys = inspectKeys && control is { ManageWindowsAudit: true, AuditDpapiBackupKeySacl: true };
        const string container = DcAuditPlan.DpapiBackupKey;
        bool ownsContainer = state?.ContainsKey(container) == true;
        string[] ownedKeys = state?.Select(entry => entry.Key).Where(DcAuditPlan.IsBackupKeyObject).ToArray() ?? [];
        bool ownsKeys = ownsContainer || ownedKeys.Length > 0;
        Guid[]? keys = null;
        if (inspectKeys || ownsKeys)
        {
            string status;
            bool? enabled = null;
            var keyRow = new JsonObject { ["name"] = container };
            string step = "journal";
            try
            {
                if (state is null) throw new InvalidDataException();
                if (enableKeys)
                {
                    step = "search";
                    keys = inventory.Value;
                }
                status = "missing";
                if (inspectKeys || ownsContainer)
                {
                    step = "SACL read";
                    int? current = api.ReadDcSetting(container);
                    if (!Valid(container, current)) throw new InvalidDataException();
                    enabled = current == Target(container);
                    step = "SACL write";
                    status = enableKeys || ownsContainer ? Apply(state, container, enableKeys, current, out enabled, ref step, keyRow)
                        : enabled == true ? "ok" : "missing";
                }
                if (enableKeys && status == "ok")
                {
                    status = DcBackupKeyAudit.ApplyExisting(api, keys!,
                        (name, current) => Apply(state, name, true, current, out _, ref step, keyRow), ref step, out enabled);
                }
                // Inventory failures must never prevent removal of our container ACE.
                if (!enableKeys && (inspectKeys || ownedKeys.Length > 0))
                {
                    step = "search";
                    keys = inventory.Value;
                }
                // Revoke only journaled entries. Never target a replacement by CN.
                if (!enableKeys && ownedKeys.Length > 0)
                {
                    var available = keys!.Select(id => $"{container}/{id:D}").ToHashSet();
                    foreach (var name in ownedKeys)
                    {
                        if (!available.Contains(name)) { status = "conflict"; continue; }
                        step = "SACL read";
                        int? current = api.ReadDcSetting(name);
                        if (!Valid(name, current)) throw new InvalidDataException();
                        step = "SACL write";
                        var result = Apply(state, name, false, current, out _, ref step, keyRow);
                        if (result != "restored") status = result;
                        else if (status == "missing") status = "restored";
                    }
                }
            }
            catch (Exception error) when (error is not OperationCanceledException)
            {
                status = DirectoryFailure("DPAPI backup key", step, error);
                Failure(keyRow, step switch { "SACL read" => "read", "SACL write" => "write", "search" => "search", _ => "directory" },
                    NativeCode(error));
            }
            if ((enableKeys || ownsKeys) && status is not ("ok" or "restored")) blocked = true;
            if (inspectKeys || reportRemoved && ownsKeys && status is not ("ok" or "restored"))
            {
                var row = keyRow;
                row["state"] = status;
                row["enabled"] = enabled;
                if (keys is not null) row[DcBackupKeyAudit.Inventory] = DcBackupKeyAudit.Report(keys);
                rows.Add(row);
            }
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
                status = enableTemplates || ownsTemplates ? Apply(state, templates, enableTemplates, current, out present, ref step, row)
                    : present == true ? "ok" : "missing";
            }
            catch (Exception error) when (error is not OperationCanceledException)
            {
                status = DirectoryFailure("Certificate templates", step, error, row);
                present = null;
            }
            if ((enableTemplates || ownsTemplates) && status is not ("ok" or "restored")) blocked = true;
            row["state"] = status;
            row["enabled"] = present;
            if (inspectTemplates || reportRemoved && ownsTemplates && status is not ("ok" or "restored")) rows.Add(row);
        }
        (api as IBackupKeyAuditDiagnostics)?.RecordBackupKeyError(directoryErrors.Count == 0 ? null
            : "Windows audit read-back failed. " + string.Join(" ", directoryErrors));
        return (rows, blocked);
    }

    private string Apply(JsonObject state, string name, bool selected, int? current, out bool? enabled, ref string step, JsonObject row)
    {
        enabled = current == Target(name);
        var saved = state[name] as JsonObject;
        if (DcAuthSmbSettings.CanManage(name) && !api.IsSystem) return "access_denied";
        if (saved is null && current == Target(name) && !DcAuthSmbSettings.NtlmNames.Contains(name)) return "ok"; // already enabled by another owner
        if (!api.IsSystem) return "access_denied";
        string ownership = api.DcSettingOwnership(name);
        if (ownership == "unknown") Failure(row, "ownership", api.SettingOwnershipError);
        if (ownership != "ok") return ownership is "managed_by_gpo" or "unavailable" or "access_denied" ? ownership : "unknown";
        if (saved is null && current == Target(name)) return "ok";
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
            step = "SACL read";
            int? verified = api.ReadDcSetting(name);
            step = "SACL write";
            enabled = verified == Target(name);
            bool sameScope = api.DcSettingIdentity(name) == scope;
            if (verified != target || !sameScope)
            {
                // Keep the durable pending/restoring phase only for an unchanged value and identity.
                if (sameScope && verified == current)
                {
                    Failure(row, "write", null);
                    return "conflict";
                }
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
