using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Sli.Agent.Core;

namespace Sli.Agent.Windows;

public sealed partial class WindowsAuditApi
{
    private const string ScriptKey = @"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging";
    private const string ScriptValue = "EnableScriptBlockLogging";

    private static (string Path, string Value, int Target)? NtlmAudit(string name) => name switch
    {
        DcAuthSmbSettings.NtlmDomain => (@"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters", "AuditNTLMInDomain", 7),
        DcAuthSmbSettings.NtlmIncoming => (@"SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0", "AuditReceivingNTLMTraffic", 2),
        _ => null
    };

    public int? ReadDcSetting(string name)
    {
        if (NtlmAudit(name) is { } audit) return ReadDword(audit.Path, audit.Value);
        if (name == DcAuditPlan.ModuleLogging) return ModuleState();
        if (DcAuditPlan.IsBackupKeySetting(name) || name is DcAuditPlan.GpoChildren or DcAuditPlan.ReplicationRights or DcAuditPlan.CertificateTemplates) return ReadDirectorySetting(name);
        if (name == DcAuditPlan.ScriptBlock)
        {
            var value = ReadDword(ScriptKey, ScriptValue);
            if (value is not (null or 0 or 1)) throw new InvalidDataException();
            return value;
        }
        if (WindowsSmbAuditSettings.Property(name) is not null) return WindowsSmbAuditSettings.Read(name);
        if (!DcCursor.AllChannels.Contains(name)) throw new NotSupportedException();
        try
        {
            using var channel = new EventLogConfiguration(name);
            return channel.IsEnabled ? 1 : 0;
        }
        catch (EventLogNotFoundException error) { throw new NotSupportedException("agent_channel_unavailable", error); }
    }

    internal static object RegistryPolicyRows(object service, string name) =>
        ((dynamic)service).ExecQuery(WindowsSmbAuditSettings.Property(name) is { } smb
            ? $"SELECT * FROM RSOP_RegistryPolicySetting WHERE valueName='{smb}'"
            : name == DcAuditPlan.ModuleLogging
            ? "SELECT * FROM RSOP_RegistryPolicySetting WHERE registryKey LIKE '%ModuleLogging%'"
            : name == DcAuditPlan.ScriptBlock
            ? "SELECT * FROM RSOP_RegistryPolicySetting WHERE valueName='EnableScriptBlockLogging'"
            : "SELECT * FROM RSOP_RegistryPolicySetting WHERE valueName='Enabled'");

    public int? SettingOwnershipError { get; private set; }

    public string DcSettingOwnership(string name) => SettingOwnership(name, false);
    internal string WorkstationLogOwnership(string name) => SettingOwnership(name, true);

    private string SettingOwnership(string name, bool workstation)
    {
        SettingOwnershipError = null;
        bool appControl = (workstation || name is not (DcCursor.Ntlm or WorkstationSmbClient.Channel))
            && WorkstationAppControl.Logs.Any(log => log.Channel == name);
        bool channel = appControl || DcAuditPlan.CanEnableWindowsChannel(name) || DcCursor.AuthSmbLog(name) || name == DcFirewallAudit.Channel;
        string? smb = DcAuthSmbSettings.CanManage(name) ? WindowsSmbAuditSettings.Property(name) : null;
        var ntlm = NtlmAudit(name);
        if (!channel && ntlm is null && smb is null && !DcAuditPlan.IsBackupKeySetting(name) && name is not (DcAuditPlan.ScriptBlock
            or DcAuditPlan.ModuleLogging or DcAuditPlan.GpoChildren or DcAuditPlan.ReplicationRights or DcAuditPlan.CertificateTemplates))
            return "unknown";
        if (DcAuditPlan.IsBackupKeySetting(name) || name is DcAuditPlan.GpoChildren or DcAuditPlan.ReplicationRights or DcAuditPlan.CertificateTemplates) return "ok";
        object? locator = null, service = null, rows = null;
        try
        {
            // Policy keys can remain visible before RSOP has refreshed. An
            // explicit policy value still takes precedence over local writes.
            if (channel
                && ReadDword(@"SOFTWARE\Policies\Microsoft\Windows\EventLog\" + name, "Enabled") is not null)
                return "managed_by_gpo";
            if (ntlm is { } option)
            {
                using var root = Machine();
                foreach (string suffix in new[] { option.Path, @"Microsoft\Windows\" + option.Path.Split('\\').Last(),
                    @"Microsoft\Windows\Netlogon", @"Microsoft\Windows\Lsa\MSV1_0", @"Microsoft\Windows\NTLM" })
                {
                    using var policy = root.OpenSubKey(@"SOFTWARE\Policies\" + suffix);
                    if (policy?.GetValueNames().Contains(option.Value, StringComparer.OrdinalIgnoreCase) == true)
                        return "managed_by_gpo";
                }
            }
            locator = Activator.CreateInstance(Type.GetTypeFromProgID("WbemScripting.SWbemLocator")!);
            service = ((dynamic)locator!).ConnectServer(".", @"root\RSOP\Computer");
            if (ntlm is { } audit)
            {
                // Security options are stored as full MACHINE paths, separately from registry policies.
                foreach (bool registry in new[] { true, false })
                {
                    rows = ((dynamic)service).ExecQuery(registry
                        ? $"SELECT * FROM RSOP_RegistryPolicySetting WHERE valueName='{audit.Value}'"
                        : "SELECT * FROM RSOP_SecuritySettingNumeric");
                    foreach (dynamic row in (System.Collections.IEnumerable)rows)
                    {
                        try
                        {
                            string key = registry ? row.registryKey : row.KeyName;
                            if (registry
                                ? key.EndsWith(audit.Path, StringComparison.OrdinalIgnoreCase)
                                    || key.Contains(@"SOFTWARE\Policies\", StringComparison.OrdinalIgnoreCase)
                                : key.EndsWith(@"\" + audit.Value, StringComparison.OrdinalIgnoreCase)
                                    || key.Equals(audit.Value, StringComparison.OrdinalIgnoreCase))
                                return "managed_by_gpo";
                        }
                        finally { Marshal.FinalReleaseComObject(row); }
                    }
                    Marshal.FinalReleaseComObject(rows);
                    rows = null;
                }
            }
            if ((appControl || DcAuthSmbSettings.CanManage(name) || name == DcFirewallAudit.Channel) && !HasRsopPolicy(service))
                return "unknown";
            if (smb is not null && ReadDword(@"SOFTWARE\Policies\Microsoft\Windows\LanmanServer", smb) is not null)
                return "managed_by_gpo";
            rows = RegistryPolicyRows(service, name);
            foreach (dynamic row in (System.Collections.IEnumerable)rows)
            {
                try
                {
                    string key = row.registryKey;
                    if (smb is not null
                        ? key.EndsWith(@"\LanmanServer\Parameters", StringComparison.OrdinalIgnoreCase)
                          || key.EndsWith(@"\LanmanServer", StringComparison.OrdinalIgnoreCase)
                        : name == DcAuditPlan.ModuleLogging
                        ? key.EndsWith(ModuleKey, StringComparison.OrdinalIgnoreCase)
                          || key.EndsWith(ModuleNames, StringComparison.OrdinalIgnoreCase)
                        : name == DcAuditPlan.ScriptBlock
                        ? key.EndsWith(ScriptKey, StringComparison.OrdinalIgnoreCase)
                        : key.EndsWith(@"\Channels\" + name, StringComparison.OrdinalIgnoreCase)
                          || key.EndsWith(@"\EventLog\" + name, StringComparison.OrdinalIgnoreCase))
                        return "managed_by_gpo";
                }
                finally { Marshal.FinalReleaseComObject(row); }
            }
            return "ok";
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            SettingOwnershipError = error.HResult;
            return "unknown";
        }
        finally
        {
            foreach (var obj in new[] { rows, service, locator })
                if (obj is not null && Marshal.IsComObject(obj)) Marshal.FinalReleaseComObject(obj);
        }
    }

    private static bool HasRsopPolicy(object service)
    {
        object rows = ((dynamic)service).ExecQuery("SELECT id FROM RSOP_GPO");
        try
        {
            foreach (object row in (System.Collections.IEnumerable)rows)
            {
                Marshal.FinalReleaseComObject(row);
                return true;
            }
            return false;
        }
        finally { Marshal.FinalReleaseComObject(rows); }
    }

    public void SetDcSetting(string name, int? expected, int? value)
    {
        if (!IsSystem || !DcAuditPlan.CanEnableWindowsChannel(name) && !DcAuthSmbSettings.CanManage(name) && !DcAuditPlan.IsBackupKeySetting(name) && name is not (DcFirewallAudit.Channel or DcAuditPlan.ScriptBlock
            or DcAuditPlan.ModuleLogging or DcAuditPlan.GpoChildren or DcAuditPlan.ReplicationRights or DcAuditPlan.CertificateTemplates)
            || value is null && name != DcAuditPlan.ScriptBlock && NtlmAudit(name) is null
            || DcSettingOwnership(name) != "ok")
            throw new UnauthorizedAccessException();
        if (NtlmAudit(name) is { } audit)
        {
            if (value < 0 || value > audit.Target || expected != audit.Target && value != audit.Target
                || ReadDcSetting(name) != expected) throw new InvalidDataException("agent_audit_setting_changed");
            using var root = Machine();
            using var key = root.OpenSubKey(audit.Path, writable: true) ?? throw new NotSupportedException();
            if (value is null) key.DeleteValue(audit.Value, false);
            else key.SetValue(audit.Value, value.Value, RegistryValueKind.DWord);
            return;
        }
        if (WindowsSmbAuditSettings.Property(name) is not null)
        {
            if (expected is not (0 or 1) || value is not (0 or 1)) throw new InvalidDataException();
            WindowsSmbAuditSettings.Write(name, expected.Value, value.Value);
            return;
        }
        if (name == DcAuditPlan.ModuleLogging) { SetModuleState(expected, value); return; }
        if (DcAuditPlan.IsBackupKeySetting(name) || name is DcAuditPlan.GpoChildren or DcAuditPlan.ReplicationRights or DcAuditPlan.CertificateTemplates)
        {
            WriteDirectorySetting(name, expected, value);
            return;
        }
        if (value is not (null or 0 or 1)) throw new InvalidDataException();
        if (name == DcAuditPlan.ScriptBlock)
        {
            using var machine = Machine();
            if (ReadDcSetting(name) != expected) throw new InvalidDataException("agent_audit_setting_changed");
            using var key = machine.CreateSubKey(ScriptKey);
            if (value is null) key.DeleteValue(ScriptValue, false);
            else key.SetValue(ScriptValue, value.Value, RegistryValueKind.DWord);
            return;
        }
        try
        {
            using var channel = new EventLogConfiguration(name);
            if ((channel.IsEnabled ? 1 : 0) != expected) throw new InvalidDataException("agent_audit_setting_changed");
            channel.IsEnabled = value == 1;
            channel.SaveChanges();
        }
        catch (EventLogException error) { throw new NotSupportedException("agent_channel_unavailable", error); }
    }
}
