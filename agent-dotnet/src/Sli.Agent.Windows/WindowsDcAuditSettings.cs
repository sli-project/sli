using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Sli.Agent.Core;

namespace Sli.Agent.Windows;

public sealed partial class WindowsAuditApi
{
    private const string ScriptKey = @"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging";
    private const string ScriptValue = "EnableScriptBlockLogging";

    public int? ReadDcSetting(string name)
    {
        if (name == DcAuditPlan.ModuleLogging) return ModuleState();
        if (name is DcAuditPlan.GpoChildren or DcAuditPlan.ReplicationRights) return ReadDirectorySetting(name);
        if (name == DcAuditPlan.ScriptBlock)
        {
            var value = ReadDword(ScriptKey, ScriptValue);
            if (value is not (null or 0 or 1)) throw new InvalidDataException();
            return value;
        }
        if (!DcCursor.SupportedChannels.Contains(name)) throw new NotSupportedException();
        try
        {
            using var channel = new EventLogConfiguration(name);
            return channel.IsEnabled ? 1 : 0;
        }
        catch (EventLogNotFoundException error) { throw new NotSupportedException("agent_channel_unavailable", error); }
    }

    public string DcSettingOwnership(string name)
    {
        if (!DcAuditPlan.CanEnableWindowsChannel(name) && name is not (DcAuditPlan.ScriptBlock
            or DcAuditPlan.ModuleLogging or DcAuditPlan.GpoChildren or DcAuditPlan.ReplicationRights))
            return "unknown";
        if (name is DcAuditPlan.GpoChildren or DcAuditPlan.ReplicationRights) return "ok";
        object? locator = null, service = null, rows = null;
        try
        {
            // Policy keys can remain visible before RSOP has refreshed. An
            // explicit policy value still takes precedence over local writes.
            if (DcAuditPlan.CanEnableWindowsChannel(name)
                && ReadDword(@"SOFTWARE\Policies\Microsoft\Windows\EventLog\" + name, "Enabled") is not null)
                return "managed_by_gpo";
            locator = Activator.CreateInstance(Type.GetTypeFromProgID("WbemScripting.SWbemLocator")!);
            service = ((dynamic)locator!).ConnectServer(".", @"root\RSOP\Computer");
            rows = ((dynamic)service).ExecQuery(name == DcAuditPlan.ModuleLogging
                ? "SELECT * FROM RSOP_RegistryPolicySetting WHERE keyName LIKE '%ModuleLogging%'"
                : name == DcAuditPlan.ScriptBlock
                ? "SELECT * FROM RSOP_RegistryPolicySetting WHERE valueName='EnableScriptBlockLogging'"
                : "SELECT * FROM RSOP_RegistryPolicySetting WHERE valueName='Enabled'");
            foreach (dynamic row in (System.Collections.IEnumerable)rows)
            {
                try
                {
                    string key = row.keyName;
                    if (name == DcAuditPlan.ModuleLogging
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
        catch (Exception error) when (error is not OperationCanceledException) { return "unknown"; }
        finally
        {
            foreach (var obj in new[] { rows, service, locator })
                if (obj is not null && Marshal.IsComObject(obj)) Marshal.FinalReleaseComObject(obj);
        }
    }

    public void SetDcSetting(string name, int? expected, int? value)
    {
        if (!IsSystem || !DcAuditPlan.CanEnableWindowsChannel(name) && name is not (DcAuditPlan.ScriptBlock
            or DcAuditPlan.ModuleLogging or DcAuditPlan.GpoChildren or DcAuditPlan.ReplicationRights)
            || value is null && name != DcAuditPlan.ScriptBlock
            || DcSettingOwnership(name) != "ok")
            throw new UnauthorizedAccessException();
        if (name == DcAuditPlan.ModuleLogging) { SetModuleState(expected, value); return; }
        if (name is DcAuditPlan.GpoChildren or DcAuditPlan.ReplicationRights)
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
