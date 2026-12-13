using Microsoft.Win32;

namespace Sli.Agent.Windows;

public sealed partial class WindowsAuditApi
{
    private const string ModuleKey = @"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging";
    private const string ModuleNames = ModuleKey + @"\ModuleNames";
    private const string ModuleFlag = "EnableModuleLogging";
    private static readonly string[] AuditedModules = ["ActiveDirectory", "GroupPolicy"];

    private static int ModuleState()
    {
        var mask = ReadDword(ModuleKey, ModuleFlag) switch
        {
            null => 0,
            0 => 8,
            1 => 4,
            _ => throw new InvalidDataException()
        };
        using var machine = Machine();
        using var names = machine.OpenSubKey(ModuleNames);
        if (names is null) return mask;
        foreach (string name in names.GetValueNames())
        {
            int bit = Array.FindIndex(AuditedModules, v => string.Equals(v, name, StringComparison.OrdinalIgnoreCase));
            // Enabling a dormant wildcard or other administrator-specified modules
            // would exceed the two named modules approved in the console.
            if (bit < 0 || names.GetValueKind(name) != RegistryValueKind.String
                || names.GetValue(name) is not string value || !value.Equals(AuditedModules[bit], StringComparison.OrdinalIgnoreCase))
                throw new NotSupportedException();
            mask |= 1 << bit;
        }
        return mask;
    }

    private static void SetModuleState(int? expected, int? target)
    {
        if (target is not (>= 0 and <= 11) || ModuleState() != expected) throw new InvalidDataException();
        int value = target.Value;
        using var machine = Machine();
        using var names = machine.CreateSubKey(ModuleNames);
        using var policy = machine.CreateSubKey(ModuleKey);
        if ((value & 4) == 0)
        {
            if ((value & 8) != 0) policy.SetValue(ModuleFlag, 0, RegistryValueKind.DWord);
            else policy.DeleteValue(ModuleFlag, false);
        }
        for (int i = 0; i < AuditedModules.Length; i++)
        {
            string module = AuditedModules[i];
            if ((value & (1 << i)) != 0)
            {
                if (names.GetValue(module) is null) names.SetValue(module, module, RegistryValueKind.String);
            }
            else if (names.GetValue(module) as string == module)
                names.DeleteValue(module, false);
        }
        if ((value & 4) != 0)
        {
            if ((ModuleState() & 3) != 3) throw new InvalidDataException();
            policy.SetValue(ModuleFlag, 1, RegistryValueKind.DWord);
        }
    }
}
