using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32;

namespace Sli.Agent.Windows;

// NTLM Enhanced Logging (Ntlm.admx, KB5064479) controls client and server
// logging together. Query only this value and never write the policy.
internal static class NtlmLoggingPolicy
{
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RegGetValueW(nint hive, string path, string name, uint flags,
        out uint type, out uint value, ref uint size);

    [SupportedOSPlatform("windows")]
    internal static bool? Read()
    {
        const uint dword = 0x10, view64 = 0x10000;
        uint size = sizeof(uint);
        int status = RegGetValueW((nint)RegistryHive.LocalMachine,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\NTLM\Parameters",
            "LogEnhancedAuditEvents", dword | view64, out _, out var value, ref size);
        return Interpret(status, size, value);
    }

    // Only ERROR_FILE_NOT_FOUND selects the documented enabled default.
    // Missing access, invalid registry types and unrecognized values fail closed.
    internal static bool? Interpret(int status, uint size, uint value) => (status, size, value) switch
    {
        (2, _, _) => true,
        (0, sizeof(uint), 1) => true,
        (0, sizeof(uint), 0) => false,
        _ => null,
    };
}
