using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Sli.Agent.Core;

namespace Sli.Agent.Windows;

/// <summary>MSI owns this separate registry key; it never uses the Python agent's state.</summary>
[SupportedOSPlatform("windows")]
public static class MsiConfiguration
{
    public const string RegistryPath = @"SOFTWARE\SLI\AgentNet";
    public static string? ValidateInstanceName(string? value)
    {
        if (string.IsNullOrEmpty(value)) return null; // Optional MSI property.
        if (!Regex.IsMatch(value, @"\A[a-z0-9][a-z0-9_-]{0,47}\z", RegexOptions.CultureInvariant))
            throw new AgentException("invalid_agent_instance_name");
        return value;
    }

    public static Dictionary<string, string?> ReadSettings()
    {
        using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = root.OpenSubKey(RegistryPath);
        var result = new Dictionary<string, string?>();
        foreach (var name in new[] { "ServerUrl", "CaBundle", "CaFingerprint", "CaCertificate", "TokenFile", "InstanceName" })
            if (key?.GetValue(name) is string { Length: > 0 } value)
                result["Agent:" + name] = name == "InstanceName" ? ValidateInstanceName(value) : value;
        if (key?.GetValue("StateDirectory") is string { Length: > 0 } directory) result["Agent:StateDir"] = directory;
        return result;
    }

    public static string? ReadToken()
    {
        using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = root.OpenSubKey(RegistryPath);
        var value = key?.GetValue("EnrollmentToken") as string;
        if (string.IsNullOrEmpty(value)) return null;
        if (value.Length > 8192) throw new AgentException("agent_bootstrap_invalid");
        return value;
    }

    public static void ClearToken()
    {
        using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = root.OpenSubKey(RegistryPath, writable: true);
        key?.DeleteValue("EnrollmentToken", throwOnMissingValue: false);
    }

    public static ServerCaPin? ReadNextServerCa(string? current, DateTimeOffset now)
    {
        using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = root.OpenSubKey(RegistryPath);
        return key is null ? null : ReadNextServerCa(key, current, now);
    }

    internal static ServerCaPin? ReadNextServerCa(RegistryKey key, string? current, DateTimeOffset now)
    {
        if (!ServerCaPin.IsFingerprint(current)
            || !string.Equals(current, key.GetValue("CaFingerprint") as string, StringComparison.OrdinalIgnoreCase)) return null;
        var pin = key.GetValue("CaFingerprintNext") as string;
        var learnedFor = key.GetValue("CaFingerprintNextFor") as string;
        // A personalized installation may have replaced the original pin. A
        // matching next pin also permits recovery after interrupted promotion.
        if (!string.Equals(current, learnedFor, StringComparison.OrdinalIgnoreCase)
            && !string.Equals(current, pin, StringComparison.OrdinalIgnoreCase)) return null;
        return ServerCaPin.Validate(pin, key.GetValue("CaCertificateNext") as string, now);
    }

    public static bool PinServerCaFromBundle(string bundlePath, ServerCaPin ca)
    {
        using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = root.OpenSubKey(RegistryPath, writable: true);
        return key is not null && PinServerCaFromBundle(key, bundlePath, ca);
    }

    internal static bool PinServerCaFromBundle(RegistryKey key, string bundlePath, ServerCaPin ca)
    {
        if (key.GetValue("CaFingerprint") is not (null or "")
            || !string.Equals(bundlePath, key.GetValue("CaBundle") as string, StringComparison.Ordinal))
            return false;

        WriteCurrentServerCa(key, ca);
        return true;
    }

    public static bool WriteServerCa(string? current, ServerCaPin ca, bool promote)
    {
        using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = root.OpenSubKey(RegistryPath, writable: true);
        if (key is null || !string.Equals(current, key.GetValue("CaFingerprint") as string, StringComparison.OrdinalIgnoreCase))
            return false;
        WriteServerCa(key, current!, ca, promote);
        return true;
    }

    internal static void WriteServerCa(RegistryKey key, string current, ServerCaPin ca, bool promote)
    {
        if (!promote)
        {
            key.SetValue("CaCertificateNext", ca.Certificate);
            key.SetValue("CaFingerprintNextFor", current);
            key.SetValue("CaFingerprintNext", ca.Fingerprint);
            key.Flush();
            return;
        }

        // Keep the next pair until the new current pair is durable.
        WriteCurrentServerCa(key, ca);
        key.DeleteValue("CaFingerprintNext", throwOnMissingValue: false);
        key.DeleteValue("CaCertificateNext", throwOnMissingValue: false);
        key.DeleteValue("CaFingerprintNextFor", throwOnMissingValue: false);
        key.Flush();
    }

    private static void WriteCurrentServerCa(RegistryKey key, ServerCaPin ca)
    {
        key.SetValue("CaCertificate", ca.Certificate);
        key.SetValue("CaFingerprint", ca.Fingerprint);
        key.Flush();
    }
}
