using System.Runtime.Versioning;
using System.Security;
using System.Security.Principal;
using System.Text.Json.Nodes;
using Microsoft.Win32;
using Sli.Agent.Core;

namespace Sli.Agent.Windows;

internal sealed record RegistrySoftware(string Key, string? Name, string? Version = null, string? Publisher = null,
    string? Location = null, string? InstallDate = null, bool Msi = false, bool SystemComponent = false, bool HasParent = false);

internal sealed record AppxSoftware(string Family, string Name, string? DisplayName, Version Version,
    string? Publisher = null, string? Location = null, bool Framework = false, bool Resource = false, bool SystemSigned = false,
    bool Bundle = false);

public static class WorkstationSoftwareReader
{
    private const string UninstallPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    private const string ProfileListPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

    [SupportedOSPlatform("windows")]
    public static Task<JsonArray> ReadAsync(CancellationToken ct, Action<string>? warn = null) => Task.Run(() =>
    {
        try
        {
            var native = Environment.Is64BitOperatingSystem ? RegistryView.Registry64 : RegistryView.Registry32;
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, native);
            using var users = RegistryKey.OpenBaseKey(RegistryHive.Users, native);
            return Read(
                () => { using var list = machine.OpenSubKey(ProfileListPath); return list?.GetSubKeyNames() ?? []; },
                users.GetSubKeyNames,
                ReadRegistry,
                sid => WorkstationAppxReader.FindPackagesForUser(sid, ct),
                Environment.Is64BitOperatingSystem, ct, warn, TranslateProfile, sid =>
                {
                    using var profile = machine.OpenSubKey(ProfileListPath + "\\" + sid);
                    return profile?.GetValue("ProfileImagePath") as string;
                });
        }
        catch (Exception error) when (IsRegistryFailure(error))
        {
            // If profile discovery fails there is no reliable set of user scopes.
            throw new AgentException("agent_workstation_software_profiles_unavailable");
        }
    }, ct);

    internal static JsonArray Read(Func<string[]> profiles, Func<string[]> loadedHives,
        Func<string?, bool, IEnumerable<RegistrySoftware>> registry,
        Func<string, AppxReadResult> appx, bool is64Bit, CancellationToken ct, Action<string>? warn = null,
        Func<string, string?>? translateProfile = null, Func<string, string?>? profileImagePath = null)
    {
        var observations = new JsonArray();
        var known = profiles().Where(WorkstationSoftware.IsUserSid).ToHashSet(StringComparer.Ordinal);
        var loaded = loadedHives().Where(WorkstationSoftware.IsUserSid).ToHashSet(StringComparer.Ordinal);
        var machine = is64Bit ? RegistryEntries(null, true).Concat(RegistryEntries(null, false)) : RegistryEntries(null, false);
        observations.Add(RegistryScope("machine", machine));

        var names = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var sid in loaded.Union(known))
        {
            ct.ThrowIfCancellationRequested();
            var profileName = ProfileName(sid, translateProfile, profileImagePath);
            names.Add(sid, profileName);
            var scope = loaded.Contains(sid)
                ? RegistryScope("user:" + sid, RegistryEntries(sid, is64Bit))
                : Scope("user:" + sid, "not_collected", []);
            scope["profile_name"] = profileName;
            observations.Add(scope);
        }

        var appxWarnings = new List<string>();
        foreach (var sid in known)
        {
            ct.ThrowIfCancellationRequested();
            var scope = "appx:" + sid;
            var result = appx(sid);
            if (result.Failure is { } failure)
            {
                appxWarnings.Add($"scope={sid} step={failure.Step} exception={failure.ExceptionType} hresult=0x{failure.HResult:X8} skipped={result.Skipped}");
                if (failure.Step != "package")
                {
                    var failed = Scope(scope, "failed", []);
                    failed["profile_name"] = names[sid];
                    observations.Add(failed);
                    continue;
                }
            }
            var packages = result.Packages.Where(package => !package.Framework && !package.Resource && !package.SystemSigned)
                .OrderByDescending(package => package.Version)
                .ThenBy(package => package.Bundle)
                .ThenBy(package => package.Location, StringComparer.Ordinal)
                .ThenBy(package => package.DisplayName, StringComparer.Ordinal)
                .ThenBy(package => package.Publisher, StringComparer.Ordinal)
                .DistinctBy(package => package.Family, StringComparer.OrdinalIgnoreCase);
            var entries = new JsonArray(packages.Select(package => new JsonObject
            {
                ["id"] = package.Family,
                ["name"] = package.DisplayName,
                ["package_name"] = package.Name,
                ["version"] = package.Version.ToString(),
                ["publisher"] = package.Publisher,
                ["location"] = package.Location,
            }).ToArray());
            var collected = Scope(scope, "complete", entries);
            collected["profile_name"] = names[sid];
            observations.Add(collected);
        }
        if (appxWarnings.Count > 0) warn?.Invoke(string.Join("; ", appxWarnings));
        return observations;

        IEnumerable<JsonObject> RegistryEntries(string? sid, bool is64BitView)
        {
            foreach (var row in registry(sid, is64BitView))
            {
                ct.ThrowIfCancellationRequested();
                if (row.SystemComponent || row.HasParent || string.IsNullOrWhiteSpace(row.Name)) continue;
                yield return new JsonObject
                {
                    ["id"] = row.Key,
                    ["view"] = is64BitView ? "64" : "32",
                    ["name"] = row.Name,
                    ["version"] = row.Version,
                    ["publisher"] = row.Publisher,
                    ["location"] = row.Location,
                    ["source_date"] = row.InstallDate,
                    ["msi"] = row.Msi,
                };
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static string? TranslateProfile(string sid)
    {
        try { return new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value; }
        catch (Exception error) when (error is IdentityNotMappedException or UnauthorizedAccessException or SecurityException
            || error.GetType() == typeof(SystemException)) { return null; }
    }

    private static string? ProfileName(string sid, Func<string, string?>? translateProfile, Func<string, string?>? profileImagePath)
    {
        var translated = WorkstationSoftware.CleanProfileName(translateProfile?.Invoke(sid));
        if (translated is not null) return translated;
        try
        {
            var path = profileImagePath?.Invoke(sid)?.Replace('\\', '/').TrimEnd('/');
            return WorkstationSoftware.CleanProfileName(Path.GetFileName(path));
        }
        catch (Exception error) when (IsRegistryFailure(error)) { return null; }
    }

    private static JsonObject RegistryScope(string scope, IEnumerable<JsonObject> entries)
    {
        try { return Scope(scope, "complete", new JsonArray(entries.ToArray())); }
        catch (Exception error) when (IsRegistryFailure(error)) { return Scope(scope, "failed", []); }
    }

    private static JsonObject Scope(string scope, string status, JsonArray entries) =>
        new() { ["scope"] = scope, ["status"] = status, ["entries"] = entries };

    private static bool IsRegistryFailure(Exception error) => error is IOException or UnauthorizedAccessException or SecurityException;

    [SupportedOSPlatform("windows")]
    private static IEnumerable<RegistrySoftware> ReadRegistry(string? sid, bool is64BitView)
    {
        var view = is64BitView ? RegistryView.Registry64 : RegistryView.Registry32;
        using var root = RegistryKey.OpenBaseKey(sid is null ? RegistryHive.LocalMachine : RegistryHive.Users, view);
        // A hive can disappear between enumeration and the read if the user logs off.
        using var user = sid is null ? null : root.OpenSubKey(sid) ?? throw new IOException("User hive unloaded");
        using var uninstall = (user ?? root).OpenSubKey(UninstallPath);
        if (uninstall is null) yield break;
        foreach (var name in uninstall.GetSubKeyNames())
        {
            using var key = uninstall.OpenSubKey(name);
            if (key is null) continue;
            object? ReadValue(string field) => key.GetValue(field, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (ReadValue("SystemComponent") is 1 or 1L || ReadValue("ParentKeyName") is not null) continue;
            if (ReadValue("DisplayName") is not string displayName || string.IsNullOrWhiteSpace(displayName)) continue;
            yield return new RegistrySoftware(name, displayName, ReadValue("DisplayVersion") as string,
                ReadValue("Publisher") as string, ReadValue("InstallLocation") as string,
                ReadValue("InstallDate") as string, ReadValue("WindowsInstaller") is 1 or 1L);
        }
    }
}
