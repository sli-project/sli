using System.Runtime.Versioning;
using System.Text.Json.Nodes;
using System.Security.AccessControl;
using Microsoft.Win32;
using Sli.Agent.Core;

namespace Sli.Agent.Windows;

[SupportedOSPlatform("windows")]
internal static class CertificateAuthoritySettings
{
    internal static CertificateAuthorityAudit.Configuration Read(string name)
    {
        const string root = @"SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\";
        // An inaccessible setting must not suppress other observations or the journal.
        static bool? Try(Func<bool?> read)
        {
            try { return read(); }
            catch (Exception ex) when (ex is not OperationCanceledException) { return null; }
        }
        return new(Try(() =>
        {
            using var modules = Registry.LocalMachine.OpenSubKey(root + name + @"\PolicyModules");
            if (modules?.GetValue("Active") is not string policy || policy.Length == 0 || policy.Contains('\\')) return null;
            using var active = modules.OpenSubKey(policy);
            return active?.GetValue("EditFlags") is int flags ? ApplicantSan(flags) : null;
        }), Try(() =>
        {
            using var ca = Registry.LocalMachine.OpenSubKey(root + name);
            return ca?.GetValue("Security") is byte[] bytes ? BroadAccess(new RawSecurityDescriptor(bytes, 0), 3) : null;
        }), Try(WebEnrollment));
    }

    internal static bool ApplicantSan(int editFlags) => (editFlags & 0x00040000) != 0;

    // CA rights 1 and 2 are ManageCA and ManageCertificates. AD uses different masks.
    internal static bool BroadAccess(RawSecurityDescriptor descriptor, int rights)
    {
        if (descriptor.DiscretionaryAcl is not { } acl) return true;
        var denied = new Dictionary<string, int>();
        foreach (var ace in acl.OfType<QualifiedAce>())
        {
            if (ace.IsCallback || (ace.AceFlags & AceFlags.InheritOnly) != 0
                || ace is ObjectAce obj && (obj.ObjectAceFlags & ObjectAceFlags.ObjectAceTypePresent) != 0) continue;
            var sid = ace.SecurityIdentifier;
            if (sid.Value is not ("S-1-1-0" or "S-1-5-11" or "S-1-5-32-545")
                && !(sid.AccountDomainSid is not null && (sid.Value.EndsWith("-513", StringComparison.Ordinal)
                    || sid.Value.EndsWith("-515", StringComparison.Ordinal)))) continue;
            int mask = (ace.AccessMask & 0x10000000) != 0 ? rights : ace.AccessMask & rights;
            if (ace.AceQualifier == AceQualifier.AccessDenied)
                denied[sid.Value] = denied.GetValueOrDefault(sid.Value) | mask;
            if (ace.AceQualifier == AceQualifier.AccessAllowed &&
                (mask & ~(denied.GetValueOrDefault(sid.Value) | denied.GetValueOrDefault("S-1-1-0")
                    | denied.GetValueOrDefault("S-1-5-11"))) != 0) return true;
        }
        return false;
    }

    internal static JsonArray PkiWrites(JsonArray entries)
    {
        var names = new JsonArray();
        // GenericWrite, WriteOwner, WriteDacl, WriteProperty and CreateChild.
        const int rights = 0x400c0021;
        foreach (var row in entries.OfType<JsonObject>().Take(256))
        {
            if (row["name"]?.ToString() is not { Length: > 0 and <= 254 } name || name.Any(char.IsControl)
                || row["acl"]?.ToString() is not { Length: > 0 and <= 87384 } encoded) continue;
            try
            {
                if (BroadAccess(new RawSecurityDescriptor(Convert.FromBase64String(encoded), 0), rights)) names.Add(name);
            }
            catch (Exception e) when (e is ArgumentException or FormatException or OverflowException) { }
        }
        return names;
    }

    internal static bool UnsafeWeb(bool windowsAuth, int sslFlags, int tokenChecking)
        => windowsAuth && ((sslFlags & 8) == 0 || tokenChecking != 2);

    private static bool? WebEnrollment()
    {
        // Resolve inherited settings at the IIS application, including location overrides.
        var type = Type.GetTypeFromProgID("Microsoft.ApplicationHost.AdminManager");
        if (type is null) return null;
        dynamic manager = Activator.CreateInstance(type)!;
        const string root = "MACHINE/WEBROOT/APPHOST";
        dynamic sites = manager.GetAdminSection("system.applicationHost/sites", root).Collection;
        for (int i = 0; i < sites.Count; i++)
        {
            dynamic site = sites[i];
            dynamic apps = site.Collection;
            for (int j = 0; j < apps.Count; j++)
            {
                string path = apps[j].GetPropertyByName("path").Value;
                if (!path.Equals("/certsrv", StringComparison.OrdinalIgnoreCase)) continue;
                string location = root + "/" + site.GetPropertyByName("name").Value + path;
                dynamic auth = manager.GetAdminSection("system.webServer/security/authentication/windowsAuthentication", location);
                dynamic access = manager.GetAdminSection("system.webServer/security/access", location);
                if (UnsafeWeb((bool)auth.GetPropertyByName("enabled").Value,
                    (int)access.GetPropertyByName("sslFlags").Value,
                    (int)auth.GetElementByName("extendedProtection").GetPropertyByName("tokenChecking").Value)) return true;
            }
        }
        return false;
    }
}
