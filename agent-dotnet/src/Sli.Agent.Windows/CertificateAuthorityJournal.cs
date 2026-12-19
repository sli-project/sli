using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Net.NetworkInformation;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;
using Sli.Agent.Core;
using static Sli.Agent.Core.CertificateAuthorityAudit;

namespace Sli.Agent.Windows;

[SupportedOSPlatform("windows")]
public sealed class CertificateAuthorityJournal(Func<string?> productType, string source) : IJournal
{
    // Test the local CA service, its active configuration and Security metadata before any sample.
    public Role Inspect()
    {
        var product = productType();
        string? name = null;
        var role = Inspect(product, source, () => NativeServiceState.Query("CertSvc"), () => name = ActiveName(), CheckAccess);
        if (product != "LanmanNT" || role.Status != "available") return role;
        var settings = CertificateAuthoritySettings.Read(name!);
        return ActiveName() == name ? role with { Settings = settings } : new("changed");
    }

    internal static Role Inspect(string? product, string sourceId, Func<string> service, Func<string?> activeName, Action checkAccess)
    {
        if (product is not ("ServerNT" or "LanmanNT")) return new("unconfirmed");
        var state = service();
        if (state != "running") return new(state == "unknown" ? "unavailable" : state);
        var active = activeName();
        if (!ValidName(active)) return new("unconfirmed");
        checkAccess();
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(sourceId + "\n" + active));
        return new("available", Convert.ToHexStringLower(hash));
    }

    private static bool ValidName(string? name) => !string.IsNullOrWhiteSpace(name) && !name.Contains('\\');

    private static string? ActiveName()
    {
        using var config = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\CertSvc\Configuration");
        if (config?.GetValue("Active") is not string active || !ValidName(active)) return null;
        using var authority = config.OpenSubKey(active);
        return authority is null ? null : active;
    }

    private static void CheckAccess()
    {
        // Opening a local query checks read access without fetching any record during the probe.
        using var access = new EventLogReader(new EventLogQuery(Channel, PathType.LogName, "*"));
    }

    public Boundary Head()
    {
        var info = EventLogSession.GlobalSession.GetLogInformation(Channel, PathType.LogName);
        using var reader = new EventLogReader(new EventLogQuery(Channel, PathType.LogName, "*")) { BatchSize = 1 };
        using var first = reader.ReadEvent();
        return new(first?.RecordId, first?.TimeCreated?.ToUniversalTime(), info.CreationTime?.ToUniversalTime());
    }

    public IEnumerable<Entry> Read(DateTimeOffset from, DateTimeOffset to)
    {
        static string Utc(DateTimeOffset stamp) => stamp.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture);
        var filter = $"*[System[Provider[@Name='{Provider}'] and (EventID=4882 or EventID=4885) " +
            $"and TimeCreated[@SystemTime>='{Utc(from)}' and @SystemTime<='{Utc(to)}']]]";
        var local = IPGlobalProperties.GetIPGlobalProperties();
        var fqdn = local.HostName + "." + local.DomainName;
        using var reader = new EventLogReader(new EventLogQuery(Channel, PathType.LogName, filter)
            { ReverseDirection = true }) { BatchSize = 16 };
        while (true)
        {
            using var entry = reader.ReadEvent();
            if (entry is null) yield break;
            bool same = string.Equals(entry.MachineName, local.HostName, StringComparison.OrdinalIgnoreCase)
                || string.Equals(entry.MachineName, fqdn, StringComparison.OrdinalIgnoreCase);
            yield return new(entry.Id, entry.RecordId, entry.TimeCreated?.ToUniversalTime(), entry.LogName, entry.ProviderName, same);
        }
    }
}
