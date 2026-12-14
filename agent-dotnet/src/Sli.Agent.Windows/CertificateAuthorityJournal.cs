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
        if (productType() != "ServerNT") return new("unconfirmed");
        var state = NativeServiceState.Query("CertSvc");
        if (state != "running") return new(state == "unknown" ? "unavailable" : state);
        using var config = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\CertSvc\Configuration");
        if (config?.GetValue("Active") is not string active || string.IsNullOrWhiteSpace(active) || active.Contains('\\'))
            return new("unconfirmed");
        using var authority = config.OpenSubKey(active);
        if (authority is null) return new("unconfirmed");
        // Opening a local query checks read access without fetching any record during the probe.
        using var access = new EventLogReader(new EventLogQuery(Channel, PathType.LogName, "*"));
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(source + "\n" + active));
        return new("available", Convert.ToHexStringLower(hash));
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
