using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Xml.Linq;

namespace Sli.Agent.Core;

public sealed class DcLogonSessions(
    Func<ulong, DateTimeOffset, DateTimeOffset, long, string?>? lookup = null,
    Func<IEnumerable<IPAddress>>? addresses = null)
{
    private static readonly XNamespace Ns = EventXml.Namespace;
    // The observed burst starts within a second. Never extend proof on subsequent reads.
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(1);
    private sealed record Logon(DateTimeOffset At, long Record, string Host, string Sid, string Name,
        string Domain, string Type, string Address);
    private readonly Dictionary<ulong, Logon?> _latest = [];
    private readonly PriorityQueue<ulong, DateTimeOffset> _expiry = new();
    private long _lastRecord;
    private long _startup;

    internal void Clear()
    {
        _latest.Clear();
        _expiry.Clear();
        _lastRecord = 0;
        _startup = 0;
    }

    private static bool Stamp(XElement system, out DateTimeOffset at) =>
        DateTimeOffset.TryParseExact(system.Element(Ns + "TimeCreated")?.Attribute("SystemTime")?.Value,
            ["yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'", "yyyy-MM-dd'T'HH:mm:ss'Z'"],
            CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out at)
        && system.Elements(Ns + "TimeCreated").Count() == 1;

    internal void Observe(XElement root, int? code)
    {
        var system = root.Element(Ns + "System");
        if (system is null || !long.TryParse(system.Element(Ns + "EventRecordID")?.Value, out var record)
            || !Stamp(system, out var at)) { Clear(); return; }
        if (code == 4608 || record <= _lastRecord) Clear();
        if (code == 4608) _startup = record;
        _lastRecord = record;
        while (_expiry.TryPeek(out var id, out var time) && at - time > Window)
        {
            _expiry.Dequeue();
            if (!_latest.TryGetValue(id, out var value) || value is null || value.At <= time)
                _latest.Remove(id);
        }
        if (code != 4624) return;
        var logon = Parse(root, out var luid);
        if (luid == 0) { Clear(); return; }
        _latest[luid] = logon;
        _expiry.Enqueue(luid, at);
    }

    private static Logon? Parse(XElement root, out ulong luid)
    {
        luid = 0;
        var system = root.Element(Ns + "System");
        var fields = new Dictionary<string, string>();
        foreach (var item in root.Elements(Ns + "EventData").Elements(Ns + "Data"))
            if (item.HasElements || !fields.TryAdd((string?)item.Attribute("Name") ?? "", item.Value)) return null;
        string Get(string key) => fields.GetValueOrDefault(key, "");
        if (!DcBackupKeyAudit.Number(Get("TargetLogonId"), out luid) || system is null
            || root.Elements(Ns + "System").Count() != 1 || root.Elements(Ns + "EventData").Count() != 1
            || system.Elements().GroupBy(x => x.Name).Any(g => g.Count() > 1)
            || system.Element(Ns + "Provider")?.Attribute("Name")?.Value != DcDpapiAudit.Provider
            || system.Element(Ns + "Channel")?.Value != "Security" || system.Element(Ns + "EventID")?.Value != "4624"
            || !long.TryParse(system.Element(Ns + "EventRecordID")?.Value, out var record) || record <= 0
            || !Stamp(system, out var at)) return null;
        return new(at, record, system.Element(Ns + "Computer")?.Value ?? "", Get("TargetUserSid"),
            Get("TargetUserName"), Get("TargetDomainName"), Get("LogonType"), Get("IpAddress"));
    }

    internal bool Matches(XElement system, ulong luid, LocalController dc, string sid, string name)
    {
        if (!Stamp(system, out var at) || !long.TryParse(system.Element(Ns + "EventRecordID")?.Value, out var record))
            return false;
        try
        {
            if (!_latest.TryGetValue(luid, out var logon))
            {
                // Cache misses and errors for the burst too. A new 4624 always replaces them.
                _latest[luid] = null;
                _expiry.Enqueue(luid, at);
                if (lookup?.Invoke(luid, at - Window, at, record) is not { } xml) return false;
                logon = Parse(EventXml.ParseBounded(xml), out var found);
                if (found != luid) return false;
                _latest[luid] = logon;
            }
            const StringComparison ignoreCase = StringComparison.OrdinalIgnoreCase;
            if (logon is null || logon.Record <= _startup || logon.Record >= record || logon.At > at || at - logon.At > Window
                || !dc.HostName.Equals(logon.Host, ignoreCase) || logon.Sid != sid || !name.Equals(logon.Name, ignoreCase)
                || !dc.NetbiosDomain.Equals(logon.Domain, ignoreCase)
                    && !dc.HostName.Split('.', 2)[1].Equals(logon.Domain, ignoreCase)) return false;
            if (logon.Address is "" or "-") return logon.Type == "5" || luid == 0x3e7 && logon.Type == "0";
            if (!uint.TryParse(logon.Type, NumberStyles.None, CultureInfo.InvariantCulture, out _)
                || !IPAddress.TryParse(logon.Address, out var ip)) return false;
            ip = Normalize(ip);
            if (IPAddress.IsLoopback(ip)) return true;
            if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) return false;
            var local = addresses?.Invoke() ?? NetworkInterface.GetAllNetworkInterfaces()
                .SelectMany(n => n.GetIPProperties().UnicastAddresses.Select(a => a.Address));
            return local.Any(a => Normalize(a).Equals(ip));
        }
        catch (Exception error) when (error is not OperationCanceledException) { return false; }
    }

    private static IPAddress Normalize(IPAddress address) => address.IsIPv4MappedToIPv6
        ? address.MapToIPv4() : new IPAddress(address.GetAddressBytes());
}
