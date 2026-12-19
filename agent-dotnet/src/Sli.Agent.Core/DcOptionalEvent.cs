using System.Globalization;
using System.Xml.Linq;

namespace Sli.Agent.Core;

// These operational logs may contain directory metadata or arbitrary record
// payloads. Build a fresh, minimal XML projection instead of copying a record.
public static class DcOptionalEvent
{
    public static string? Project(string xml, string channel)
    {
        XNamespace ns = EventXml.Namespace;
        var root = EventXml.ParseBounded(xml);
        if (channel == DcFirewallAudit.Channel)
            return EventXml.NativeChannel(root) == channel ? DcFirewallAudit.Minimize(root) : null;
        if (!DcCursor.Optional(channel) || root.Elements(ns + "System").Take(2).ToArray() is not [var system]) return null;
        XElement? Field(string key) => system.Elements(ns + key).Take(2).ToArray() is [var e] && !e.HasElements ? e : null;
        if (!int.TryParse(Field("EventID")?.Value, NumberStyles.None, CultureInfo.InvariantCulture, out int id)) return null;
        string? expected = (channel, id) switch {
            (DcCursor.PrintAdmin, 316 or 808) => "Microsoft-Windows-PrintService",
            (DcCursor.Laps, 10031 or 10043 or 10044) => "Microsoft-Windows-LAPS",
            (DcCursor.DnsAudit, >= 513 and <= 520) => "Microsoft-Windows-DNSServer",
            (DcCursor.Ntlm, 4022 or 4023 or 8001 or 8002 or 8003) => "Microsoft-Windows-NTLM",
            (DcCursor.Ntlm, 8004 or >= 4030 and <= 4033) => "Microsoft-Windows-Security-Netlogon",
            (DcCursor.AuthenticationPolicy, 105 or 106 or 305 or 306) => "Microsoft-Windows-Kerberos-Key-Distribution-Center",
            (DcCursor.SmbAudit, 3000 or 3021 or 3024 or 3025 or 3026 or 3027) => "Microsoft-Windows-SMBServer",
            _ => null
        };
        string? time = (string?)Field("TimeCreated")?.Attribute("SystemTime");
        if (!string.Equals((string?)Field("Provider")?.Attribute("Name"), expected, StringComparison.OrdinalIgnoreCase)
            || Field("Channel")?.Value != channel
            || expected is null
            || !long.TryParse(Field("EventRecordID")?.Value, NumberStyles.None, CultureInfo.InvariantCulture, out long record) || record < 1
            || time is null || time.Length > 48 || !DateTimeOffset.TryParse(time, CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
            return null;
        var safe = new XElement(ns + "System",
            new XElement(ns + "Provider", new XAttribute("Name", expected)),
            new XElement(ns + "EventID", id),
            new XElement(ns + "EventRecordID", record),
            new XElement(ns + "TimeCreated", new XAttribute("SystemTime", time)),
            new XElement(ns + "Channel", channel));
        static bool Name(string? value) => value is { Length: > 0 and <= 254 }
            && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_');
        if (Field("Computer")?.Value is string host && Name(host)) safe.Add(new XElement(ns + "Computer", host));
        var fields = new XElement(ns + "EventData");
        if (channel is DcCursor.DnsAudit or DcCursor.Ntlm)
        {
            var named = root.Elements(ns + "EventData").Elements(ns + "Data").ToLookup(e => (string?)e.Attribute("Name"));
            string? Single(string key) => named[key].Take(2).ToArray() is [var e] && !e.HasElements ? e.Value : null;
            if (channel == DcCursor.Ntlm)
            {
                // Keep evidence of the event, but never interpret unknown templates.
                // Missing, duplicate or malformed flags are not a negative SIGN observation.
                if (Field("Version")?.Value == "0")
                {
                    safe.Add(new XElement(ns + "Version", "0"));
                    void Host(string name)
                    {
                        if (Single(name)?.TrimStart('\\') is string value && Name(value)
                            && value.Any(char.IsAsciiLetterOrDigit) && value != "Null")
                            fields.Add(new XElement(ns + "Data", new XAttribute("Name", name), value));
                    }
                    if (id == 8004)
                    {
                        Host("SChannelName");
                        Host("WorkstationName");
                        foreach (string key in new[] { "UserName", "DomainName" })
                            if (Single(key) is { Length: > 0 and <= 256 } value && value is not ("-" or "Null")
                                && !string.IsNullOrWhiteSpace(value) && !value.Any(char.IsControl))
                                fields.Add(new XElement(ns + "Data", new XAttribute("Name", key), value));
                        if (uint.TryParse(Single("SChannelType"), NumberStyles.None, CultureInfo.InvariantCulture, out uint typeCode))
                            fields.Add(new XElement(ns + "Data", new XAttribute("Name", "SChannelType"), typeCode));
                    }
                    else if (id < 8001)
                    {
                        if (id is 4022 or 4023) Host("RemoteClientMachine");
                        else { Host("AccountMachine"); Host("ServerName"); }
                        if (Single("NegotiatedFlags") is { Length: > 0 and <= 10 } flags)
                        {
                            bool hex = flags.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
                            if (uint.TryParse(hex ? flags[2..] : flags, hex ? NumberStyles.AllowHexSpecifier : NumberStyles.None,
                                CultureInfo.InvariantCulture, out uint bits))
                                fields.Add(new XElement(ns + "Data", new XAttribute("Name", "NegotiatedFlags"),
                                    "0x" + bits.ToString("X8", CultureInfo.InvariantCulture)));
                        }
                    }
                }
            }
            else if (Single("Zone") is string zone && Name(zone))
                fields.Add(new XElement(ns + "Data", new XAttribute("Name", "Zone"), zone));
            if (channel == DcCursor.DnsAudit && id >= 515 && ushort.TryParse(Single("Type"), NumberStyles.None, CultureInfo.InvariantCulture, out var type))
                fields.Add(new XElement(ns + "Data", new XAttribute("Name", "Type"), type));
        }
        return new XElement(ns + "Event", safe, fields).ToString(SaveOptions.DisableFormatting);
    }
}
