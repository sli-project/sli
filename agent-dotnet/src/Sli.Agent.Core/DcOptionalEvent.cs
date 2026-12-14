using System.Globalization;
using System.Xml.Linq;

namespace Sli.Agent.Core;

// These two operational logs may contain directory metadata or arbitrary record
// payloads. Build a fresh, minimal XML projection instead of copying a record.
public static class DcOptionalEvent
{
    public static string? Project(string xml, string channel)
    {
        XNamespace ns = EventXml.Namespace;
        var root = EventXml.ParseBounded(xml);
        if (!DcCursor.Optional(channel) || root.Elements(ns + "System").Take(2).ToArray() is not [var system]) return null;
        XElement? Field(string key) => system.Elements(ns + key).Take(2).ToArray() is [var e] && !e.HasElements ? e : null;
        var expected = channel == DcCursor.Laps ? "Microsoft-Windows-LAPS" : "Microsoft-Windows-DNSServer";
        string? time = (string?)Field("TimeCreated")?.Attribute("SystemTime");
        if (!string.Equals((string?)Field("Provider")?.Attribute("Name"), expected, StringComparison.OrdinalIgnoreCase)
            || Field("Channel")?.Value != channel
            || !int.TryParse(Field("EventID")?.Value, NumberStyles.None, CultureInfo.InvariantCulture, out int id)
            || (channel == DcCursor.Laps ? id is not (10031 or 10043 or 10044) : id is < 513 or > 520)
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
        if (channel == DcCursor.DnsAudit)
        {
            var named = root.Elements(ns + "EventData").Elements(ns + "Data").ToLookup(e => (string?)e.Attribute("Name"));
            string? Single(string key) => named[key].Take(2).ToArray() is [var e] && !e.HasElements ? e.Value : null;
            if (Single("Zone") is string zone && Name(zone))
                fields.Add(new XElement(ns + "Data", new XAttribute("Name", "Zone"), zone));
            if (id >= 515 && ushort.TryParse(Single("Type"), NumberStyles.None, CultureInfo.InvariantCulture, out var type))
                fields.Add(new XElement(ns + "Data", new XAttribute("Name", "Type"), type));
        }
        return new XElement(ns + "Event", safe, fields).ToString(SaveOptions.DisableFormatting);
    }
}
