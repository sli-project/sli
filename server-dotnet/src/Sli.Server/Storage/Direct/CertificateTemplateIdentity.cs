using System.Xml.Linq;
using Sli.Agent.Core;

namespace Sli.Server.Storage.Direct;

// 5136 is a fragment. The native class, not a DN substring or an
// attribute name, identifies a certificate template. No value is needed.
internal static class CertificateTemplateIdentity
{
    internal static string? Project(XElement root, string channel, string provider, Dictionary<string, string> data)
    {
        if (channel != "Security" || !provider.Equals("Microsoft-Windows-Security-Auditing", StringComparison.OrdinalIgnoreCase)) return null;
        XNamespace ns = EventXml.Namespace;
        var native = root.Elements(ns + "EventData").Elements(ns + "Data")
            .ToLookup(e => (string?)e.Attribute("Name"), StringComparer.OrdinalIgnoreCase);
        string? Single(string key) => native[key].Take(2).ToArray() is [var e] && !e.HasElements
            && (string?)e.Attribute("Name") == key ? e.Value : null;
        if (!native["ObjectClass"].Any(e => e.Value.Equals("pKICertificateTemplate", StringComparison.OrdinalIgnoreCase))) return null;

        // Ambiguous class declarations cannot vouch for a template or
        // authorize retaining arbitrary template contents as a description.
        data.Remove("AttributeValue");
        data.Remove("ObjectDN");
        data.Remove("ObjectName");
        if (!string.Equals(Single("ObjectClass"), "pKICertificateTemplate", StringComparison.OrdinalIgnoreCase)
            || root.Elements(ns + "System").Take(2).ToArray() is not [var system]
            || system.Elements(ns + "EventID").ToArray() is not [{ Value: "5136" }]
            || system.Elements(ns + "Channel").ToArray() is not [{ Value: "Security" }]
            || system.Elements(ns + "Provider").ToArray() is not [var publisher]
            || !string.Equals((string?)publisher.Attribute("Name"), provider, StringComparison.OrdinalIgnoreCase)) return null;

        bool Key(string name)
        {
            data.Remove(name);
            var text = Single(name);
            if (text is null || text.Length is not (36 or 38)
                || !Guid.TryParseExact(text, text.Length == 38 ? "B" : "D", out var guid) || guid == Guid.Empty) return false;
            data[name] = guid.ToString("D");
            return true;
        }

        data.Remove("AttributeLDAPDisplayName");
        data.Remove("OperationType");
        bool identity = Key("ObjectGUID") & Key("OpCorrelationID");
        string? attribute = Single("AttributeLDAPDisplayName");
        if (attribute is { Length: > 0 and <= 128 } && char.IsAsciiLetter(attribute[0])
            && attribute.All(c => char.IsAsciiLetterOrDigit(c) || c == '-'))
            data["AttributeLDAPDisplayName"] = attribute;
        string? operation = Single("OperationType");
        if (operation is "%%14674" or "%%14675")
            data["OperationType"] = operation;
        return identity && data.ContainsKey("AttributeLDAPDisplayName") && data.ContainsKey("OperationType")
            && Single("SubjectUserSid") is { Length: > 0 and <= 184 } sid && data.GetValueOrDefault("SubjectUserSid") == sid
            && ValidSid(sid)
            ? "confirmed" : "fragment";
    }

    // Parse the decimal SID without a dependency on Windows identity APIs.
    private static bool ValidSid(string sid)
    {
        var parts = sid.Split('-');
        return parts.Length is >= 4 and <= 18 && parts[0] == "S" && parts[1] == "1"
            && parts.Skip(2).All(p => p.Length > 0 && (p.Length == 1 || p[0] != '0') && p.All(char.IsAsciiDigit))
            && ulong.TryParse(parts[2], out var authority) && authority > 0 && authority < (1UL << 48)
            && parts.Skip(3).All(p => uint.TryParse(p, out _));
    }
}
