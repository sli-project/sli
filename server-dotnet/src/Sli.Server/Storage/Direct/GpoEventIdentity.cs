using System.Globalization;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using Sli.Agent.Core;
using Sli.Server.Ad;

namespace Sli.Server.Storage.Direct;

// The directory object's ObjectGUID is not the policy GUID. Retain only the
// unambiguous policy keys from named native fields, before display truncation.
internal static class GpoEventIdentity
{
    internal static JsonObject? Project(XElement root, int id, string channel, string provider)
    {
        if (id == 1058 ? channel != "System" || !provider.Equals("Microsoft-Windows-GroupPolicy", StringComparison.OrdinalIgnoreCase)
            : id is not (5136 or 5137 or 5141 or 6144 or 6145) || channel != "Security"
              || !provider.Equals("Microsoft-Windows-Security-Auditing", StringComparison.OrdinalIgnoreCase)) return null;
        XNamespace ns = EventXml.Namespace;
        var fields = root.Elements(ns + "EventData").Elements(ns + "Data").ToLookup(e => (string?)e.Attribute("Name"));
        string? Single(string key) => fields[key].Take(2).ToArray() is [var e] && !e.HasElements ? e.Value : null;
        static bool ValidText(string? value) => value is { Length: > 0 and <= 256 } and not "-"
            && value.Trim() == value && !value.Any(char.IsControl);
        static bool Key(string value, out Guid guid) => Guid.TryParseExact(value, "B", out guid) && value.Length == 38 && guid != Guid.Empty;
        static bool Label(string text) => text is { Length: > 0 and <= 63 } && text.All(c => char.IsAsciiLetterOrDigit(c) || c == '-');
        static bool ErrorCode(string? text, out uint code) => uint.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out code);
        if (id is 5136 or 5137 or 5141)
        {
            if (!string.Equals(Single("ObjectClass"), "groupPolicyContainer", StringComparison.OrdinalIgnoreCase)
                || Single("ObjectDN") is not { Length: <= 512 } dn) return null;
            var parts = dn.Split(',');
            if (parts.Length < 4 || !parts[0].StartsWith("CN=", StringComparison.OrdinalIgnoreCase)
                || !Key(parts[0][3..], out var guid)
                || !parts[1].Equals("CN=Policies", StringComparison.OrdinalIgnoreCase)
                || !parts[2].Equals("CN=System", StringComparison.OrdinalIgnoreCase)
                || parts.Skip(3).Any(p => !p.StartsWith("DC=", StringComparison.OrdinalIgnoreCase) || !Label(p[3..]))) return null;
            string dns = string.Join('.', parts.Skip(3).Select(p => p[3..])).ToLowerInvariant();
            bool actor = ValidText(Single("SubjectUserName")) && ValidText(Single("SubjectDomainName"))
                && Single("SubjectUserSid") is { Length: <= 184 } sid && sid.StartsWith("S-1-", StringComparison.Ordinal)
                && sid != "S-1-0-0" && sid[4..].Split('-').All(p => p.Length > 0 && p.All(char.IsAsciiDigit));
            var policy = new JsonObject { ["ids"] = new JsonArray(guid.ToString("D")), ["domain"] = dns, ["actor"] = actor };
            if (id == 5136)
            {
                // Explicit null distinguishes ambiguous native input from older compact rows.
                policy["display_name"] = Guid.TryParse(Single("ObjectGUID"), out var objectId) && objectId != Guid.Empty
                    && string.Equals(Single("AttributeLDAPDisplayName"), "displayName", StringComparison.OrdinalIgnoreCase)
                    ? DomainChangeNames.DisplayText(Single("AttributeValue")) : null;
            }
            return policy;
        }
        if (id == 1058)
        {
            if (Single("FilePath") is not { Length: <= 1024 } path
                || path.Split('\\') is not ["", "", var server, var share, var dns, var folder, var key, var file]
                || !share.Equals("SYSVOL", StringComparison.OrdinalIgnoreCase)
                || !folder.Equals("Policies", StringComparison.OrdinalIgnoreCase) || !Key(key, out var guid)
                || !file.Equals("gpt.ini", StringComparison.OrdinalIgnoreCase)
                || !dns.Split('.').All(Label) || !server.Split('.').All(Label)
                || !server.Equals(dns, StringComparison.OrdinalIgnoreCase) && !server.EndsWith("." + dns, StringComparison.OrdinalIgnoreCase)
                || fields.Contains("ErrorCode") && (!ErrorCode(Single("ErrorCode"), out var code) || code == 0)) return null;
            return new JsonObject { ["ids"] = new JsonArray(guid.ToString("D")), ["domain"] = dns.ToLowerInvariant() };
        }
        if (!ErrorCode(Single("ErrorCode"), out var result) || (id == 6144) != (result == 0)
            || Single("GPOList") is not { Length: > 0 and <= 32768 } list) return null;
        // A batch result describes the list, never the cause of a failure.
        var tokens = list.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length == 0 || !Key(tokens[0], out _)) return null;
        var ids = new HashSet<string>();
        foreach (var token in tokens)
            if (Key(token, out var guid) && ids.Add(guid.ToString("D")) && ids.Count > 64) return null;
        return new JsonObject { ["ids"] = new JsonArray(ids.Select(s => (JsonNode?)s).ToArray()) };
    }
}
