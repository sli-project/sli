using System.Globalization;
using System.Net;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

public static class DcFirewallAudit
{
    public const string Header = "X-SLI-DC-Firewall-Audit";
    public const string Capability = "dc_firewall_audit_v1";
    public const string Policy = "firewall_policy";
    public const string Blocks = "firewall_blocks";
    public const string Operational = "firewall_operational";
    public const string SecurityProvider = "Microsoft-Windows-Security-Auditing";
    public const string OperationalProvider = "Microsoft-Windows-Windows Firewall With Advanced Security";
    public const string Channel = OperationalProvider + "/Firewall";

    private static readonly int[] RulePolicyIds = [4954, 4957, 4958];
    private static readonly int[] PolicyErrorIds = [5027, 5028];
    public static readonly int[] PolicyIds = [.. RulePolicyIds, .. PolicyErrorIds];
    public static readonly int[] BlockIds = [5157];
    public static readonly int[] OperationalIds = [2004, 2005, 2006, 2008, 2009, 2010, 2032, 2033, 2084, 2097];
    public static readonly int[] SecurityIds = [.. PolicyIds, .. BlockIds];
    public static readonly int[] EventIds = [.. SecurityIds, .. OperationalIds];
    public static readonly AuditRequirement Rules = new("mpssvc_rule_level_policy_change", "0cce9232-69ae-11d9-bed3-505054503030", 3);
    public static readonly AuditRequirement PolicyErrors = new("other_system_events", "0cce9214-69ae-11d9-bed3-505054503030", 2);
    public static readonly AuditRequirement RejectedConnections = new("filtering_platform_connection", "0cce9226-69ae-11d9-bed3-505054503030", 2);

    public static bool Group(string? value) => value is Policy or Blocks or Operational;

    public static bool Matches(int id, string? channel, string? provider) => channel switch
    {
        "Security" => SecurityIds.Contains(id) && string.Equals(provider, SecurityProvider, StringComparison.OrdinalIgnoreCase),
        Channel => OperationalIds.Contains(id) && string.Equals(provider, OperationalProvider, StringComparison.OrdinalIgnoreCase),
        _ => false
    };

    public static AuditRequirement[] Observe(JsonObject? config)
    {
        if (config?["channels"]?["Security"]?.GetValue<bool>() == false || config?["allow_event_ids"] is not JsonArray ids) return [];
        bool Has(int id) => ids.Any(node => node is JsonValue value && value.TryGetValue<int>(out var code) && code == id);
        return [.. RulePolicyIds.Any(Has) ? [Rules] : Array.Empty<AuditRequirement>(),
            .. PolicyErrorIds.Any(Has) ? [PolicyErrors] : Array.Empty<AuditRequirement>(),
            .. BlockIds.Any(Has) ? [RejectedConnections] : Array.Empty<AuditRequirement>()];
    }

    // Firewall templates contain network routes, application paths, authorization lists,
    // and account identities. Only the few typed observations below leave the source.
    public static string? Minimize(XElement root)
    {
        XNamespace ns = EventXml.Namespace;
        if (root.Elements(ns + "System").Take(2).ToArray() is not [var system]) return null;
        XElement? Field(string name) => system.Elements(ns + name).Take(2).ToArray() is [var item] && !item.HasElements ? item : null;
        var channel = Field("Channel")?.Value;
        var provider = Field("Provider")?.Attribute("Name")?.Value;
        var time = Field("TimeCreated")?.Attribute("SystemTime")?.Value;
        if (!int.TryParse(Field("EventID")?.Value, NumberStyles.None, CultureInfo.InvariantCulture, out int id)
            || !(Matches(id, channel, provider) || id == 5156 && channel == "Security" && provider == SecurityProvider) || !Iso8601.TryParseUtc(time, out _)
            || !long.TryParse(Field("EventRecordID")?.Value, NumberStyles.None, CultureInfo.InvariantCulture, out long record) || record <= 0)
            return null;
        var metadata = new XElement(ns + "System",
            new XElement(ns + "Provider", new XAttribute("Name", channel == Channel ? OperationalProvider : SecurityProvider)),
            new XElement(ns + "EventID", id),
            new XElement(ns + "TimeCreated", new XAttribute("SystemTime", time!)),
            new XElement(ns + "EventRecordID", record), new XElement(ns + "Channel", channel));
        if (Field("Computer")?.Value is { Length: > 0 and <= 254 } host
            && host.All(character => char.IsAsciiLetterOrDigit(character) || character is '.' or '-' or '_'))
            metadata.Add(new XElement(ns + "Computer", host));

        var fields = new XElement(ns + "EventData");
        var version = Field("Version")?.Value;
        if (id == 5156 || version == "0" || id == 5157 && version == "1")
        {
            if (id != 5156) metadata.Add(new XElement(ns + "Version", version));
            var named = root.Elements(ns + "EventData").Elements(ns + "Data").ToLookup(item => (string?)item.Attribute("Name"));
            string? Single(string name) => named[name].Take(2).ToArray() is [var item] && !item.HasElements ? item.Value : null;
            void Add(string name, object value) => fields.Add(new XElement(ns + "Data", new XAttribute("Name", name), value));
            if (id == 5156)
            {
                if (Single("Direction") != "%%14592" || Single("Protocol") != "6" || Single("DestPort") != "9389"
                    || Single("SourceAddress") is not { Length: > 0 and <= 45 } address || address.Contains('%')
                    || !IPAddress.TryParse(address, out var ip)
                    || !ushort.TryParse(Single("SourcePort"), NumberStyles.None, CultureInfo.InvariantCulture, out ushort port) || port == 0
                    || Single("Application") is not { Length: > 0 and <= 1024 } application || application.Any(char.IsControl)) return null;
                Add("Direction", "%%14592");
                Add("Protocol", 6);
                Add("DestPort", 9389);
                Add("SourceAddress", (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString());
                Add("SourcePort", port);
                Add("Application", application);
            }
            if (id == 5157)
            {
                var direction = Single("Direction");
                if (direction is "%%14592" or "%%14593") Add("Direction", direction);
                if (Single("Protocol") is { Length: >= 1 and <= 3 } digits && digits.All(char.IsAsciiDigit)
                    && byte.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out byte protocol)) Add("Protocol", protocol);
            }
            if (id is 2009 or 5027 or 5028 && Single("ErrorCode") is { Length: > 0 and <= 10 } error)
            {
                bool hex = error.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
                var digits = hex ? error[2..] : error;
                if (digits.Length > 0 && digits.All(hex ? char.IsAsciiHexDigit : char.IsAsciiDigit)
                    && uint.TryParse(digits, hex ? NumberStyles.AllowHexSpecifier : NumberStyles.None,
                        CultureInfo.InvariantCulture, out uint code)) Add("ErrorCode", code);
            }
        }
        return new XElement(ns + "Event", metadata, fields).ToString(SaveOptions.DisableFormatting);
    }
}
