using System.Globalization;
using System.Xml.Linq;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

// Only the two audit flags have meaning here. Never carry an opaque keyword
// value, provider data, an account, or a key identifier into durable storage.
public static class DcDpapiAudit
{
    public const string Group = "dpapi_activity";
    public const string Channel = "Security";
    public const string Provider = "Microsoft-Windows-Security-Auditing";
    public const string SupportHeader = "X-SLI-DC-DPAPI-Audit";
    public const string CapabilityKey = "dc_dpapi_audit_v1";
    public static readonly int[] EventIds = [4692, 4693];
    public const string Success = "0x0020000000000000";
    public const string Failure = "0x0010000000000000";
    private const string Unknown = "0x0000000000000000";
    private static readonly XNamespace Ns = EventXml.Namespace;

    public static bool Matches(int id, string? channel, string? provider) =>
        id is 4692 or 4693 && channel == Channel && string.Equals(provider, Provider, StringComparison.OrdinalIgnoreCase);

    public static string Render(int id, string? provider, byte? version, long? record, string? time, ulong keywords)
    {
        bool known = version == 0 && Matches(id, Channel, provider);
        var flags = (keywords & 0x0030000000000000UL) switch
        {
            0x0020000000000000UL => Success,
            0x0010000000000000UL => Failure,
            _ => Unknown,
        };
        // Keep a safe, filterable cursor anchor even for unsupported versions.
        return new XElement(Ns + "Event", new XElement(Ns + "System",
            new XElement(Ns + "Provider", new XAttribute("Name", known ? Provider : "")),
            new XElement(Ns + "EventID", id),
            new XElement(Ns + "Version", 0),
            new XElement(Ns + "Keywords", flags),
            new XElement(Ns + "TimeCreated", new XAttribute("SystemTime", time ?? "")),
            new XElement(Ns + "EventRecordID", record),
            new XElement(Ns + "Channel", Channel))).ToString(SaveOptions.DisableFormatting);
    }

    public static string? Minimize(XElement root)
    {
        var system = root.Element(Ns + "System");
        var time = system?.Element(Ns + "TimeCreated")?.Attribute("SystemTime")?.Value;
        string? Value(string key) => system?.Element(Ns + key)?.Value;
        if (system is null || Value("Channel") != Channel || Value("Version") != "0"
            || !int.TryParse(Value("EventID"), NumberStyles.None, CultureInfo.InvariantCulture, out int id)
            || !Matches(id, Channel, system.Element(Ns + "Provider")?.Attribute("Name")?.Value)
            || !long.TryParse(Value("EventRecordID"), NumberStyles.None, CultureInfo.InvariantCulture, out long record)
            || record <= 0 || !Iso8601.TryParseUtc(time, out _)) return null;
        var flags = Value("Keywords");
        ulong bits = flags?.StartsWith("0x", StringComparison.OrdinalIgnoreCase) == true
            && ulong.TryParse(flags.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var parsed)
            ? parsed : 0;
        return Render(id, Provider, 0, record, time, bits);
    }
}
