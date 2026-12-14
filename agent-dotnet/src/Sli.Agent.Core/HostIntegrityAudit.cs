using System.Globalization;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

public static class HostIntegrityAudit
{
    public const string Channel = "Security";
    public const string Provider = "Microsoft-Windows-Security-Auditing";
    public const string Header = "X-SLI-Host-Integrity-Audit";
    public const string CapabilityKey = "host_integrity_audit_v1";
    public const string Boot = "boot_configuration";
    public const string Integrity = "code_integrity";
    public const string Devices = "device_installation";
    public static readonly int[] EventIds = [4826, 5038, 6423, 6424];
    public static readonly string[] Groups = [Boot, Integrity, Devices];
    public static readonly string[] BootFields = ["KernelDebug", "TestSigning", "FlightSigning", "DisableIntegrityChecks"];
    public static readonly AuditRequirement IntegrityRequirement = new("system_integrity", "0cce9212-69ae-11d9-bed3-505054503030", 2);
    public static readonly AuditRequirement DeviceRequirement = new("pnp_activity", "0cce9248-69ae-11d9-bed3-505054503030", 1);

    public static bool Matches(int id, string? channel, string? provider) =>
        EventIds.Contains(id) && channel == Channel && string.Equals(provider, Provider, StringComparison.OrdinalIgnoreCase);

    // Observe only the subcategories associated with a live, explicit assignment.
    public static AuditRequirement[] ObserveDc(JsonObject? config)
    {
        if (config?["channels"]?[Channel]?.GetValue<bool>() == false || config?["allow_event_ids"] is not JsonArray ids) return [];
        bool Includes(int id) => ids.Any(item => item is JsonValue value && value.TryGetValue<int>(out var code) && code == id);
        return [.. Includes(5038) ? [IntegrityRequirement] : Array.Empty<AuditRequirement>(),
                .. Includes(6423) || Includes(6424) ? [DeviceRequirement] : Array.Empty<AuditRequirement>()];
    }

    public static AuditRequirement[] PreviouslyReported(JsonArray? observations) =>
        new[] { IntegrityRequirement, DeviceRequirement }
            .Where(item => observations?.OfType<JsonObject>().Any(row => row["subcategory"]?.ToString() == item.Name) == true).ToArray();

    public static string? Minimize(XElement root)
    {
        XNamespace ns = EventXml.Namespace;
        var system = root.Element(ns + "System");
        if (system is null) return null;
        string? Value(string name) => system.Element(ns + name)?.Value;
        var time = system.Element(ns + "TimeCreated")?.Attribute("SystemTime")?.Value;
        if (!int.TryParse(Value("EventID"), NumberStyles.None, CultureInfo.InvariantCulture, out int id)
            || !Matches(id, Value("Channel"), system.Element(ns + "Provider")?.Attribute("Name")?.Value)
            || !byte.TryParse(Value("Version"), NumberStyles.None, CultureInfo.InvariantCulture, out byte version)
            || !long.TryParse(Value("EventRecordID"), NumberStyles.None, CultureInfo.InvariantCulture, out long record)
            || record <= 0 || !Iso8601.TryParseUtc(time, out _)) return null;

        var computer = Value("Computer");
        if (computer is not { Length: > 0 and <= 255 } || computer.Any(character => !char.IsLetterOrDigit(character) && character is not ('-' or '.' or '_'))) return null;
        var keyword = Value("Keywords");
        var flags = keyword?.StartsWith("0x", StringComparison.OrdinalIgnoreCase) == true
            && ulong.TryParse(keyword.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var parsed) ? parsed : 0;
        var audit = (flags & 0x0030000000000000UL) switch
        {
            0x0020000000000000UL => DcDpapiAudit.Success,
            0x0010000000000000UL => DcDpapiAudit.Failure,
            _ => null,
        };
        var clean = new XElement(ns + "Event", new XElement(ns + "System",
            new XElement(ns + "Provider", new XAttribute("Name", Provider)),
            new XElement(ns + "EventID", id), new XElement(ns + "Version", version),
            audit is null ? null : new XElement(ns + "Keywords", audit),
            new XElement(ns + "TimeCreated", new XAttribute("SystemTime", time!)),
            new XElement(ns + "EventRecordID", record), new XElement(ns + "Channel", Channel),
            new XElement(ns + "Computer", computer)));

        // Event 5038 has a file path and PnP can carry instance identifiers and
        // account details. These do not leave the agent in this audit profile.
        var data = root.Element(ns + "EventData");
        if (version == 0 && data is not null)
        {
            string? Field(string name)
            {
                var fields = data.Elements(ns + "Data").Where(field => field.Attribute("Name")?.Value == name).Take(2).ToArray();
                return fields is [var field] && !field.HasElements ? field.Value : null;
            }

            var retained = new XElement(ns + "EventData");
            if (id == 4826)
                foreach (string key in BootFields)
                    if (Field(key) is { } value && value is ("%%1842" or "%%1843"))
                        retained.Add(new XElement(ns + "Data", new XAttribute("Name", key), value));
            if (id is 6423 or 6424 && Guid.TryParse(Field("ClassId"), out var classId) && classId != Guid.Empty)
                retained.Add(new XElement(ns + "Data", new XAttribute("Name", "ClassId"), classId.ToString("D")));
            if (retained.HasElements) clean.Add(retained);
        }
        return clean.ToString(SaveOptions.DisableFormatting);
    }
}
