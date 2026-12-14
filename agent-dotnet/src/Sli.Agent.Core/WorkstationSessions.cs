using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

public static class WorkstationSessions
{
    public const string Header = "X-SLI-Workstation-Sessions";
    public const string Capability = "workstation_sessions_v1";
    public const string Group = "session_connections";
    public const string Family = "logons";
    public static readonly int[] EventIds = [4778,4779];
    public static readonly AuditRequirement Requirement = new("other_logon", "0cce921c-69ae-11d9-bed3-505054503030", 1);
    public static bool Supported(JsonObject agent) => agent["machine_role"]?.ToString() == "workstation"
        && agent["rights_probe"]?["windows_product_type"]?.ToString() == "WinNT"
        && agent["rights_probe"]?[Capability]?.GetValue<bool>() == true;

    public static bool Matches(int id,string? channel,string? provider) =>
        id is 4778 or 4779 && channel == HostIntegrityAudit.Channel && provider == HostIntegrityAudit.Provider;

    public static string Kind(string? label) => label == "Console" ? "console"
        : label is { Length: >= 9 and <= 18 } && Regex.IsMatch(label,@"\ARDP-Tcp#[0-9]{1,10}\z",RegexOptions.CultureInvariant)
        ? "rdp_label" : "unknown";

    // Only a normalized label is retained. No identity, logon ID, client name or address.
    public static string? Minimize(XElement root)
    {
        XNamespace ns = EventXml.Namespace;
        var system = root.Element(ns+"System");
        string? Value(string key) => system?.Element(ns+key)?.Value;
        var time = system?.Element(ns+"TimeCreated")?.Attribute("SystemTime")?.Value;
        if (!int.TryParse(Value("EventID"),NumberStyles.None,CultureInfo.InvariantCulture,out int id)
            || !Matches(id,Value("Channel"),system?.Element(ns+"Provider")?.Attribute("Name")?.Value)
            || Value("Version")!="0" || Value("Computer") is not { Length: >0 and <=255 } machine
            || !long.TryParse(Value("EventRecordID"),NumberStyles.None,CultureInfo.InvariantCulture,out var record)
            || record<=0 || !Iso8601.TryParseUtc(time,out _)
            || Value("Keywords") is not { } keyword || !keyword.StartsWith("0x",StringComparison.OrdinalIgnoreCase)
            || !ulong.TryParse(keyword.AsSpan(2),NumberStyles.HexNumber,CultureInfo.InvariantCulture,out var flags)
            || (flags & 0x0030000000000000UL)!=0x0020000000000000UL) return null;
        var values=root.Elements(ns+"EventData").Elements(ns+"Data")
            .Where(field => field.Attribute("Name")?.Value is "SessionName" or "SessionKind").Take(2).ToArray();
        var kind=values is [var item] && !item.HasElements
            ? item.Attribute("Name")!.Value=="SessionName" ? Kind(item.Value)
                : item.Value is "rdp_label" or "console" ? item.Value : "unknown"
            : "unknown";
        return Render(id,record,time!,machine,kind);
    }

    public static string Render(int id,long record,string time,string machine,string kind)
    {
        XNamespace ns=EventXml.Namespace;
        return new XElement(ns+"Event",new XElement(ns+"System",
            new XElement(ns+"Provider",new XAttribute("Name",HostIntegrityAudit.Provider)),
            new XElement(ns+"EventID",id),new XElement(ns+"Version",0),
            new XElement(ns+"Keywords",DcDpapiAudit.Success),
            new XElement(ns+"TimeCreated",new XAttribute("SystemTime",time)),
            new XElement(ns+"EventRecordID",record),new XElement(ns+"Channel",HostIntegrityAudit.Channel),
            new XElement(ns+"Computer",machine)),
            new XElement(ns+"EventData",new XElement(ns+"Data",new XAttribute("Name","SessionKind"),
                kind is "rdp_label" or "console" ? kind : "unknown"))).ToString(SaveOptions.DisableFormatting);
    }
}
