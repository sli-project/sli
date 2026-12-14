using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Sli.Agent.Core;

// KB5064479. These are outgoing attempts. Neither the result nor the identity
// of a signed binary can be inferred from the NTLM client event.
public static class WorkstationOutlookNtlm
{
    public const string Header = "X-SLI-Workstation-Outlook-Ntlm";
    public const string Capability = "workstation_outlook_ntlm_v1";
    public const string Key = "outlook_ntlm";
    public const string Provider = "Microsoft-Windows-NTLM";
    public const int ScanLimit = 512;

    public static bool IsMatch(string? value) => value is "classic_name" or "classic_path" or "new_name" or "new_path"
        or "outlook_stem" or "olk_stem";

    // Per-process filters can require paths which this provider need not supply.
    // Do not read around such a restriction, even when a matching basename exists.
    internal static bool ProcessAllowed(WorkstationPolicy policy)
    {
        static bool Filtered(JsonNode? node) => node?["allow_process_paths"] is JsonArray { Count: > 0 }
            || node?["deny_process_paths"] is JsonArray { Count: > 0 };
        return policy.FamilyEnabled("processes") && !Filtered(policy.Value)
            && !Filtered(policy.Value["family_filters"]?["processes"]);
    }

    public static bool HasProcessField(string? template)
    {
        if (template is not { Length: > 0 and <= 32768 }) return false;
        try
        {
            var root = EventXml.ParseBounded(template);
            return root.Name.LocalName == "template"
                && root.Descendants().Where(field => field.Attribute("name")?.Value == "ProcessName")
                    .Take(2).ToArray() is [var field]
                && field.Parent == root && field.Name == root.Name.Namespace + "data"
                && field.Attribute("inType")?.Value == "win:UnicodeString"
                && field.Attribute("count") is null;
        }
        catch (EventXmlException) { return false; }
    }

    private const string Root = @"\A(?:[a-z]:|\\Device\\HarddiskVolume[0-9]+)\\Program Files";
    private const RegexOptions Options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking;
    private static readonly Regex Classic = new(Root + @"(?: \(x86\))?\\Microsoft Office\\root\\Office16\\outlook\.exe\z", Options);
    private static readonly Regex New = new(Root + @"\\WindowsApps\\Microsoft\.OutlookForWindows_[0-9]+(?:\.[0-9]+){3}_(?:x64|x86|arm64)_{1,2}8wekyb3d8bbwe\\olk\.exe\z", Options);

    // Only this fixed evidence code may enter the sample. Never retain a path,
    // command line, PID, target, account, or the contents of other event fields.
    public static string? Match(int id, int? version, int? level, string? process)
    {
        if (version != 0 || (id, level) is not ((4020, 4) or (4021, 3))
            || process is not { Length: > 0 and <= 512 } || string.IsNullOrWhiteSpace(process)
            || process is "-" or "Null" or "(NULL)" || process.Any(char.IsControl)) return null;
        // The 4021 example in KB5135557 shows a bare process name without
        // an extension. Keep this weaker evidence distinct from an .exe name.
        if (process.Equals("outlook", StringComparison.OrdinalIgnoreCase)) return "outlook_stem";
        if (process.Equals("olk", StringComparison.OrdinalIgnoreCase)) return "olk_stem";
        if (process.Equals("outlook.exe", StringComparison.OrdinalIgnoreCase)) return "classic_name";
        if (process.Equals("olk.exe", StringComparison.OrdinalIgnoreCase)) return "new_name";
        var name = process[(process.LastIndexOfAny(['\\', '/']) + 1)..];
        if (!name.Equals("outlook.exe", StringComparison.OrdinalIgnoreCase)
            && !name.Equals("olk.exe", StringComparison.OrdinalIgnoreCase)) return "other";
        if (!process.All(char.IsAscii)) return null;
        return Classic.IsMatch(process) ? "classic_path" : New.IsMatch(process) ? "new_path" : null;
    }
}
