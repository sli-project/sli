using System.Globalization;
using System.Xml.Linq;
using Sli.Agent.Protocol;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Sli.Agent.Core;

public interface IBackupKeyAuditDiagnostics
{
    void RecordBackupKeyError(string? error);
}

public sealed class BackupKeyAuditException(string step, int result, string? type = null) : Exception
{
    public string Step { get; } = step;
    public int Result { get; } = result;
    public string ExceptionType { get; } = SafeType(type);

    public static string SafeType(string? type) => type is "COMException" or "DirectoryServicesCOMException"
        or "UnauthorizedAccessException" or "InvalidOperationException" or "SecurityException" or "RuntimeException" or "MethodException"
        or "Win32Exception" or "FileAuditNativeReadException" or "IOException" or "JsonException"
        or "InvalidDataException" or "AgentException" ? type : "Exception";
}

public sealed record LocalController(string Sid, string HostName, string NetbiosDomain);

public static class DcBackupKeyAudit
{
    // Match the entire DN. A marker inside another object's name, a nested
    // container or an arbitrary property must never widen the 4662 filter.
    public const string SecretPattern = @"\ACN=(BCKUPKEY_[a-z0-9_{}-]{1,128})(?: Secret)?,CN=System(?:,DC=[a-z0-9_-]+)+\z";
    private static readonly Regex Secret = new(
        SecretPattern,
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    public const string Inventory = "backup_key_guids";

    // Only the consent reconciliation pass may invoke this. Inventory refreshes
    // also run without consent and must never acquire ownership of an ACE.
    internal static string ApplyExisting(IWindowsAuditApi api, Guid[] keys, Func<string, int, string> apply,
        ref string step, out bool? enabled)
    {
        enabled = null;
        foreach (var id in keys.Distinct())
        {
            step = "SACL read";
            if (id == Guid.Empty) throw new InvalidDataException();
            string name = $"{DcAuditPlan.DpapiBackupKey}/{id:D}";
            var current = api.ReadDcSetting(name);
            if (current is not (0 or 1)) throw new InvalidDataException();
            // Use the same write-ahead journal and read-back as the container.
            // An existing matching ACE must stay unowned, even across restarts.
            step = "SACL write";
            string status = apply(name, current.Value);
            if (status != "ok") return status;
        }
        enabled = true;
        return "ok";
    }

    public static JsonObject? Setting(JsonObject? report) =>
        (report?["windows_audit"]?["dc_settings"] as JsonArray)?.OfType<JsonObject>()
            .FirstOrDefault(item => item["name"]?.ToString() == DcAuditPlan.DpapiBackupKey);

    public static JsonArray Report(IEnumerable<Guid> ids) =>
        new(ids.Distinct().Select(id => (JsonNode?)JsonValue.Create(id.ToString("D"))).ToArray());

    public static HashSet<Guid>? ReadInventory(JsonNode? node)
    {
        if (node is not JsonArray list) return null;
        var result = new HashSet<Guid>();
        foreach (var item in list)
            if (item is not JsonValue value || !value.TryGetValue<string>(out var text) || text.Length != 36
                || !Guid.TryParseExact(text, "D", out var id) || id == Guid.Empty || !result.Add(id)) return null;
        return result;
    }

    public static string? ReadObject(string? name, string? type, string? access, string? keywords,
        IReadOnlySet<Guid>? backupKeys = null)
    {
        if (name is not { Length: > 0 and <= 1024 } || string.IsNullOrWhiteSpace(type)
            || !Number(access, out ulong mask) || (mask & 0x110) == 0) return null;
        // Windows may render the class as an unresolved schema GUID.
        if (!type.Equals("secret", StringComparison.OrdinalIgnoreCase)
            && !Guid.TryParse(type.TrimStart('%'), out _)) return null;
        if (!string.IsNullOrEmpty(keywords) && (!Number(keywords, out ulong flags)
            || (flags & 0x0030000000000000UL) != 0x0020000000000000UL)) return null;
        // 4662 can render ObjectName as %{objectGUID}. Only an exact, observed
        // key identity qualifies. ObjectType and Properties are never identities.
        if (backupKeys is not null && name.Length is 36 or 38 or 39)
        {
            var token = name.AsSpan();
            if (token[0] == '%') token = token[1..];
            if (Guid.TryParseExact(token, token.Length == 36 ? "D" : "B", out var id)
                && id != Guid.Empty && backupKeys.Contains(id)) return id.ToString("D");
        }
        var match = Secret.Match(name);
        return match.Success && match.Groups[1].Length <= 128 ? match.Groups[1].Value : null;
    }

    private static readonly XNamespace Ns = EventXml.Namespace;

    // A network logon should never own the reserved LUID. Treat contradictory
    // 4624 evidence as a veto even if policy excludes the logon from the packet.
    internal static bool ConflictingLogon(string xml)
    {
        if (!xml.Contains("TargetLogonId", StringComparison.Ordinal)) return false;
        try
        {
            var root = EventXml.ParseBounded(xml);
            if (root.Element(Ns + "System")?.Element(Ns + "EventID")?.Value != "4624") return false;
            var fields = root.Elements(Ns + "EventData").Elements(Ns + "Data");
            return fields.Any(x => x.Attribute("Name")?.Value == "TargetLogonId" && Number(x.Value, out var id) && id == 0x3e7)
                && fields.Any(x => x.Attribute("Name")?.Value switch
                {
                    "LogonType" => x.Value != "5" && x.Value != "0",
                    "IpAddress" => x.Value is not ("" or "-" or "::1" or "127.0.0.1"),
                    _ => false
                });
        }
        catch (EventXmlException) { return true; }
    }

    // Only the reserved local SYSTEM session is eligible. Never infer locality from a machine name.
    internal static bool IsSelfRead(XElement root, Guid? matchedKey, LocalController? dc)
    {
        if (dc is null || string.IsNullOrEmpty(dc.Sid) || !Regex.IsMatch(dc.Sid, @"\AS-1-5-21-(?:[1-9][0-9]{0,9}-){3}[1-9][0-9]{0,9}\z")
            || dc.Sid.Split('-').Skip(4).Any(part => !uint.TryParse(part, out _))
            || string.IsNullOrWhiteSpace(dc.NetbiosDomain) || string.IsNullOrEmpty(dc.HostName)
            || Uri.CheckHostName(dc.HostName) != UriHostNameType.Dns || !dc.HostName.Contains('.')) return false;
        var system = root.Element(Ns + "System");
        var data = root.Element(Ns + "EventData");
        if (system is null || data is null || root.Elements().Count() != 2
            || system.Elements(Ns + "EventID").Count() != 1 || system.Elements(Ns + "Provider").Count() != 1
            || system.Elements(Ns + "Channel").Count() != 1 || system.Elements(Ns + "EventRecordID").Count() != 1
            || system.Elements(Ns + "Computer").Count() != 1 || system.Elements(Ns + "Keywords").Count() != 1
            || !dc.HostName.Equals(system.Element(Ns + "Computer")!.Value, StringComparison.OrdinalIgnoreCase)
            || !Number(system.Element(Ns + "Keywords")!.Value, out var flags)
            || (flags & 0x0030000000000000UL) != 0x0020000000000000UL) return false;

        var fields = new Dictionary<string, string>();
        foreach (var item in data.Elements())
        {
            var name = item.Attribute("Name")?.Value;
            if (item.Name != Ns + "Data" || item.HasElements || name is not ("SubjectUserSid" or "SubjectUserName"
                or "SubjectDomainName" or "SubjectLogonId" or "ObjectServer" or "ObjectType" or "ObjectName"
                or "OperationType" or "HandleId" or "AccessList" or "AccessMask" or "Properties"
                or "AdditionalInfo" or "AdditionalInfo2") || !fields.TryAdd(name, item.Value)) return false;
        }
        string? Field(string name) => fields.GetValueOrDefault(name);
        bool Same(string name, string value) => value.Equals(Field(name), StringComparison.OrdinalIgnoreCase);
        var host = dc.HostName.Split('.');
        if (Field("SubjectUserSid") != dc.Sid || !Same("SubjectUserName", host[0] + "$")
            || !Same("SubjectDomainName", dc.NetbiosDomain) || !Same("SubjectLogonId", "0x3e7")
            || !Same("ObjectType", "secret") || Field("ObjectServer") is not (null or "DS")
            || Field("AdditionalInfo") is not (null or "" or "-") || Field("AdditionalInfo2") is not (null or "" or "-")
            || !Number(Field("AccessMask"), out var mask) || mask is not (0x10 or 0x100 or 0x110)) return false;
        if (matchedKey.HasValue) return true;
        // ReadObject already matched the full DN. Restrict suppression to canonical local names.
        var dn = Field("ObjectName");
        var suffix = ",CN=System,DC=" + string.Join(",DC=", host.Skip(1));
        if (dn is null || !dn.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)) return false;
        var key = dn["CN=BCKUPKEY_".Length..^suffix.Length];
        if (key.EndsWith(" Secret", StringComparison.OrdinalIgnoreCase)) key = key[..^7];
        return key.Equals("P", StringComparison.OrdinalIgnoreCase) || key.Equals("PREFERRED", StringComparison.OrdinalIgnoreCase)
            || Guid.TryParseExact(key, "B", out var id) && id != Guid.Empty;
    }

    internal static bool Number(string? text, out ulong result) =>
        text?.StartsWith("0x", StringComparison.OrdinalIgnoreCase) == true
            ? ulong.TryParse(text.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out result)
            : ulong.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out result);
}
