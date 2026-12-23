using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Sli.Gpo.SnapshotModel;
using static Sli.Server.Gpo.GpoJson;
using static Sli.Server.Gpo.GpoPolicyCard;

namespace Sli.Server.Gpo;

internal static class GpoSettings
{
    private const string Masked = "значение скрыто";
    private const string EfsPurposeOid = "1.3.6.1.4.1.311.10.3.4.1";
    private static readonly Dictionary<string, Guid> AuditGuidsByName = Metadata["audit_subcategories"]!.AsObject().ToDictionary(
        entry => entry.Value.Text("name"),
        entry => Guid.Parse($"0cce{entry.Key}-69ae-11d9-bed3-505054503030"),
        StringComparer.OrdinalIgnoreCase);
    private static readonly HashSet<Guid> KnownAuditGuids = AuditGuidsByName.Values.ToHashSet();
    private const RegexOptions SettingPattern = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking;
    private static readonly JsonNode SettingPresentation = Metadata["setting_presentation"]!;
    private static readonly Regex SecurityOptionsCategory = new(@"^security\s*options$", SettingPattern);
    private static readonly Regex HexBlob = new(@"\A(?:0x)?(?:[a-f0-9]{2}[\s:-]*){16,}\z", SettingPattern);
    private static readonly Regex EncodedBlob = new(@"\A[a-z0-9+/=\s]{32,}\z", SettingPattern);
    private static readonly Regex Sid = new(@"\AS-[0-9]+(?:-[0-9]+)+\z", SettingPattern);
    private static readonly Regex DistinguishedName = new(@"\A(?:CN|OU|DC)=", SettingPattern);
    private static readonly Regex Oid = new(@"\A[0-9]+(?:\.[0-9]+)+\z", SettingPattern);
    private static readonly Regex RegistryKeyName = new(@"\Akey\s*(?:name|path)\z", SettingPattern);
    private static readonly Regex SecurityValueName = new(@"\Asetting\s*(?:number|boolean|string)\z", SettingPattern);
    private static readonly Regex RegistryHive = new(@"\A(?:hklm|hkey_local_machine|hkcu|hkey_current_user|machine|user)\\", SettingPattern);
    private static readonly Regex CamelCase = new(@"([a-z0-9])([A-Z])", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    internal static bool IsTemplate(JsonObject row) => row.Text("path") == "Policy";

    internal static IEnumerable<JsonObject> VisibleRows(IReadOnlyList<JsonObject> rows)
    {
        var securityOptions = new Dictionary<JsonObject, JsonObject?>();
        foreach (var group in rows.Where(row => !IsTemplate(row) && SecurityOptionsCategory.IsMatch(row.Text("category")))
                     .GroupBy(row => (row.Text("side"), Extension: row["extension"]?.ToString(), OptionParent(row))))
        {
            var leaves = group.ToLookup(row => SettingKey(Leaf(row)));
            if (leaves.Contains("keyname") || leaves.Contains("keypath")) continue;
            var names = leaves["systemaccesspolicyname"].ToArray();
            var values = leaves["settingnumber"].Concat(leaves["settingboolean"]).Concat(leaves["settingstring"]).ToArray();
            foreach (var name in names)
            {
                var option = name.Copy();
                option["setting_name"] = name["value_display"]?.DeepClone();
                option["value_display"] = Hidden(Value(name)) ? JsonValue.Create(Masked)
                    : names.Length == 1 && values.Length == 1 ? values[0]["value_display"]?.DeepClone() : null;
                if (IsBinary(option)) option["value_display"] = null;
                securityOptions.Add(name, option);
            }
            foreach (var value in values) securityOptions.Add(value, null);
        }

        return rows.Where(row => !IsBinary(row))
            .Select(row => securityOptions.GetValueOrDefault(row, row))
            .OfType<JsonObject>()
            .Where(row => !Hidden(Value(row)) && !Hidden(row.Text("setting_name")))
            .Select(NormalizeEfsPurpose)
            .DistinctBy(VisibleIdentity);
    }

    private static JsonObject NormalizeEfsPurpose(JsonObject row)
    {
        if (IsTemplate(row) || Value(row) != "Encrypting File System" || SettingKey(row.Text("setting_name")) != "purpose") return row;
        var normalized = row.Copy();
        normalized["value_display"] = EfsPurposeOid;
        return normalized;
    }

    private static string OptionParent(JsonObject row)
    {
        string path = row["source_xml_path"]?.ToString() ?? row.Text("path");
        int separator = path.LastIndexOf('/');
        return separator >= 0 && separator < path.Length - 1 ? path[..separator] : path;
    }

    private static bool IsBinary(JsonObject row)
    {
        if (IsTemplate(row)) return false;
        string value = Value(row);
        if (value.Length == 0) return false;
        string category = row.Text("category");
        return HexBlob.IsMatch(value.Trim()) || Leaf(row) is "data" or "rawdata" or "binary"
            && (category.Contains("efs", StringComparison.OrdinalIgnoreCase)
                || category.Contains("certificate", StringComparison.OrdinalIgnoreCase) || EncodedBlob.IsMatch(value));
    }

    private static (string Side, string Category, string Name, string Path, string Value, string Principals) VisibleIdentity(JsonObject row)
    {
        // Compare presentation semantics without depending on the browser's locale.
        string side = row.Text("side");
        string category = row.Text("category");
        string name = row.Text("setting_name");
        string path = row.Text("path");
        string rawValue = Value(row);
        if (IsTemplate(row)) return (side, category, name, "", rawValue, "");
        string value = Sid.IsMatch(rawValue) || DistinguishedName.IsMatch(rawValue.Trim()) ? "" : rawValue;
        if (Hidden(name)) name = "";
        if (Hidden(path)) path = "";
        if (category == "AuditSetting")
        {
            // Audit names and GUIDs can name the same subcategory in different source extensions.
            if (AuditIdentity(name) is Guid guid) name = KnownAuditGuids.Contains(guid) ? guid.ToString("D") : "";
            else name = name.Trim();
            string mode = value.Trim().ToLowerInvariant() switch
            {
                "0" or "not configured" => "0", "1" or "success" => "1", "2" or "failure" => "2",
                "3" or "success and failure" or "success, failure" or "successandfailure" => "3",
                "4" or "no auditing" or "none" => "4", _ => value,
            };
            return (side, LabelKey("audit.category"), name, "", mode, "");
        }

        string key = SettingKey(name);
        string context = SettingKey(category) + SettingKey(path);
        string categoryLabel = category.Length == 0 ? LabelKey("settings") : CamelCase.Replace(category, "$1 $2");
        string nameLabel = CamelCase.Replace(name, "$1 $2");
        var known = SettingPresentation["security"]![key];
        string certificate = SettingPresentation["certificate"]!.Text(key);
        if (key == "options" && (context.Contains("efs") || context.Contains("certificat") || context.Contains("publickey")))
            certificate = "reports.gpo.security.certificate_options";
        bool securityOption = SecurityOptionsCategory.IsMatch(category);
        bool isKeyName = securityOption && RegistryKeyName.IsMatch(name);
        bool kerberos = category.Contains("kerberos", StringComparison.OrdinalIgnoreCase)
            || key is "maxclockskew" or "maxrenewage" or "maxserviceage" or "maxticketage" or "ticketvalidateclient";
        string principals = "";
        string normalizedXmlPath = path.Trim('/').ToLowerInvariant();
        string? firewallKey = normalizedXmlPath switch
        {
            "domainprofile/enablefirewall/value" or "domainprofile/enablefirewall" => "reports.gpo.registry.domain_firewall",
            "privateprofile/enablefirewall/value" or "privateprofile/enablefirewall" => "reports.gpo.registry.private_firewall",
            "publicprofile/enablefirewall/value" or "publicprofile/enablefirewall" => "reports.gpo.registry.public_firewall",
            _ => null,
        };
        if (firewallKey is not null)
        {
            categoryLabel = LabelKey("firewall_section");
            nameLabel = "\0" + firewallKey;
            path = "";
            known = new System.Text.Json.Nodes.JsonArray(firewallKey, "flag");
        }
        else if (category == "Registry" || isKeyName)
        {
            if (isKeyName) (path, value) = (value, "");
            known = SettingPresentation["registry"]![RegistryHive.Replace(path, "").ToLowerInvariant()];
            categoryLabel = LabelKey("registry");
            string leaf = path.Split('\\')[^1];
            nameLabel = name.Length != 0 && !RegistryKeyName.IsMatch(name) && !name.Contains('\\') ? name
                : leaf.Length != 0 ? leaf : LabelKey("registry_setting");
        }
        else if (category == "Account Policy")
        {
            known = SettingPresentation["account"]![Sli.Agent.Protocol.GpoPasswordPolicy.CanonicalName(name) ?? name] ?? known;
            categoryLabel = LabelKey(kerberos ? "security.kerberos" : "account_policy");
        }
        else if (category == "User Rights Assignment")
        {
            categoryLabel = LabelKey("user_rights");
            nameLabel = Sli.Agent.Protocol.GpoUserRights.CanonicalName(name) ?? nameLabel;
            path = "";
            principals = string.Join('\n', rawValue.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Distinct());
        }
        else if (category.Equals("Root Certificate Settings", StringComparison.OrdinalIgnoreCase))
            categoryLabel = LabelKey("root_certificate_settings");
        else if (context.Contains("efs") || context.Contains("encryptingfilesystem")) categoryLabel = LabelKey("security.efs");
        else if (kerberos) categoryLabel = LabelKey("security.kerberos");
        else if (securityOption)
        {
            categoryLabel = LabelKey("security_options");
            if (SecurityValueName.IsMatch(name)) nameLabel = LabelKey("value");
        }
        else if (name.ToLowerInvariant() is "" or "name" or "value" or "boolean" or "string" or "number" or "sid")
            nameLabel = string.Join(" / ", path.Split('/', StringSplitOptions.RemoveEmptyEntries).Select(part => CamelCase.Replace(part, "$1 $2")));

        if (known?[0] is { } label) nameLabel = "\0" + label.Text();
        else if (certificate.Length != 0) nameLabel = "\0" + certificate;
        if (nameLabel.Length == 0) nameLabel = categoryLabel;
        if (key == "purpose" && Oid.IsMatch(value))
            value = value == EfsPurposeOid ? LabelKey("security.efs") : "";
        string format = known?[1].Text() ?? (name.Equals("Boolean", StringComparison.OrdinalIgnoreCase) ? "flag" : "");
        return (side, categoryLabel, nameLabel, path, FormatValueKey(value, format), principals);
    }

    private static string SettingKey(string value) => string.Concat(value.Where(character => !char.IsWhiteSpace(character) && character is not ('_' or '-'))).ToLowerInvariant();
    private static string LabelKey(string key) => "\0reports.gpo." + key;

    private static string FormatValueKey(string value, string format)
    {
        if (format == "ldap_server")
            return value switch
            {
                "0" or "1" => LabelKey("ldap.none"),
                "2" => LabelKey("ldap.require_signing"),
                _ => value,
            };
        if (format == "ldap_client")
            return value switch
            {
                "0" => LabelKey("ldap.none"),
                "1" => LabelKey("ldap.negotiate_signing"),
                "2" => LabelKey("ldap.require_signing"),
                _ => value,
            };
        if (format is "flag" or "inverted")
            return value.ToLowerInvariant() switch
            {
                "true" or "1" => LabelKey(format == "inverted" ? "configured_disabled" : "configured_enabled"),
                "false" or "0" => LabelKey(format == "inverted" ? "configured_enabled" : "configured_disabled"),
                _ => value,
            };
        return format.Length != 0 && long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out long quantity)
            && quantity <= 9_007_199_254_740_991 ? $"\0{format}/{quantity.ToString(CultureInfo.InvariantCulture)}" : value;
    }

    internal static IEnumerable<JsonObject> RowsFor(IEnumerable<JsonObject> settings)
    {
        foreach (var group in settings.Where(row => row.Text("side") is "computer" or "user")
                     .GroupBy(row => (Side: row.Text("side"), Extension: row.Text("extension"))))
        {
            foreach (var row in group.Where(IsTemplate)) yield return Project(row);
            var rows = group.Where(row => !IsTemplate(row)).ToArray();
            foreach (var row in AuditRows(rows.Where(IsAudit).ToArray()))
                yield return row;
            foreach (var legacy in rows.Where(IsRegistry).GroupBy(row => Parent(row, InPath(row, "RegistrySetting") ? "RegistrySetting" : "SecurityOptions")))
                foreach (var row in LegacyRegistry(legacy.ToArray()))
                    yield return row;
            foreach (var legacy in rows.Where(IsAccount).GroupBy(row => Parent(row, "Account")))
                foreach (var row in LegacyAccounts(legacy.ToArray()))
                    yield return row;
            foreach (var legacy in rows.Where(IsLegacyRight).GroupBy(row => Parent(row, "UserRightsAssignment")))
                foreach (var row in Rights(legacy.ToArray()))
                    yield return row;

            foreach (var row in rows.Where(row => !IsAudit(row) && !IsRegistry(row) && !IsAccount(row) && !IsLegacyRight(row) && !MetadataRow(row)))
                yield return row.Text("category") == "Registry"
                    ? Registry(row, row.Text("path"), row.Text("setting_name"), row["value_display"])
                    : Project(row);
        }
    }

    private static bool MetadataRow(JsonObject row) => Leaf(row) is "blocked" or "admsetting" or "extension" || InPath(row, "Display");

    private static bool InPath(JsonObject row, string segment) =>
        row.Text("category").Equals(segment, StringComparison.OrdinalIgnoreCase)
        || row.Text("path").Split('/').Contains(segment, StringComparer.OrdinalIgnoreCase);

    private static string Parent(JsonObject row, string segment)
    {
        var parts = row.Text("path").Split('/');
        var index = System.Array.FindIndex(parts, part => part.Equals(segment, StringComparison.OrdinalIgnoreCase));
        return index < 0 ? segment : string.Join('/', parts.Take(index + 1));
    }

    private static bool IsAudit(JsonObject row) => InPath(row, "AuditSetting") || Leaf(row) is "subcategoryname" or "subcategoryguid";
    private static bool IsRegistry(JsonObject row) => InPath(row, "RegistrySetting") ||
        InPath(row, "SecurityOptions") && Leaf(row) is "keyname" or "settingnumber" or "settingboolean" or "settingstring";
    private static bool IsAccount(JsonObject row) => InPath(row, "Account");
    private static string Leaf(JsonObject row) => row.Text("setting_name").ToLowerInvariant();
    private static string Value(JsonObject row) => row.Text("value_display");
    private static bool HasMode(JsonObject row) => row["audit_mode"] is JsonValue value
        && value.TryGetValue<string>(out var mask) && mask is "0" or "1" or "2" or "3" or "4";

    private static Guid? AuditIdentity(string value)
    {
        if (Guid.TryParse(value, out var guid)) return guid;
        string name = value.Trim();
        if (name.StartsWith("Audit ", StringComparison.OrdinalIgnoreCase)) name = name["Audit ".Length..];
        return AuditGuidsByName.TryGetValue(name, out guid) ? guid : null;
    }

    private static bool IsLegacyRight(JsonObject row) => row.Text("category") != "User Rights Assignment"
        && InPath(row, "UserRightsAssignment");

    private static bool Hidden(string value) => value == Masked;

    private static IEnumerable<JsonObject> AuditRows(JsonObject[] rows)
    {
        var guids = rows.Where(row => Leaf(row) == "subcategoryguid").ToArray();
        var names = rows.Where(row => Leaf(row) == "subcategoryname").ToArray();
        var knownGuids = guids.Select(row => AuditIdentity(Value(row))).ToHashSet();
        // Historical leaves have no parent IDs. Pair only names that resolve to a collected GUID.
        var identities = guids.Concat(names.Where(row => AuditIdentity(Value(row)) is not Guid guid || !knownGuids.Contains(guid))).ToArray();
        var modes = rows.Where(row => Leaf(row) is "settingvalue" or "inclusionsetting").ToArray();
        foreach (var row in identities)
        {
            var result = Project(row);
            result["category"] = "AuditSetting";
            result["path"] = "AuditSetting";
            result["setting_name"] = Leaf(row) == "subcategoryguid" && Guid.TryParse(Value(row), out var guid)
                ? JsonValue.Create(guid.ToString("D")) : Bounded(row["value_display"]);
            result["value_display"] = HasMode(row) ? row["audit_mode"]!.DeepClone()
                : identities.Length == 1 && modes.Length == 1 ? Bounded(modes[0]["value_display"]) : null;
            yield return result;
        }
    }

    private static IEnumerable<JsonObject> LegacyRegistry(JsonObject[] rows)
    {
        var keys = rows.Where(row => Leaf(row) is "keypath" or "key" or "keyname").ToArray();
        var names = rows.Where(row => Leaf(row) == "valuename" || Leaf(row) == "name"
            && row.Text("path").EndsWith("/Value/Name", StringComparison.OrdinalIgnoreCase)).ToArray();
        var values = rows.Where(row => Leaf(row) is "value" or "number" or "string" or "data" or "valuedata"
            or "settingnumber" or "settingboolean" or "settingstring").ToArray();
        var labels = rows.Where(row => Leaf(row) is "name" or "policyname" or "displayname").Except(names).ToArray();
        if (keys.Length == 1 && names.Length <= 1 && labels.Length <= 1 && values.Length <= 1)
        {
            string key = Value(keys[0]);
            string name = names.Length == 1 ? Value(names[0]) : "";
            string label = labels.Length == 1 ? Value(labels[0]) : "";
            string path = name.Length == 0 ? key : key.TrimEnd('\\') + "\\" + name;
            JsonNode? value = values.Length == 1 ? Bounded(values[0]["value_display"]) : null;
            if (key == Masked || name == Masked || label == Masked)
            {
                path = "";
                label = "";
                value = JsonValue.Create(Masked);
            }
            else if (GpoSnapshotDocument.IsSensitiveField(path) || GpoSnapshotDocument.IsSensitiveField(label))
                value = JsonValue.Create(Masked);
            yield return Registry(keys[0], path, label, value);
            yield break;
        }
        // Retained paths have no indices. Keep fragments whose common parent is ambiguous.
        foreach (var row in rows.Where(row => !MetadataRow(row)))
            yield return Project(row);
    }

    private static JsonObject Registry(JsonObject row, string path, string name, JsonNode? value)
    {
        var result = Project(row);
        result["category"] = "Registry";
        result["path"] = Bounded(JsonValue.Create(path));
        result["setting_name"] = Bounded(JsonValue.Create(name.Length > 0 && !Hidden(name) ? name : path.Split('\\').Last()));
        result["value_display"] = Bounded(value);
        return result;
    }

    private static IEnumerable<JsonObject> LegacyAccounts(JsonObject[] rows)
    {
        var names = rows.Where(row => Leaf(row) == "name").ToArray();
        var values = rows.Where(row => Leaf(row) is "settingnumber" or "settingboolean" or "settingstring").ToArray();
        if (names.Length == 1 && values.Length <= 1 && Value(names[0]) != Masked)
        {
            var result = Project(names[0]);
            result["category"] = "Account Policy";
            result["path"] = "";
            result["setting_name"] = Bounded(names[0]["value_display"]);
            result["value_display"] = values.Length != 1 ? null : GpoSnapshotDocument.IsSensitiveField(Value(names[0]))
                ? JsonValue.Create(Masked) : Bounded(values[0]["value_display"]);
            yield return result;
            yield break;
        }
        foreach (var row in rows.Where(row => !MetadataRow(row)))
            yield return Project(row);
    }

    private static IEnumerable<JsonObject> Rights(JsonObject[] rows)
    {
        var rights = rows.Where(row => Leaf(row) == "name" && !InPath(row, "Member")).ToArray();
        var members = rows.Where(row => Leaf(row) == "name" && InPath(row, "Member")).ToArray();
        if (members.Length == 0)
            members = rows.Where(row => Leaf(row) == "sid" && InPath(row, "Member")).ToArray();

        foreach (var row in rights.Where(row => !Hidden(Value(row))))
        {
            var result = Project(row);
            result["category"] = "User Rights Assignment";
            result["path"] = Parent(row, "UserRightsAssignment");
            result["setting_name"] = Bounded(row["value_display"]);
            result["value_display"] = rights.Length == 1 ? Bounded(Combine(members)) : null;
            yield return result;
        }
        if (rights.Length != 1 || rights.Any(row => Hidden(Value(row))))
        {
            // Historical leaf paths have no indices. Duplicate member values were discarded by the collector.
            // Only associate members when the parent is unique.
            if (members.FirstOrDefault() is { } member)
            {
                var result = Project(member);
                result["category"] = "User Rights Assignment";
                result["path"] = Parent(member, "UserRightsAssignment");
                result["setting_name"] = "Members";
                result["value_display"] = Bounded(Combine(members));
                yield return result;
            }
        }
    }

    private static JsonNode? Combine(IEnumerable<JsonObject> rows)
    {
        var values = rows.Select(Value).Where(value => value.Length > 0).Distinct(StringComparer.Ordinal).ToArray();
        return values.Length == 0 ? null : JsonValue.Create(values.Any(Hidden) ? Masked : string.Join('\n', values.Order(StringComparer.Ordinal)));
    }

    internal static JsonObject Project(JsonObject row, params string[] extra)
    {
        string[] keys = ["id", "side", "extension", "category", "path", "setting_name", "value_display", "source_xml_path", .. extra];
        var setting = new JsonObject(keys.Where(row.ContainsKey).Select(key => KeyValuePair.Create(key, Bounded(row[key]))));
        if (row["source_state"]?["status"] is { } status) setting["source_status"] = Bounded(status);
        return setting;
    }
}
