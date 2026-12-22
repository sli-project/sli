using System.Text.Json;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using Sli.Agent.Core;
using Sli.Server.Compatibility;

namespace Sli.Server.Storage.Direct;

// The importer projects an admitted native packet into bounded short fields.
// Packet identity is transient input to the database's provenance gate.
internal sealed record ShortEventRow(long EventId, DateTime Time, int Kind, string Layer,
    string? Actor, string? Target, string? Source, string Computer, long DomainId,
    string Method, string Outcome, IReadOnlyDictionary<string, string?> Fields, Guid? PacketId = null, int? PacketOrdinal = null)
{
    private static readonly EventStorageDefinition WorkstationDevice = new(6416, "Security",
        "Microsoft-Windows-Security-Auditing", "External device recognized", "fact", [
            new("DeviceId", ["DeviceId"], WorkstationsModule.DeviceFieldMaxBytes),
            new("DeviceDescription", ["DeviceDescription", "DeviceName"], WorkstationsModule.DeviceFieldMaxBytes),
            new("ClassName", ["ClassName"], WorkstationsModule.DeviceFieldMaxBytes),
            new("ClassId", ["ClassId", "ClassGuid", "ClassName"], WorkstationsModule.DeviceFieldMaxBytes),
            new("LocationInformation", ["LocationInformation"], WorkstationsModule.DeviceFieldMaxBytes),
        ]);

    internal static ShortEventRow? Create(long eventId, long domainId, JsonObject row, Direct4624Projection projection,
        long? serverId = null, bool workstation = false, IReadOnlySet<Guid>? backupKeys = null, IReadOnlySet<Guid>? lapsAttributes = null)
    {
        var catalog = EventStorageMeaning.Current;
        var meaning = workstation && projection.EventKind == WorkstationDevice.EventId
            && string.Equals(projection.Channel, WorkstationDevice.Channel, StringComparison.OrdinalIgnoreCase)
            && string.Equals(projection.Provider, WorkstationDevice.Provider, StringComparison.OrdinalIgnoreCase)
            ? WorkstationDevice : catalog.Find(projection);
        bool protection = workstation && (WorkstationPolicy.DefenderIds.Contains(projection.EventKind)
            || WorkstationPolicy.AppIds.Contains(projection.EventKind));
        if (protection)
        {
            if (!WorkstationPolicy.MatchesProtection(projection.EventKind, projection.Channel, projection.Provider)) return null;
            meaning = new EventStorageDefinition(projection.EventKind, projection.Channel, projection.Provider, "Workstation protection", "fact", [
                new("SourceFile", ["Path", "FilePath", "FileName", "File Name", "FullFilePath", "PackageName", "Process Name"], 512),
                new("ThreatName", ["Threat Name", "ThreatName"], 256),
                new("ActionError", ["Error Code", "ErrorCode"], 32),
                new("ActionStatus", ["Action Status", "ActionStatus"], 64)
            ]) { ActorFields = ["Detection User", "Remediation User", "TargetUser", "User", "UserName", "UserId", "$user_id"], ActorDomainFields = [] };
        }
        if (workstation && projection.EventKind == 4781 && meaning is not null)
            meaning = meaning with { TargetFields = ["NewTargetUserName", "TargetUserName", "TargetSid"] };
        bool session = WorkstationSessions.EventIds.Contains(projection.EventKind);
        if (session)
        {
            if (!workstation || !WorkstationSessions.Matches(projection.EventKind,projection.Channel,projection.Provider)
                || row["xml"] is not JsonValue text || !text.TryGetValue<string>(out var minimal)
                || minimal != WorkstationSessions.Minimize(EventXml.ParseBounded(minimal))) return null;
            meaning = new EventStorageDefinition(projection.EventKind,projection.Channel,projection.Provider,
                projection.EventKind == 4778 ? "Session reconnected" : "Session disconnected", "fact",
                [new("SessionKind",["SessionKind"],12)]);
        }
        // Folder audit events (4660/4663/4670) stay "not_collected" in the shared AD DC catalog
        // so AdDcModule ignores them, while workstation ingestion promotes them to "fact".
        if (workstation && meaning is not null && WorkstationFolderAudit.EventIds.Contains(meaning.EventId)
            && string.Equals(meaning.Channel, "Security", StringComparison.OrdinalIgnoreCase)
            && string.Equals(meaning.Provider, "Microsoft-Windows-Security-Auditing", StringComparison.OrdinalIgnoreCase))
            meaning = meaning with { Layer = "fact" };
        if (meaning is null || meaning.Layer == "not_collected") return null;
        int limit = catalog.Common.MaxLength;
        var data = new Dictionary<string, string>(projection.Data, StringComparer.Ordinal);
        if (workstation && projection.EventKind == 4781 && data.TryGetValue("NewTargetUserName", out var renamed))
            data["TargetUserName"] = renamed;
        if (session) data = data.Where(pair => pair.Key == "SessionKind" && pair.Value is "console" or "rdp_label" or "unknown")
            .ToDictionary(StringComparer.Ordinal);
        bool ldap = DcLdapAudit.Matches(projection.EventKind, projection.Channel, projection.Provider);
        bool certificates = DcKerberosCertificateAudit.Matches(projection.EventKind, projection.Channel, projection.Provider);
        bool dpapi = DcDpapiAudit.Matches(projection.EventKind, projection.Channel, projection.Provider);
        bool integrity = HostIntegrityAudit.EventIds.Contains(projection.EventKind);
        bool firewall = DcFirewallAudit.Matches(projection.EventKind, projection.Channel, projection.Provider);
        if (projection.EventKind == 5156)
        {
            if (workstation || row["xml"] is not JsonValue text || !text.TryGetValue<string>(out var minimal)
                || minimal != DcFirewallAudit.Minimize(EventXml.ParseBounded(minimal))) return null;
        }
        if (firewall)
        {
            if (row["xml"] is not JsonValue xmlValue || !xmlValue.TryGetValue<string>(out var minimized)
                || minimized != DcFirewallAudit.Minimize(EventXml.ParseBounded(minimized))) return null;
            data = data.Where(field => field.Key is "ErrorCode" or "Protocol" or "Direction").ToDictionary(StringComparer.Ordinal);
        }
        if (integrity)
        {
            if (row["xml"] is not JsonValue xmlValue || !xmlValue.TryGetValue<string>(out var minimized)
                || minimized != HostIntegrityAudit.Minimize(EventXml.ParseBounded(minimized))) return null;
            var permitted = projection.EventKind switch
            {
                4826 => HostIntegrityAudit.BootFields,
                6423 or 6424 => ["ClassId"],
                _ => [],
            };
            data = data.Where(field => permitted.Contains(field.Key)).ToDictionary(StringComparer.Ordinal);
        }
        if (ldap || certificates || dpapi) data.Clear();
        if (certificates && row["level"] is JsonValue level && level.TryGetValue<int>(out var severity))
        {
            if (severity == 2) data["$kdc_level"] = "2";
            if (severity == 3) data["$kdc_level"] = "3";
        }
        // This identity comes from System/Security, never from host EventData.
        data.Remove("$user_id");
        if (!ldap && !certificates && !dpapi && !integrity && !session && !firewall && row["user_id"] is JsonValue user && user.TryGetValue<string>(out var userId)) data["$user_id"] = userId;
        JsonObject? policy = null;
        string? template = null, templateCn = null, templateDisplay = null;
        string? machine = null, nativeComputer = null;
        data.Remove("$dfsr_sysvol");
        // UserData wraps named values in a provider namespace; the old generic
        // parser exposes only its top-level wrapper. Keep only named leaves.
        if (row["xml"] is JsonValue xml && xml.TryGetValue<string>(out var native)) {
            var root = EventXml.ParseBounded(native);
            if (protection)
                foreach (var field in root.Elements(XName.Get("UserData", EventXml.Namespace)).Descendants()
                    .Where(field => !field.HasElements && field.Name.LocalName is "FilePath" or "FileName" or "PackageName" or "TargetUser" or "UserId"))
                    data.TryAdd(field.Name.LocalName, field.Value);
            if (!workstation && projection.EventKind is 5136 or 5137 or 5141 or 6144 or 6145 or 1058)
                policy = GpoEventIdentity.Project(root, projection.EventKind, projection.Channel, projection.Provider);
            machine = Bound(root.Element(XName.Get("System", EventXml.Namespace))?.Element(XName.Get("Computer", EventXml.Namespace))?.Value, limit);
            if (projection.EventKind == 4662)
            {
                XNamespace win = EventXml.Namespace;
                if (root.Elements(win+"System").ToArray() is [var system] &&
                    system.Elements(win+"Computer").ToArray() is [var host] && !host.HasElements &&
                    host.Value == machine && host.Value.Equals(row["computer_name"]?.GetValue<string>(), StringComparison.OrdinalIgnoreCase))
                {
                    var leaves = root.Elements(win+"EventData").Elements(win+"Data").ToLookup(e => (string?)e.Attribute("Name"));
                    if (new[] { "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId" }.All(key =>
                        leaves[key].ToArray() is [var item] && !item.HasElements && item.Value == data.GetValueOrDefault(key)
                        && item.Value == Bound(item.Value, key == "SubjectLogonId" ? 64 : limit)))
                        nativeComputer = machine;
                }
            }
            if (ldap)
            {
                var (ip, type) = DcLdapAudit.Observe(root);
                if (ip is not null) data["$ldap_client_ip"] = ip;
                if (type is not null) data["$ldap_bind_type"] = type;
            }
            else if (!certificates && !dpapi && !integrity && !firewall)
            {
                foreach (var leaf in root.Elements(XName.Get("UserData", EventXml.Namespace))
                    .Descendants().Where(e => !e.HasElements))
                    data.TryAdd(leaf.Name.LocalName, leaf.Value);
            }
            // DFSR 4012 uses unnamed EventData parameters. Only explicit SYSVOL
            // evidence identifies that replica; a volume pause (2213) cannot.
            if (projection.EventKind == 4012 && projection.Channel == DcCursor.DfsReplication &&
                projection.Provider.Equals("DFSR", StringComparison.OrdinalIgnoreCase))
            {
                XNamespace ns = EventXml.Namespace;
                var entries = root.Elements(ns + "EventData").Elements(ns + "Data").Where(e => !e.HasElements);
                if (entries.Any(e => e.Value.Equals("SYSVOL Share", StringComparison.OrdinalIgnoreCase)
                    || e.Value.TrimEnd('\\').EndsWith(@"\SYSVOL\domain", StringComparison.OrdinalIgnoreCase)
                    || e.Value.TrimEnd('\\').EndsWith(@"\SYSVOL_DFSR\domain", StringComparison.OrdinalIgnoreCase)))
                    data["$dfsr_sysvol"] = "true";
            }
            if (!workstation && projection.EventKind is 5136 or 5137 or 5141)
                template = CertificateTemplateIdentity.Project(root, projection.EventKind, projection.Channel,
                    projection.Provider, data, out templateCn, out templateDisplay);
            if (projection.EventKind == 104 && projection.Channel.Equals("System", StringComparison.OrdinalIgnoreCase) &&
                projection.Provider.Equals("Microsoft-Windows-Eventlog", StringComparison.OrdinalIgnoreCase))
            {
                // System/Channel identifies the publishing log, not the log that was cleared.
                // Only its Eventlog UserData payload can establish the latter.
                XNamespace log = "http://manifests.microsoft.com/win/2004/08/windows/eventlog";
                var cleared = root.Elements(XName.Get("UserData", EventXml.Namespace)).Elements(log + "LogFileCleared")
                    .Elements(log + "Channel").Take(2).ToArray();
                data.Remove("Channel");
                if (cleared is [var observed] && !observed.HasElements) data["Channel"] = observed.Value;
            }
        }
        var rights = meaning.ReplicationRights.Where(g => ContainsGuid(data.GetValueOrDefault("Properties"), g)).ToArray();
        string? backupKeyGuid = null;
        Guid? lapsAttribute = null;
        if (meaning.ReplicationRights.Length > 0)
        {
            if (DcBackupKeyAudit.ReadObject(data.GetValueOrDefault("ObjectName"), data.GetValueOrDefault("ObjectType"),
                data.GetValueOrDefault("AccessMask"), projection.Keywords, backupKeys) is { } key)
            {
                if (Guid.TryParseExact(key, "D", out _)) backupKeyGuid = key;
                meaning = meaning with { Fields = [new("ObjectName", ["ObjectName"], 1024),
                    new("ObjectType", ["ObjectType"], 256), new("AccessMask", ["AccessMask"], 32),
                    new("SubjectLogonId", ["SubjectLogonId"], 64)], TargetFields = ["ObjectName"] };
            }
            else if ((lapsAttribute = DcLapsAudit.ReadAttribute(data.GetValueOrDefault("ObjectName"),
                data.GetValueOrDefault("ObjectType"), data.GetValueOrDefault("AccessMask"), projection.Keywords,
                data.GetValueOrDefault("Properties"), lapsAttributes)) is not null)
                meaning = meaning with { TargetFields = ["ObjectName"] };
            else if (rights.Length == 0) return null;
        }
        string computer = Bound(row["computer_name"]?.GetValue<string>(), limit)
            ?? throw new InvalidDataException("short_event_computer_missing");
        data["$computer"] = computer;
        data["$channel"] = projection.Channel;
        if (rights.Length > 0) data["$replication_rights"] = string.Join(',', rights);
        if (meaning.Fields.Any(f => f.Sources.Any(s => s.StartsWith("$task_", StringComparison.Ordinal))))
            TaskFields(data);
        if (meaning.EventId is 4870 or 4886 or 4887)
            CertificateFields(data, meaning);
        string? Pick(IEnumerable<string> keys, int length) => keys.Select(k => Bound(data.GetValueOrDefault(k), length))
            .FirstOrDefault(value => value is not null);
        string? Account(string[] keys, string[] domainKeys)
        {
            string? account = Pick(keys, limit);
            if (account is null || account.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase) || account.Contains('\\')) return account;
            string? domain = Pick(domainKeys, limit);
            return Bound(domain is null ? account : domain + "\\" + account, limit);
        }
        // JSON encodes the dimensions without delimiter collisions from host
        // strings. Null is distinct from zero; failure subcodes and encryption
        // are kept separately for the future daily-summary grouping key.
        string Dimensions(string[] keys, bool keywords = false)
        {
            var values = new Dictionary<string, string?>();
            foreach (string key in keys)
                if (Bound(data.GetValueOrDefault(key), 64) is { } value) values[key] = value;
            if (keywords && Bound(projection.Keywords, 64) is { } flags) values["keywords"] = flags;
            return JsonSerializer.Serialize(values);
        }
        var fields = meaning.Fields.ToDictionary(f => f.Name, f => Pick(f.Sources, f.MaxLength), StringComparer.Ordinal);
        string? changedSetting = null;
        if (protection && projection.EventKind is 5004 or 5007)
        {
            string? before = Pick(["Old Value", "OldValue"], 512);
            string? after = Pick(["New Value", "NewValue"], 512);
            changedSetting = DefenderSetting(before, after);
            fields = new() { ["OldValue"] = before, ["NewValue"] = after };
        }
        if (protection && projection.EventKind == 1117)
        {
            string? error = fields["ActionError"];
            if (fields["ActionStatus"]?.ToLowerInvariant() is "failed" or "failure" or "false"
                || error is not null && uint.TryParse(error.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? error[2..] : error,
                    System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture, out var code) && code != 0)
                fields["ActionFailed"] = "true";
        }
        // Only the signed packet context can attest a GUID, never native EventData.
        if (lapsAttribute is Guid attribute)
        {
            fields["ObjectName"] = Pick(["ObjectName"], 512);
            if (rights.Length == 0) fields.Remove("replication_rights");
            fields["LapsAttributeGuid"] = attribute.ToString("D");
        }
        if (backupKeyGuid is not null) fields["BackupKeyGuid"] = backupKeyGuid;
        if (projection.EventKind == 4662 && fields.ContainsKey("SubjectLogonId"))
        {
            if (nativeComputer is not null) fields["NativeComputer"] = nativeComputer;
            foreach (string key in new[] { "LogonType", "SourceAddress", "SourceIp", "ClientName", "RemoteAddress",
                "IpAddress", "ClientAddress", "SourceNetworkAddress", "Workstation", "WorkstationName" })
                if (data.TryGetValue(key, out var origin) && origin is not ("" or "-"))
                    fields[key] = Bound(origin, limit) ?? "unknown";
            if (rights.Length > 0) fields["replication_rights"] = string.Join(',', rights);
        }
        if (workstation && projection.EventKind == 4688)
            fields["ParentProcessName"] = Pick(["ParentProcessName", "CreatorProcessName"], 256);
        // Keep the admitted source identity with the short row. Readers must not
        // infer a provider from a numeric event kind or a server from host text.
        var method = JsonNode.Parse(Dimensions(catalog.Common.MethodFields))!.AsObject();
        method["$server_id"] = serverId;
        method["$channel"] = projection.Channel;
        method["$provider"] = projection.Provider;
        method["$machine_name"] = machine;
        if (policy is not null) method["$gpo"] = policy;
        if (template is not null) method["$certificate_template"] = template;
        if (templateCn is not null) method["$template_cn"] = templateCn;
        if (templateDisplay is not null) method["$template_display"] = templateDisplay;
        // A destination computer is an entity of 4648/4769 too. Daily groups
        // discard fields, so keep its admitted identity among the dimensions.
        var destination = projection.Entities.FirstOrDefault(e => e.Type=="asset" && e.Role=="target");
        if(!integrity && !session && !firewall && destination is not null && destination.NaturalKey.EnumerateRunes().Count()<=limit)
            method["$target_server"] = destination.NaturalKey;
        // Principal names must survive even when the display identity is a SID.
        // Keep conflicting client addresses too: choosing one would change a
        // password detector's decision. These are bounded dimensions, not XML.
        method["$principals"] = JsonSerializer.SerializeToNode(new[] {
            "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "TargetSid",
            "TargetUserSid", "TargetUserName", "TargetDomainName", "IpAddress",
            "ClientAddress", "SourceNetworkAddress", "Workstation", "WorkstationName"
        }.Where(data.ContainsKey).ToDictionary(k => k, k => Bound(data[k], limit)));
        // ObjectGUID wins the target column. Keep the admitted DN separately,
        // after certificate-template redaction.
        if (!workstation && projection.EventKind is 5136 or 5137 or 5139 or 5141)
        {
            var principals = method["$principals"]!.AsObject();
            principals["ObjectDN"] = Pick(["ObjectDN", "NewObjectDN"], 512);
            principals["ObjectClass"] = Pick(["ObjectClass"], limit);
        }
        string? target = Bound(changedSetting, limit) ?? Account(meaning.TargetFields ?? catalog.Common.TargetFields,
            meaning.TargetDomainFields ?? catalog.Common.TargetDomainFields);
        if (protection && projection.EventKind is 5001 or 5004 or 5007 or 5010 or 5012)
            target ??= machine;
        if (DcAuditPlan.ShareIds.Contains(projection.EventKind) && fields.GetValueOrDefault("ShareLocalPath") is { } sharePath)
            target = Bound(target is null ? sharePath : target + " · " + sharePath, limit);
        return new ShortEventRow(eventId, DirectEventTime.Utc(row["time_created"]!.GetValue<string>()), projection.EventKind,
            workstation && projection.EventKind == 4688 ? "fact" : meaning.Layer, Account(meaning.ActorFields ?? catalog.Common.ActorFields,
                meaning.ActorDomainFields ?? catalog.Common.ActorDomainFields),
            target, Pick(catalog.Common.SourceFields, limit), computer, domainId,
            method.ToJsonString(), Dimensions(catalog.Common.OutcomeFields, keywords: true), fields);
    }

    private static string? DefenderSetting(string? before, string? after)
    {
        static string? Exclusion(string? value)
        {
            const string prefix = @"\Exclusions\";
            int start = value?.IndexOf(prefix, StringComparison.OrdinalIgnoreCase) ?? -1;
            if (start < 0) return null;
            string item = value![(start + prefix.Length)..];
            int separator = item.LastIndexOf(" = ", StringComparison.Ordinal);
            return separator > 0 ? item[..separator] : item;
        }
        var removed = Exclusion(before);
        var added = Exclusion(after);
        if (added is not null && removed is null) return @"+ Exclusions\" + added;
        if (removed is not null && added is null) return @"− Exclusions\" + removed;
        // An old value alone cannot establish the current protection setting.
        return after;
    }

    private static bool ContainsGuid(string? properties, string guid)
    {
        if (properties is null) return false;
        int offset = 0;
        while ((offset = properties.IndexOf(guid, offset, StringComparison.OrdinalIgnoreCase)) >= 0)
        {
            int end = offset + guid.Length;
            if ((offset == 0 || !IsGuidCharacter(properties[offset - 1])) &&
                (end == properties.Length || !IsGuidCharacter(properties[end]))) return true;
            offset = end;
        }
        return false;
    }

    private static bool IsGuidCharacter(char c) => char.IsAsciiHexDigit(c) || c == '-';

    private static string? Bound(string? value, int length)
    {
        if (value is null) return null;
        value = PythonText.Strip(value);
        if (value is "" or "-" or "—") return null;
        // PostgreSQL text cannot contain NUL. Unicode runes prevent cutting a
        // surrogate pair; host text stays data and is never interpreted here.
        string result = string.Concat(value.EnumerateRunes().Where(r => r.Value != 0).Take(length).Select(r => r.ToString()));
        return result.Length == 0 ? null : result;
    }

    private static void CertificateFields(Dictionary<string, string> data, EventStorageDefinition meaning)
    {
        static string Clean(string text) => string.Concat(text.Where(c => !char.IsControl(c)));

        foreach (var field in meaning.Fields)
        {
            foreach (string source in field.Sources)
                if (data.TryGetValue(source, out var raw)) data[source] = Clean(raw);

            if (field.Name != "TemplateName" || field.Sources.Any(key => Bound(data.GetValueOrDefault(key), field.MaxLength) is not null)
                || !data.TryGetValue("Attributes", out var attributes)) continue;

            const string prefix = "CertificateTemplate:";
            foreach (var line in attributes.AsSpan().EnumerateLines())
            {
                var attribute = line.TrimStart();
                if (!attribute.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
                    || Bound(Clean(attribute[prefix.Length..].ToString()), field.MaxLength) is not { } name) continue;
                data[field.Name] = name;
                break;
            }
        }
    }

    private static void TaskFields(Dictionary<string, string> data)
    {
        foreach (string key in new[] { "$task_command", "$task_arguments", "$task_user" }) data.Remove(key);
        string? task = data.GetValueOrDefault("TaskContentNew") ?? data.GetValueOrDefault("TaskContent");
        if (string.IsNullOrWhiteSpace(task)) return;
        XElement root;
        try { root = EventXml.ParseBounded(task); }
        catch (EventXmlException) { throw new InvalidDataException("short_event_task_xml_invalid"); }
        XNamespace ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";
        if (root.Name != ns + "Task") throw new InvalidDataException("short_event_task_xml_invalid");
        var actions = root.Element(ns + "Actions");
        // The compact format has one field per task property; preserve all Exec
        // actions within its field bound, rather than selecting an arbitrary one.
        string Join(string name) => string.Join("; ", actions?.Elements(ns + "Exec").Elements(ns + name).Select(e => e.Value) ?? []);
        data["$task_command"] = Join("Command");
        data["$task_arguments"] = Join("Arguments");
        var principals = root.Element(ns + "Principals")?.Elements(ns + "Principal").ToArray() ?? [];
        string? context = (string?)actions?.Attribute("Context");
        var principal = context is null ? principals.SingleOrDefault() : principals.SingleOrDefault(p => (string?)p.Attribute("id") == context);
        data["$task_user"] = principal?.Element(ns + "UserId")?.Value ?? principal?.Element(ns + "GroupId")?.Value ?? "";
    }
}
