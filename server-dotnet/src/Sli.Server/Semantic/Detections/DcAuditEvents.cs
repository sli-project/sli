using System.Net;
using System.Globalization;
using Sli.Agent.Core;
using System.Text.Json.Nodes;

namespace Sli.Server.Semantic.Detections;

// These events have meaning only on the admitted DC source, in the exact
// provider/channel pair. In particular, System 104 describes a *different*
// channel in its payload. Security clears already have their own QW rule.
internal static class DcAuditEvents
{
    internal sealed record Controller(string Proof, string Dns, string Sid, string Domain, string Netbios, string Account)
    {
        internal static Controller? Resolve(string proof, string registeredHost, string sourceName, long domainId)
        {
            if (proof.Length is 0 or > 1024 || domainId <= 0) return null;
            try
            {
                if (JsonNode.Parse(proof) is not JsonObject data || data.Number("domain_id") != domainId) return null;
                string dns = D.Text(data["dns"]), domain = D.Text(data["domain"]), sid = D.Text(data["sid"]);
                string name = dns.Split('.')[0], account = D.Text(data["account"]);
                var parts = sid.Split('-');
                if (parts.Length != 8 || !sid.StartsWith("S-1-5-21-", StringComparison.Ordinal)
                    || parts.Skip(4).Any(p => !uint.TryParse(p, NumberStyles.None, CultureInfo.InvariantCulture, out var n)
                        || n == 0 || n.ToString(CultureInfo.InvariantCulture) != p)) return null;
                bool Matches(string host) => Same(host, dns) || Same(host, name);
                if (Uri.CheckHostName(dns) != UriHostNameType.Dns || domain.Length == 0 || name.Length == 0
                    || !Same(dns, name + "." + domain) || !Same(account, name + "$")
                    || !Matches(registeredHost) || !Matches(sourceName)) return null;
                var controller = new Controller(proof, dns, sid, domain, D.Text(data["netbios"]), account);
                if (data["addresses"] is JsonArray addresses)
                    foreach (var value in addresses)
                        if (IPAddress.TryParse(D.Text(value), out var address))
                            controller.Addresses.Add(address.MapToIPv6());
                return controller;
            }
            catch (System.Text.Json.JsonException) { return null; }
            catch (ArgumentException) { return null; }
        }

        private static bool Same(string a, string b) => a.Length > 0 && a.Equals(b, StringComparison.OrdinalIgnoreCase);

        private HashSet<IPAddress> Addresses { get; } = [];
        internal HashSet<string> LocalReads { get; } = new(StringComparer.Ordinal);

        private bool AccountMatches(string sid, string name, string domain) =>
            (sid == Sid || sid == "S-1-5-18") && Same(name, Account)
            && (Same(domain, Domain) || Same(domain, Netbios));

        internal bool LocalLogon(JsonObject logon)
        {
            if (!Same(D.Text(logon["computer"]), Dns)
                || !AccountMatches(D.Text(logon["sid"]), D.Text(logon["account"]), D.Text(logon["domain"]))
                || D.Text(logon["workstation"]) is not ("" or "-") || D.Text(logon["conflict"]) == "yes") return false;
            string ip = D.Text(logon["ip"]), type = D.Text(logon["type"]);
            if (ip is "" or "-") return type == "5" || (type != "3" && D.Text(logon["session"]) == "3e7");
            return type is "3" or "5" && IPAddress.TryParse(ip, out var address)
                && (IPAddress.IsLoopback(address) || Addresses.Contains(address.MapToIPv6()));
        }

        internal bool OwnRead(DetectionRow row) =>
            row.Ref.Scope.PluginId == "sli.windows.ad-dc" && row.Ref.Kind == "core_event"
            && row.Get("DcSnapshot") == Proof && Same(row.Host, Dns) && Same(row.Get("NativeComputer"), Dns)
            && AccountMatches(row.Get("SubjectUserSid"), row.Get("SubjectUserName"), row.Get("SubjectDomainName"))
            && (Same(row.Get("ObjectType"), "secret") || Same(row.Get("ObjectType"), "%{bf967aae-0de6-11d0-a285-00aa003049e2}"))
            && (row.Get("BackupKeyGuid") != "" || row.Get("ObjectName").EndsWith(
                ",CN=System,DC=" + Domain.Replace(".", ",DC="), StringComparison.OrdinalIgnoreCase))
            && LocalReads.Contains(row.Ref.NativeId)
            && !OriginFields.Any(key => row.Get(key) is not ("" or "-"));

        internal static readonly string[] OriginFields = ["LogonType", "SourceAddress", "SourceIp", "ClientName",
            "RemoteAddress", "IpAddress", "ClientAddress", "SourceNetworkAddress", "Workstation", "WorkstationName"];
    }

    internal const string Print = "qw.dc-printnightmare";
    internal const string NtlmV1 = "qw.dc-ntlmv1";
    internal const string Zerologon = "qw.dc-zerologon";
    private static readonly Rule VulnerableChannel = new(Zerologon, "Vulnerable Netlogon connection attempt (Zerologon)");
    internal const string Adws = "qw.dc-adws-client";
    internal const string BackupKey = "qw.dc-dpapi-backup-key";
    internal const string Shadow = "qw.dc-shadow-credentials";
    internal const string Admin = "qw.dc-adminsdholder";
    internal const string History = "qw.dc-sid-history";
    internal const string Laps = "qw.dc-laps-read";
    private const string Audit = "Microsoft-Windows-Security-Auditing";
    private const string Eventlog = "Microsoft-Windows-Eventlog";
    internal sealed record Rule(string Id, string Title, string Severity = "high");
    internal static readonly IReadOnlyDictionary<int, Rule> Events = new Dictionary<int, Rule>()
    {
        [4624] = new(NtlmV1, "Sign-in using obsolete NTLMv1"),
        [5827] = VulnerableChannel,
        [5828] = VulnerableChannel,
        [5829] = VulnerableChannel,
        [5830] = VulnerableChannel,
        [5831] = VulnerableChannel,
        [5156] = new(Adws, "New ADWS client"),
        [4662] = new(BackupKey, "Domain DPAPI backup key was read"),
        [4794] = new("qw.dc-dsrm-password", "DSRM administrator password reset attempted"),
        [104] = new("qw.dc-log-cleared", "Windows event log cleared"),
        [4702] = new("qw.dc-task-updated", "Scheduled task updated"),
        [1104] = new("qw.dc-security-log-full", "Security log full"),
        [1108] = new("qw.dc-eventlog-error", "Event logging service error"),
        [4612] = new("qw.dc-audit-loss", "Audit records lost"),
        [4621] = new("qw.dc-audit-recovery", "Recovery after audit failure"),
        [4906] = new("qw.dc-audit-fail-disabled", "CrashOnAuditFail disabled"),
        [4704] = new("qw.dc-right-assigned", "User right assigned"),
        [4705] = new("qw.dc-right-removed", "User right removed"),
        [4865] = new("qw.dc-forest-entry-added", "Trusted forest entry added"),
        [4866] = new("qw.dc-forest-entry-removed", "Trusted forest entry removed"),
        [4867] = new("qw.dc-forest-entry-changed", "Trusted forest entry changed"),
        [4907] = new("qw.dc-sacl-changed", "Object audit settings changed"),
        [4912] = new("qw.dc-user-audit-changed", "Per-user audit policy changed"),
        [4616] = new("qw.dc-time-changed", "System clock changed"),
    };
    private static bool PrintDriver(DetectionRow row)
    {
        if (row.EventId is 808 or 316)
            return row.Channel == DcCursor.PrintAdmin && row.Provider == "Microsoft-Windows-PrintService";
        var path = (row.EventId, row.Channel, row.Provider) switch
        {
            (4697, "Security", Audit) => row.Get("ServiceFileName"),
            (7045, "System", "Service Control Manager") => row.Get("ImagePath"),
            _ => ""
        };
        if (path.Length is 0 or > 1024 || path.Any(char.IsControl)) return false;
        path = path.Trim().Replace('/', '\\');
        // A service argument mentioning the spool directory is not its driver path.
        if (path.StartsWith('"'))
        {
            int end = path.IndexOf('"', 1);
            if (end < 0) return false;
            path = path[1..end];
        }
        else if (path.IndexOf(' ') is var space && space >= 0) path = path[..space];
        return ("\\" + path).Contains(@"\spool\drivers\", StringComparison.OrdinalIgnoreCase);
    }

    internal static readonly IReadOnlyDictionary<string, Rule> Rules = Events.Values.Distinct().Concat([
        new Rule(Print, "Suspicious print driver activity on a domain controller", "critical"),
        new Rule(Shadow, "Passwordless sign-in key added (Shadow Credentials)"),
        new Rule(Admin, "AdminSDHolder permissions changed", "critical"),
        new Rule(History, "SID history change or attempted addition", "critical"),
        new Rule(Laps, "LAPS password read", "medium")
    ]).ToDictionary(x => x.Id);

    internal static string Severity(string rule) => Rules.GetValueOrDefault(rule)?.Severity ?? "high";

    private static string? DirectoryRule(DetectionRow row)
    {
        if (Actor(row) is null || Label(row.Host) is null || Target(row) is not { } target) return null;
        if (row.EventId is 4765 or 4766) return History;
        if (row.EventId == 4662) return Laps;
        return row.Get("AttributeLDAPDisplayName").ToLowerInvariant() switch
        {
            "msds-keycredentiallink" when row.Get("ObjectClass").ToLowerInvariant() is "user" or "computer"
                && row.Get("OperationType") is "%%14674" or "Value Added" => Shadow,
            "ntsecuritydescriptor" when row.Get("OperationType") is not ("%%14675" or "Value Deleted")
                && System.Text.RegularExpressions.Regex.IsMatch(target,
                @"\ACN=AdminSDHolder,CN=System(?:,DC=[a-z0-9_-]+)+\z",
                System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant) => Admin,
            "sidhistory" => History,
            _ => null
        };
    }

    internal static (string Rule, string Reason)? Match(DetectionRow row)
    {
        if (row.Ref.Kind != "core_event" || row.Ref.Scope.PluginId != "sli.windows.ad-dc" ||
            row.Ref.Scope.CollectionScopeId != "")
            return null;

        if (PrintDriver(row)) return (Print, "dc_printnightmare");
        if (row.EventId is >= 5827 and <= 5831)
            return row.Channel == "System" && row.Provider.Equals("NETLOGON", StringComparison.OrdinalIgnoreCase)
                ? (Zerologon, "dc_zerologon") : null;
        if (row.Channel != (row.EventId == 104 ? "System" : "Security") ||
            row.Provider != (row.EventId is 104 or 1104 or 1108 ? Eventlog : Audit))
            return null;

        if (row.EventId is 5136 or 4765 or 4766 || row.EventId == 4662 && row.Get("LapsAttributeGuid") != "")
            return DirectoryRule(row) is { } id ? (id, id[3..].Replace('-', '_')) : null;
        if (!Events.TryGetValue(row.EventId, out var rule)) return null;
        if (rule.Id == NtlmV1 && !row.Get("LmPackageName").Equals("NTLM V1", StringComparison.OrdinalIgnoreCase))
            return null;
        // A 5156 alone is not a detection. Only the stateful producer can select a witness.
        if (row.EventId == 5156) return null;
        if (row.EventId == 4662 && Target(row) is null) return null;
        if (row.EventId == 104 && (Target(row) is not { } log || log.Equals("Security", StringComparison.OrdinalIgnoreCase)))
            return null;
        if (row.EventId == 4906 && D.Number(row.Fields?["CrashOnAuditFailValue"]) != 0) return null;
        if (row.EventId == 4616)
        {
            // Windows Time normally runs as LOCAL SERVICE. Older events lack the process field.
            string path = row.Get("ProcessName");
            if (row.Get("SubjectUserSid") == "S-1-5-19" && (path is "" or "-" ||
                path.EndsWith(@"\System32\svchost.exe", StringComparison.OrdinalIgnoreCase))) return null;
            if (!DateTimeOffset.TryParse(row.Get("PreviousTime"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var previous) ||
                !DateTimeOffset.TryParse(row.Get("NewTime"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var current) ||
                current == previous) return null;
        }
        return (rule.Id, rule.Id[3..].Replace('-', '_'));
    }

    private static string? Label(string value)
    {
        value = value.Trim();
        return value is "" or "-" || value.Length > 512 || value.Any(char.IsControl) ? null : value;
    }

    private static string? Client(DetectionRow row) =>
        Label(row.Get("WorkstationName")) ?? Label(row.Get("IpAddress"));

    private static string? Account(DetectionRow row) =>
        Label(row.Get("TargetUserName")) ?? Label(row.Get("TargetUserSid"));

    internal static string LogonEntity(DetectionRow row) => D.Hash(new JsonArray(row.Ref.Scope.Document,
        Client(row)?.ToUpperInvariant(), row.Get("TargetDomainName").ToUpperInvariant(),
        Account(row)?.ToUpperInvariant(), Client(row) is null || Account(row) is null ? row.Ref.NativeId : null));

    private static string? Actor(DetectionRow row) =>
        Label(row.Get("SubjectUserName")) ?? Label(row.Get("SubjectUserSid"));

    private static string? Target(DetectionRow row) => row.EventId switch
    {
        >= 5827 and <= 5831 => Label(row.Get("AccountName")),
        5136 => Label(row.Get("ObjectDN")),
        4765 or 4766 => Label(row.Get("TargetUserName")) ?? Label(row.Get("TargetSid")) ?? Label(row.Get("TargetUserSid")),
        4662 when Guid.TryParseExact(row.Get("LapsAttributeGuid"), "D", out var attribute) =>
            DcLapsAudit.ReadAttribute(row.Get("ObjectName"), row.Get("ObjectType"), row.Get("AccessMask"),
                row.Get("keywords"), row.Get("LapsAttributeGuid"), new HashSet<Guid> { attribute }) is not null
                ? Label(row.Get("ObjectName")) : null,
        4662 => DcBackupKeyAudit.ReadObject(row.Get("ObjectName"), row.Get("ObjectType"), row.Get("AccessMask"), row.Get("keywords"),
            Guid.TryParseExact(row.Get("BackupKeyGuid"), "D", out var id) ? new HashSet<Guid> { id } : null),
        104 => Label(row.Get("Channel")),
        4702 => Label(row.Get("TaskName")),
        4912 => Account(row) ?? Label(row.Get("TargetSid")),
        4704 or 4705 => Label(row.Get("TargetUserName")) ?? Label(row.Get("TargetSid")),
        4865 or 4866 or 4867 => Label(row.Get("TrustedDomainName")) ?? Label(row.Get("ForestRoot")) ?? Label(row.Get("DomainName")),
        4907 => Label(row.Get("ObjectName")),
        _ => null
    };

    // Populate the card from the same scoped, hash-matched event used to
    // authorize publication, never from a free-form value in the signal.
    internal static async Task ReadFacts(ISemanticSession session, JsonObject document, JsonObject strict, CancellationToken ct, PendingTaskProof? proof = null)
    {
        var policy = AttackPrecursors.Validate(document);
        var reference = DetectionRef.Read(document["evidence_refs"]!.AsArray().Single());
        var at = D.Time(document["occurred_at_utc"]);
        var evidence = proof?.Evidence ?? (await session.QueryAsync("""
            select event_id,source_xml from public.read_t109_native($1::jsonb,$2,$2)
            where native_id=$3 and sha256=$4
            """, ct, reference.Scope.Document, at, reference.NativeId, reference.Sha256)).Single();
        int kind = (int)evidence.Number("event_id");
        var data = DetectionNative.ShortDocument(reference.Scope, long.Parse(reference.NativeId, CultureInfo.InvariantCulture),
            kind, at, evidence.Text("source_xml")!);
        var row = new DetectionRow(reference, at, kind, data.Text("computer")!, data["fields"]!.AsObject())
        {
            Channel = data.Text("channel")!, Provider = data.Text("provider")!
        };
        var received = D.Time(document["received_at_utc"]);
        if (document.Text("rule_id") == Adws)
        {
            var witness = (await session.QueryAsync("""
                select case when burst_event=$1 then 'high' else 'medium' end as severity
                from public.adws_clients621 where (new_event=$1 or burst_event=$1) and address=$2::inet
                """, ct, long.Parse(reference.NativeId, CultureInfo.InvariantCulture), row.Get("SourceAddress"))).SingleOrDefault();
            if (witness?.Text("severity") is not { } severity ||
                !JsonNode.DeepEquals(AttackPrecursors.AdwsSignal(row, policy, received, severity), document))
                throw new InvalidDataException("adws_evidence_mismatch");
            strict["target_entity"] = row.Host;
            strict["source_ip"] = row.Get("SourceAddress");
            return;
        }
        var verified = AttackPrecursors.DetectEvents([row], received, policy);
        if (verified.Count != 1 || !JsonNode.DeepEquals(verified[0], document))
            throw new InvalidDataException("dc_audit_evidence_mismatch");
        if (kind == 4624)
        {
            if (Label(row.Get("WorkstationName")) is { } station) strict["source_host"] = station.ToUpperInvariant();
            else if (System.Net.IPAddress.TryParse(row.Get("IpAddress"), out var address)) strict["source_ip"] = address.ToString();
            if (Account(row) is { } account) strict["actor"] = account.ToUpperInvariant();
            return;
        }
        if (Label(row.Host) is { } host) strict["source_host"] = host;
        if (Actor(row) is { } actor) strict["actor"] = actor;
        if (Target(row) is { } target) strict["target_entity"] = target;
    }
}
