using System.Globalization;
using Sli.Agent.Core;
using System.Text.Json.Nodes;

namespace Sli.Server.Semantic.Detections;

// These events have meaning only on the admitted DC source, in the exact
// provider/channel pair. In particular, System 104 describes a *different*
// channel in its payload. Security clears already have their own QW rule.
internal static class DcAuditEvents
{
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

    internal const string Sacl = "qw.dc-sacl-changed";
    // One operation: the same computer, account and process, events this close (as migration 723).
    internal const int OperationGapSeconds = 15;

    internal static string SaclEntity(DetectionRow row) => D.Hash(new JsonArray(row.Ref.Scope.Document,
        row.Host.ToUpperInvariant(), row.Get("SubjectUserSid").ToUpperInvariant(),
        row.Get("SubjectUserName").ToUpperInvariant(), row.Get("ProcessName").ToLowerInvariant()));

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
        if (row.EventId == 4662 && (Target(row) is null || Label(row.Get("SubjectUserName")) is null)) return null;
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
        // The producer replaces the episode of an SACL signal with that of its operation,
        // which one event cannot reproduce; everything else must match the event.
        if (verified.Count == 1 && document.Text("rule_id") == Sacl)
            verified[0]!["episode_key"] = document.Text("episode_key");
        if (verified.Count != 1 || !JsonNode.DeepEquals(verified[0], document))
            throw new InvalidDataException("dc_audit_evidence_mismatch");
        if (kind == 4624)
        {
            if (Label(row.Get("WorkstationName")) is { } station) strict["source_host"] = station.ToUpperInvariant();
            else if (System.Net.IPAddress.TryParse(row.Get("IpAddress"), out var address)) strict["source_ip"] = address.ToString();
            if (Account(row) is { } account) strict["actor"] = account.ToUpperInvariant();
            return;
        }
        if (document.Text("rule_id") == BackupKey &&
            await BackupKeyClient(session, row, ct) is { } client)
            strict["source_ip"] = client;
        else if (Label(row.Host) is { } host) strict["source_host"] = host;
        if (Actor(row) is { } actor) strict["actor"] = actor;
        // An SACL change is one problem per operation, so its object is not part of the identity.
        if (document.Text("rule_id") != Sacl && Target(row) is { } target) strict["target_entity"] = target;
    }

    private static async Task<string?> BackupKeyClient(ISemanticSession session, DetectionRow read, CancellationToken ct)
    {
        if (read.Get("SubjectLogonId") is "" or "-" or "0x0" or "0" ||
            Label(read.Get("SubjectUserSid")) is null or "S-1-5-18" || Label(read.Get("SubjectDomainName")) is null)
            return null;

        // Use the agent's one-minute session window. Ambiguous logons leave the DC as source.
        var logons = await session.QueryAsync("""
            select l.ip_address
            from public.semantic_event_source355 r
            join public.semantic_event_source355 l on l.source_origin=r.source_origin
                and l.server_id=r.server_id and l.computer=r.computer and l.channel_id=r.channel_id
                and l.provider_name=r.provider_name and l.event_record_id<r.event_record_id
                and l.event_data_json->>'TargetLogonId'=r.event_data_json->>'SubjectLogonId'
            where r.id=$1 and r.normalized_hash=decode($2,'hex') and r.time_created_utc=$3 and r.event_id=4662
              and l.event_id=4624 and l.time_created_utc between $3 - interval '1 minute' and $3
              and l.event_data_json->>'LogonType'='3'
              and l.target_user_sid=r.subject_user_sid and lower(l.target_user_name)=lower(r.subject_user_name)
              and not exists (
                  select 1 from public.semantic_event_source355 b
                  where b.event_id=4608 and b.time_created_utc between $3 - interval '1 minute' and $3
                    and b.source_origin=r.source_origin and b.server_id=r.server_id
                    and b.computer=r.computer and b.channel_id=r.channel_id
                    and ((b.event_record_id>l.event_record_id and b.event_record_id<r.event_record_id)
                         or (b.time_created_utc>l.time_created_utc and b.time_created_utc<$3))
              )
            limit 2
            """, ct, long.Parse(read.Ref.NativeId, CultureInfo.InvariantCulture), read.Ref.Sha256, read.At);
        return logons.Count == 1 && System.Net.IPAddress.TryParse(logons[0].Text("ip_address"), out var address)
            && !System.Net.IPAddress.IsLoopback(address) ? address.ToString() : null;
    }
}
