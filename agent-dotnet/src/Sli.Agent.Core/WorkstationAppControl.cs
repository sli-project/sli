using System.Globalization;
using System.Text.Json.Nodes;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

// No paths, package names, identities, script text or publisher details cross this boundary.
public static class WorkstationAppControl
{
    public const string Header = "X-SLI-Workstation-App-Control";
    public const string Capability = "workstation_app_control_v1";
    public const string Request = "app_control_request";
    public const string Report = "app_control_report";
    public const int Limit = 64;
    public sealed record Log(string Key, string Channel, string Provider, int[] Ids);
    public sealed record Entry(string? Channel, string? Provider, int Id, long? Record, DateTimeOffset? Time, Guid? Activity,
        string? ProcessMatch = null, int? Version = null, int? Level = null);
    public sealed record Check(bool Enabled, string Owner, int[] Supported, bool? EnhancedLogging = null, int? Version = null);

    // 8039/8040 are Config CI decisions. Only use an ID on the channel linked by the local provider manifest.
    private const string AppLocker = "Microsoft-Windows-AppLocker";
    private const string CodeIntegrity = "Microsoft-Windows-CodeIntegrity";
    // Full journal filters are independent of summary leases.
    public static readonly Log[] JournalLogs = [
        new("exe", AppLocker + "/EXE and DLL", AppLocker, [8002, 8003, 8004]),
        new("script", AppLocker + "/MSI and Script", AppLocker, [8005, 8006, 8007, 8028, 8029]),
        new("execution", AppLocker + "/Packaged app-Execution", AppLocker, [8021, 8022]),
        new("deployment", AppLocker + "/Packaged app-Deployment", AppLocker, [8023, 8024, 8025]),
        new("integrity", CodeIntegrity + "/Operational", CodeIntegrity, [3076, 3077, 3089]),
    ];

    public static readonly Log[] Logs = [
        new("deployment", AppLocker + "/Packaged app-Deployment", AppLocker, [8023, 8039, 8040]),
        new("script", AppLocker + "/MSI and Script", AppLocker, [8029, 8039, 8040]),
        new("integrity", CodeIntegrity + "/Operational", CodeIntegrity, [3076, 3077, 3089]),
        new(WorkstationOutlookNtlm.Key, DcCursor.Ntlm, WorkstationOutlookNtlm.Provider, [4020, 4021]),
        new(WorkstationSmbClient.Key, WorkstationSmbClient.Channel, WorkstationSmbClient.Provider, [WorkstationSmbClient.Rejected]),
    ];

    public interface IJournal
    {
        Check Inspect(Log log);
        void Change(Log log, bool expected, bool enabled, int? version);
        IEnumerable<Entry> Read(Log log, int[] ids, DateTimeOffset start, DateTimeOffset end);
    }

    // The summary has separate consent from the full XML stream. Preserve exclusions on both sides.
    public static bool Allowed(WorkstationPolicy policy, Log log)
    {
        bool ntlm = log.Key == WorkstationOutlookNtlm.Key;
        if (ntlm && !WorkstationOutlookNtlm.ProcessAllowed(policy)) return false;
        string familyKey = ntlm || log.Key == WorkstationSmbClient.Key ? "logons" : "protection";
        var family = policy.Value["family_filters"]?[familyKey];
        static bool Contains(JsonNode? node, int id) => node is JsonArray ids && ids.Any(item => JsonRead.TryInteger(item, out var number) && number == id);
        return policy.FamilyEnabled(familyKey) && log.Ids.All(id => !Contains(policy.Value["deny_event_ids"], id)
            && !Contains(family?["deny_event_ids"], id)
            && (family?["allow_event_ids"] is null || Contains(family["allow_event_ids"], id)));
    }

    public static string Status(Log log, bool enabled, bool? enhanced, int[] supported, string command, bool matches)
    {
        if (log.Key == WorkstationSmbClient.Key)
        {
            if (!supported.SequenceEqual(log.Ids)) return "unsupported";
            if (!matches && command is "read" or "enable") return "changed";
        }
        if (log.Key == WorkstationOutlookNtlm.Key)
        {
            if (!supported.SequenceEqual(log.Ids)) return "unsupported";
            if (enhanced != true) return enhanced is null ? "policy_unknown" : "policy_disabled";
        }
        return !enabled ? "disabled" : supported.Length == 0 ? "unsupported"
            : command != "read" ? "available" : !matches ? "changed" : "read";
    }

    public static bool Uuid(JsonNode? node, out Guid id)
    {
        id = default;
        return JsonRead.TryString(node, out var text) && Guid.TryParseExact(text, "D", out id)
            && id != Guid.Empty && text == id.ToString("D");
    }

    public static bool RequestShape(JsonObject request, out int? version)
    {
        version = null;
        string[] fields = ["agent_id", "source_id", "revision", "log", "command", "lease",
            "challenge", "from_utc", "issued_at", "client_at", "event_ids"];
        if (request["log"]?.ToString() != WorkstationSmbClient.Key) return JsonRead.HasExactly(request, fields);
        return JsonRead.HasExactly(request, [.. fields, "event_version"])
            && WorkstationSmbClient.Version(request["event_version"], out version)
            && (request["command"]?.ToString() is "enable" or "read") == version.HasValue;
    }

    public static JsonObject? Collect(JsonObject request, string agent, string source, long revision, DateTimeOffset identityClock, DateTimeOffset now,
        WorkstationPolicy policy, IPacketSigner signer, IJournal journal, IDurableFiles files, string directory)
    {
        now = Iso8601.Truncate(now);
        if (!RequestShape(request, out var expectedVersion)
            || !JsonRead.TryString(request["agent_id"], out var registration) || registration != agent
            || !Uuid(request["agent_id"], out _) || !Uuid(request["source_id"], out _) || request["source_id"]!.ToString() != source
            || !JsonRead.TryInteger(request["revision"], out var expected) || revision != expected || revision < 1
            || !Uuid(request["challenge"], out _) || request["lease"] is not null && !Uuid(request["lease"], out _)
            || !Iso8601.TryParseUtc(request["issued_at"]?.ToString(), out var issued)
            || !Iso8601.TryParseUtc(request["client_at"]?.ToString(), out var sent) || sent != Iso8601.Truncate(identityClock)
            || (issued - sent).Duration() > TimeSpan.FromSeconds(90) || sent > now || now - sent > TimeSpan.FromMinutes(2)
            || !Iso8601.TryParseUtc(request["from_utc"]?.ToString(), out var from) || from > now
            || !JsonRead.TryString(request["log"], out var name) || Logs.SingleOrDefault(row => row.Key == name) is not { } log
            || !JsonRead.TryString(request["command"], out var command) || command is not ("probe" or "read" or "enable" or "restore")
            || command is "enable" or "restore" && request["lease"] is null
            || command is "read" or "enable" && !Allowed(policy, log)
            || request["event_ids"] is not JsonArray ids || !ValidateIds(log, ids, out var selected)
            || log.Key == WorkstationOutlookNtlm.Key && selected.Length == 1
            || (command is "read" or "enable") != (selected.Length > 0)) return null;

        if (from < now.AddHours(-24)) from = now.AddHours(-24);
        var events = new JsonArray();
        bool ntlm = log.Key == WorkstationOutlookNtlm.Key;
        bool smb = log.Key == WorkstationSmbClient.Key;
        var result = new JsonObject
        {
            ["observed_at"] = Iso8601.Format(now), ["from_utc"] = Iso8601.Format(from),
            ["channel"] = log.Channel, ["provider"] = log.Provider,
            ["enabled"] = null, ["owner"] = "unknown", ["management"] = "unknown",
            ["supported"] = new JsonArray(), ["status"] = "unavailable", ["events"] = events,
        };
        if (ntlm) result["enhanced_logging"] = null;
        if (smb) result["event_version"] = null;
        try
        {
            var check = journal.Inspect(log);
            bool Matches(Check state) => selected.SequenceEqual(log.Ids.Intersect(state.Supported))
                && (!smb || expectedVersion == state.Version && state.Version is >= 0 and <= byte.MaxValue);
            var manager = new AppControlLogManager(directory, files, journal);
            string management = manager.Reconcile(log, check, agent, source, request["lease"]?.ToString(),
                command == "enable" && (!Matches(check) || ntlm && check.EnhancedLogging != true) ? "probe" : command);
            result["management"] = management;
            if (command is "enable" or "restore") check = journal.Inspect(log);
            var supported = log.Ids.Intersect(check.Supported).ToArray();
            if (smb && check.Version is not (>= 0 and <= byte.MaxValue)) supported = [];
            result["supported"] = new JsonArray(supported.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
            result["enabled"] = check.Enabled;
            result["owner"] = check.Owner;
            if (ntlm) result["enhanced_logging"] = check.EnhancedLogging;
            if (smb && supported.Length == 1) result["event_version"] = check.Version;
            result["status"] = Status(log, check.Enabled, check.EnhancedLogging, supported, command, Matches(check));
            if (result["status"]!.ToString() == "read")
            {
                int inspected = 0;
                var seen = new HashSet<long>();
                foreach (var row in journal.Read(log, selected, from, now))
                {
                    if (++inspected > (ntlm ? WorkstationOutlookNtlm.ScanLimit : Limit) || events.Count == Limit)
                    { result["status"] = "partial"; break; }
                    if (row.Provider != log.Provider || row.Channel != log.Channel || !selected.Contains(row.Id)
                        || smb && (row.Version != expectedVersion || row.Level != WorkstationSmbClient.Error)
                        || row.Record is not { } record || record <= 0 || !seen.Add(record)
                        || row.Time is not { } time || time < from || time > now)
                    { result["status"] = "partial"; continue; }
                    var item = new JsonObject
                    {
                        ["id"] = row.Id, ["at"] = Iso8601.Format(time), ["record"] = record.ToString(CultureInfo.InvariantCulture),
                    };
                    if (ntlm)
                    {
                        if (row.ProcessMatch == "other") continue;
                        if (!WorkstationOutlookNtlm.IsMatch(row.ProcessMatch)) { result["status"] = "partial"; continue; }
                        item["process_match"] = row.ProcessMatch;
                    }
                    else if (!smb) item["activity"] = name == "integrity" && row.Activity is { } activity && activity != Guid.Empty
                        ? activity.ToString("D") : null;
                    events.Add(item);
                }
            }
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            result["status"] = e is UnauthorizedAccessException or System.Security.SecurityException ? "denied" : "unavailable";
            events.Clear();
        }
        var report = new JsonObject { ["request"] = request.DeepClone(), ["observation"] = result };
        return new JsonObject { [Report] = report, ["signature"] = Convert.ToBase64String(signer.Sign(CanonicalJson.ToBytes(report))) };
    }

    public static bool ValidateIds(Log log, JsonArray ids, out int[] selected)
    {
        if (ids.Count > log.Ids.Length) { selected = []; return false; }
        selected = log.Ids.Where(id => ids.Any(item => JsonRead.TryInteger(item, out var n) && n == id)).ToArray();
        if (ids.Count != selected.Length) return false;
        for (int i = 0; i < ids.Count; i++)
            if (!JsonRead.TryInteger(ids[i], out var n) || n != selected[i]) return false;
        return true;
    }
}
