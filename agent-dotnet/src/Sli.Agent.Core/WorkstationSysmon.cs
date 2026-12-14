using System.Globalization;
using System.Text.Json.Nodes;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

// A fixed, independently approved projection. It never enriches a Security 4688 row.
public static class WorkstationSysmon
{
    public const string Header = "X-SLI-Workstation-Sysmon";
    public const string Capability = "workstation_sysmon_v1";
    public const string Key = "sysmon_1";
    public const string Request = "workstation_sysmon_request";
    public const string Report = "workstation_sysmon_report";
    public const string Provider = "Microsoft-Windows-Sysmon";
    public const string Channel = "Microsoft-Windows-Sysmon/Operational";
    public const int EventId = 1;
    public const int Version = 5;
    public const int MaxEntries = 32;
    // Canonical JSON escapes non-ASCII. Even 32 paths of 512 UTF-8 bytes
    // must fit below the 64 KiB audit endpoint limit.
    public const int MaxBytes = 60 * 1024;
    public const int ScanLimit = 128;

    public sealed record Entry(long Record, DateTimeOffset At, string? Image, string? Process, string? Hashes);
    public interface IJournal
    {
        string Inspect();
        string Continuity(long after, DateTimeOffset since);
        IEnumerable<Entry> Read(long after, DateTimeOffset from, DateTimeOffset to);
    }

    public static bool KnownTemplate(string? template)
    {
        if (template is not { Length: > 0 and <= 32768 }) return false;
        try
        {
            var root = EventXml.ParseBounded(template);
            return root.Name.LocalName == "template" && new[] { "ProcessGuid", "Image", "Hashes" }.All(name =>
                root.Descendants().Where(field => field.Attribute("name")?.Value == name).Take(2).ToArray() is [var field]
                && field.Parent == root && field.Name == root.Name.Namespace + "data" && field.Attribute("count") is null
                && (field.Attribute("inType")?.Value == "win:UnicodeString"
                    || name == "ProcessGuid" && field.Attribute("inType")?.Value == "win:GUID"));
        }
        catch (EventXmlException) { return false; }
    }

    // The separate grant does not modify the list of Security events. Apply process
    // exclusions and the profile's rate ceiling to this source independently.
    public static int Limit(WorkstationPolicy policy)
    {
        if (!WorkstationAuditPlan.Allows(policy, "processes") || policy.Value["allow_event_ids"] is not JsonArray
            || policy.Value["deny_event_ids"] is JsonArray excluded && excluded.Any(n => n!.GetValue<int>() == EventId))
            return 0;
        var max = Math.Min(MaxEntries, policy.BatchSize);
        return JsonRead.TryInteger(policy.Value["rate_limits"]?["4688"], out var rate) ? Math.Min(max, (int)rate) : max;
    }

    public static bool Allowed(WorkstationPolicy policy, string image) => WorkstationExecutableEvidence.SafeLocalPath(image)
        && !image.Any(ch => char.IsControl(ch) || char.GetUnicodeCategory(ch) == UnicodeCategory.Format)
        && WorkstationsModule.ProcessAllowed(policy, image);

    public static (string Status, string? Value) Hash(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw == "-") return ("missing", null);
        if (raw.Length > 512 || raw.Any(char.IsControl)) return ("invalid", null);
        string? sha256 = null;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in raw.Split(','))
        {
            var parts = item.Trim(' ').Split('=');
            if (parts.Length != 2) return ("invalid", null);
            var algorithm = parts[0].ToUpperInvariant();
            int width = algorithm switch { "SHA256" => 64, "SHA1" => 40, "MD5" or "IMPHASH" => 32, _ => 0 };
            if (width == 0 || !seen.Add(algorithm) || parts[1].Length != width || !parts[1].All(char.IsAsciiHexDigit))
                return ("invalid", null);
            if (algorithm == "SHA256") sha256 = parts[1].ToLowerInvariant();
        }
        return sha256 is null ? ("other", null) : ("present", sha256);
    }

    public static bool Uuid(JsonNode? value) => JsonRead.TryString(value, out var text)
        && Guid.TryParseExact(text, "D", out var id) && id != Guid.Empty && text == id.ToString("D");

    public static bool Record(JsonNode? value, out long record)
    {
        record = 0;
        return JsonRead.TryString(value, out var text)
            && long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out record)
            && record >= 0 && text == record.ToString(CultureInfo.InvariantCulture);
    }

    public static bool ValidRequest(JsonObject request, string agent, string source, long revision,
        DateTimeOffset clientAt, WorkstationPolicy policy) =>
        JsonRead.HasExactly(request, "agent_id", "source_id", "revision", "challenge", "command", "issued_at",
            "client_at", "from_utc", "after", "anchor", "limit")
        && Uuid(request["agent_id"]) && request["agent_id"]!.ToString() == agent
        && Uuid(request["source_id"]) && request["source_id"]!.ToString() == source && Uuid(request["challenge"])
        && JsonRead.TryInteger(request["revision"], out var number) && number == revision && revision > 0
        && JsonRead.TryInteger(request["limit"], out var limit) && limit > 0 && limit == Limit(policy)
        && request["client_at"]?.ToString() == Iso8601.Format(clientAt)
        && Iso8601.TryParseUtc(request["issued_at"]?.ToString(), out var issued) && (clientAt - issued).Duration() <= TimeSpan.FromSeconds(90)
        && Iso8601.TryParseUtc(request["from_utc"]?.ToString(), out var from) && from <= issued
        && Record(request["after"], out var after)
        && (after == 0 ? request["anchor"] is null
            : Iso8601.TryParseUtc(request["anchor"]?.ToString(), out var anchor) && anchor >= from && anchor <= issued.AddSeconds(90))
        && (request["command"]?.ToString() == "read" || request["command"]?.ToString() == "probe" && after == 0);

    public static JsonObject? Collect(JsonObject request, string agent, string source, long revision, DateTimeOffset clientAt,
        DateTimeOffset now, WorkstationPolicy policy, IPacketSigner signer, IJournal journal)
    {
        now = Iso8601.Truncate(now);
        clientAt = Iso8601.Truncate(clientAt);
        if (!ValidRequest(request, agent, source, revision, clientAt, policy)
            || clientAt > now || now - clientAt > TimeSpan.FromMinutes(2)) return null;
        Record(request["after"], out var after);
        Iso8601.TryParseUtc(request["from_utc"]!.ToString(), out var from);
        Iso8601.TryParseUtc(request["anchor"]?.ToString(), out var anchor);
        var events = new JsonArray();
        var observation = new JsonObject
        {
            ["observed_at"] = Iso8601.Format(now), ["channel"] = Channel, ["provider"] = Provider,
            ["id"] = EventId, ["version"] = Version, ["events"] = events,
        };
        long cursor = after;
        int omitted = 0;
        bool more = false;
        string Inspect()
        {
            var status = journal.Inspect();
            if (status != "available" || request["command"]!.ToString() == "probe") return status;
            if (now < from) return "clock";
            var continuity = journal.Continuity(after, after == 0 ? from : anchor);
            if (continuity is not ("read" or "gap")) return "changed";
            var guids = new HashSet<Guid>();
            foreach (var item in journal.Read(after, from, now))
            {
                if (events.Count >= Limit(policy) || events.Count + omitted >= ScanLimit) { more = true; break; }
                if (item.Record <= cursor || item.At < from || item.At > now) throw new InvalidDataException();
                cursor = item.Record;
                anchor = Iso8601.Truncate(item.At);
                if (item.Image is null || !Allowed(policy, item.Image)
                    || !Guid.TryParseExact(item.Process, "B", out var process) && !Guid.TryParseExact(item.Process, "D", out process)
                    || process == Guid.Empty || !guids.Add(process)) { omitted++; continue; }
                var hash = Hash(item.Hashes);
                events.Add(new JsonObject
                {
                    ["record"] = cursor.ToString(CultureInfo.InvariantCulture), ["at"] = Iso8601.Format(anchor),
                    ["process_guid"] = process.ToString(), ["image"] = item.Image, ["sha256"] = hash.Value, ["hash_status"] = hash.Status,
                });
            }
            return continuity;
        }
        string state;
        try { state = Inspect(); }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            state = error is UnauthorizedAccessException or System.Security.SecurityException ? "denied" : "unavailable";
        }
        bool read = state is "read" or "gap";
        if (!read) events.Clear();
        observation["status"] = state;
        observation["cursor"] = read ? cursor.ToString(CultureInfo.InvariantCulture) : null;
        observation["anchor"] = read && cursor > 0 ? Iso8601.Format(anchor) : null;
        observation["omitted"] = read ? omitted : 0;
        observation["more"] = read && more;
        var report = new JsonObject { ["request"] = request.DeepClone(), ["observation"] = observation };
        var packet = new JsonObject
        {
            [Report] = report, ["signature"] = Convert.ToBase64String(signer.Sign(CanonicalJson.ToBytes(report))),
        };
        return CanonicalJson.Length(packet) <= MaxBytes ? packet : null;
    }
}
