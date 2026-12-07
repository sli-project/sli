using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

public sealed record WorkstationSoftwareBatch(string Digest, IReadOnlyList<Sample> Samples);

public static partial class WorkstationSoftware
{
    public const string Channel = "workstation-software";
    public const string Capability = "workstation_software_v1";
    public const string ProfileNamesExtension = "workstation_profile_names";
    // Leave room in the signed packet for the collection header, envelope and bookmarks.
    public const int MaxBytes = WorkstationHardware.MaxBytes;
    private const int TextLimit = 512;
    private const int ProfileNameLimit = 256;
    private static readonly string[] TextFields = ["name", "version", "publisher", "location", "source_date"];

    [GeneratedRegex(@"\AS-1-5-21-(0|[1-9][0-9]{0,9})-(0|[1-9][0-9]{0,9})-(0|[1-9][0-9]{0,9})-(0|[1-9][0-9]{0,9})\z", RegexOptions.CultureInvariant)]
    private static partial Regex InteractiveSid();

    public static bool IsUserSid(string sid) => InteractiveSid().IsMatch(sid)
        && sid.Split('-').Skip(4).All(value => uint.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out _));

    public static IReadOnlyList<JsonObject> Build(JsonArray observations, DateTimeOffset checkedAt)
    {
        var scopes = BuildScopes(observations, out var profiles);
        return Split(scopes, profiles, checkedAt).Select(part => part.Snapshot).ToArray();
    }

    private static JsonArray BuildScopes(JsonArray observations, out Dictionary<string, string?> profiles)
    {
        profiles = new(StringComparer.Ordinal);
        var scopes = new SortedDictionary<string, JsonObject>(StringComparer.Ordinal);
        foreach (var source in observations.OfType<JsonObject>())
        {
            if (!JsonRead.TryString(source["scope"], out var scope) || !IsScope(scope) ||
                !JsonRead.TryString(source["status"], out var status) || !IsStatus(scope, status))
                continue;

            bool appx = scope.StartsWith("appx:", StringComparison.Ordinal);
            var rows = new SortedDictionary<string, JsonObject>(StringComparer.Ordinal);
            if (status == "complete" && source["entries"] is JsonArray entries)
            {
                foreach (var entry in entries.OfType<JsonObject>())
                {
                    if (!JsonRead.TryString(entry["id"], out var key) || string.IsNullOrEmpty(key)
                        || (Clean(entry["name"]) ?? (appx ? Clean(entry["package_name"]) : null)) is not { } name) continue;
                    var view = appx ? null : JsonRead.TryString(entry["view"], out var text) ? text : null;
                    if (!appx && view is not ("64" or "32")) continue;
                    // Preserve the whole registry key or package family for identity. Only
                    // the digest leaves the machine. Windows identifiers are case insensitive.
                    var normalizedKey = JsonValue.Create(key.ToUpperInvariant());
                    var id = Packets.Digest(appx ? normalizedKey : new JsonArray(normalizedKey, JsonValue.Create(view)));
                    var row = new JsonObject { ["id"] = id, ["view"] = view, ["name"] = name };
                    foreach (var field in TextFields.Skip(1))
                        row[field] = appx && field == "source_date" ? null : Clean(entry[field]);
                    row["msi"] = !appx && entry["msi"] is JsonValue flag && flag.TryGetValue<bool>(out var msi) ? msi : null;
                    rows.TryAdd(id, row);
                }
            }
            if (scopes.TryAdd(scope, Scope(scope, status, new JsonArray(rows.Values.ToArray()))) && scope != "machine")
                profiles.Add(scope, JsonRead.TryString(source["profile_name"], out var profile) ? CleanProfileName(profile) : null);
        }
        return new JsonArray(scopes.Values.ToArray());
    }

    public static int SnapshotLength(JsonObject snapshot, JsonArray? profileNames) => CanonicalJson.Length(snapshot)
        + (profileNames is null ? 0 : ProfileNamesExtension.Length + 4 + CanonicalJson.Length(profileNames));

    private static IReadOnlyList<(JsonObject Snapshot, JsonArray? ProfileNames)> Split(JsonArray scopes,
        Dictionary<string, string?> profiles, DateTimeOffset checkedAt)
    {
        if (scopes.Count == 0) return [];
        var timestamp = Iso8601.Format(checkedAt);
        var snapshot = new JsonObject { ["checked_at_utc"] = timestamp, ["scopes"] = scopes.DeepClone() };
        JsonArray? labels = new JsonArray(scopes.OfType<JsonObject>().Select(scope =>
            JsonValue.Create(profiles.GetValueOrDefault(scope["scope"]!.GetValue<string>()))).ToArray());
        if (labels.All(label => label is null)) labels = null;
        if (SnapshotLength(snapshot, labels) <= MaxBytes) return [(snapshot, labels)];

        var packets = new List<(JsonObject Snapshot, JsonArray? ProfileNames)>();
        foreach (var item in scopes.OfType<JsonObject>())
        {
            var name = item["scope"]!.GetValue<string>();
            var status = item["status"]!.GetValue<string>();
            var partLabels = profiles.GetValueOrDefault(name) is { } label ? new JsonArray(JsonValue.Create(label)) : null;
            var entries = new JsonArray();
            JsonObject Part(string partStatus, JsonArray rows) => new()
            {
                ["checked_at_utc"] = timestamp,
                ["scopes"] = new JsonArray(Scope(name, partStatus, rows)),
                // Reserve the longest possible counters while fitting the rows.
                ["part"] = int.MaxValue,
                ["parts"] = int.MaxValue,
            };
            var packet = Part(status, entries);
            int emptyBytes = SnapshotLength(packet, partLabels);
            int bytes = emptyBytes;
            int start = packets.Count;
            foreach (var row in item["entries"]!.AsArray())
            {
                int rowBytes = CanonicalJson.Length(row);
                if (emptyBytes + rowBytes > MaxBytes)
                {
                    // A partial scope cannot serve as proof of which software was installed.
                    packets.RemoveRange(start, packets.Count - start);
                    packet = Part("failed", []);
                    break;
                }
                if (bytes + rowBytes + (entries.Count == 0 ? 0 : 1) > MaxBytes)
                {
                    packets.Add((packet, partLabels));
                    entries = [];
                    packet = Part(status, entries);
                    bytes = emptyBytes;
                }
                bytes += rowBytes + (entries.Count == 0 ? 0 : 1);
                entries.Add(row!.DeepClone());
            }
            packets.Add((packet, partLabels));
        }
        if (packets.Count == 1)
        {
            packets[0].Snapshot.Remove("part");
            packets[0].Snapshot.Remove("parts");
            return packets;
        }
        for (int i = 0; i < packets.Count; i++)
        {
            packets[i].Snapshot["part"] = i + 1;
            packets[i].Snapshot["parts"] = packets.Count;
        }
        return packets;
    }

    private static JsonObject Scope(string name, string status, JsonArray entries) =>
        new() { ["scope"] = name, ["status"] = status, ["entries"] = entries };

    public static bool IsValid(JsonObject snapshot)
    {
        bool multipart = snapshot.ContainsKey("part") || snapshot.ContainsKey("parts");
        if (!(multipart ? JsonRead.HasExactly(snapshot, "checked_at_utc", "scopes", "part", "parts")
                : JsonRead.HasExactly(snapshot, "checked_at_utc", "scopes"))
            || !JsonRead.TryString(snapshot["checked_at_utc"], out var timestamp) || timestamp.Length > 32
            || !Iso8601.TryParseUtc(timestamp, out _)
            || snapshot["scopes"] is not JsonArray scopes || scopes.Count == 0) return false;
        if (multipart && (scopes.Count != 1 || !JsonRead.TryInteger(snapshot["part"], out var part)
                || !JsonRead.TryInteger(snapshot["parts"], out var parts) || part < 1 || parts < 2 || parts < part || parts > int.MaxValue))
            return false;

        string? previousScope = null;
        foreach (var item in scopes)
        {
            if (item is not JsonObject scope || !JsonRead.HasExactly(scope, "scope", "status", "entries")
                || !JsonRead.TryString(scope["scope"], out var name) || !IsScope(name)
                || string.CompareOrdinal(previousScope, name) >= 0
                || !JsonRead.TryString(scope["status"], out var status) || !IsStatus(name, status)
                || scope["entries"] is not JsonArray entries || status != "complete" && entries.Count != 0) return false;
            previousScope = name;
            bool appx = name.StartsWith("appx:", StringComparison.Ordinal);
            string? previousId = null;
            foreach (var entry in entries)
            {
                if (entry is not JsonObject row || !JsonRead.HasExactly(row, ["id", "view", "msi", .. TextFields])
                    || !JsonRead.TryString(row["id"], out var id) || !IsDigest(id) || string.CompareOrdinal(previousId, id) >= 0
                    || !JsonRead.TryString(row["name"], out _)
                    || TextFields.Any(field => row[field] is not null &&
                        (!JsonRead.TryString(row[field], out var text) || Clean(row[field]) != text))
                    || (appx ? row["view"] is not null || row["source_date"] is not null || row["msi"] is not null
                        : !JsonRead.TryString(row["view"], out var view) || view is not ("64" or "32")
                          || row["msi"] is not null && (row["msi"] is not JsonValue flag || !flag.TryGetValue<bool>(out _)))) return false;
                previousId = id;
            }
        }
        return CanonicalJson.Length(snapshot) <= MaxBytes;
    }

    private static bool IsScope(string name) => name == "machine" ||
        ((name.StartsWith("user:", StringComparison.Ordinal) || name.StartsWith("appx:", StringComparison.Ordinal))
            && IsUserSid(name[5..]));

    private static bool IsStatus(string scope, string status) => status is "complete" or "failed"
        || status == "not_collected" && scope.StartsWith("user:", StringComparison.Ordinal);

    private static bool IsDigest(string text) => text.Length == 64 && text.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    private static string? Clean(JsonNode? value) => JsonRead.TryString(value, out var text) ? CleanText(text) : null;

    public static string? CleanProfileName(string? value) => value is null ? null : CleanText(value, ProfileNameLimit);

    private static string? CleanText(string text, int? characterLimit = null)
    {
        var cleaned = new StringBuilder();
        foreach (var rune in text.EnumerateRunes())
        {
            if (Rune.GetUnicodeCategory(rune) is not (UnicodeCategory.Control or UnicodeCategory.Format))
                cleaned.Append(rune.ToString());
        }
        var trimmed = cleaned.ToString().Trim();
        var bounded = (characterLimit is { } limit
            ? string.Concat(trimmed.EnumerateRunes().Take(limit))
            : WorkstationsModule.BoundedUtf8(trimmed, TextLimit)).TrimEnd();
        return bounded.Length == 0 ? null : bounded;
    }

    public static WorkstationSoftwareBatch? Collect(JsonArray observations, (string Digest, DateTimeOffset At)? lastSent,
        string host, WorkstationPolicy policy, CapturedPosition? position, DateTimeOffset observed)
    {
        var scopes = BuildScopes(observations, out var profiles);
        if (scopes.Count == 0) return null;
        // Hash the original scope and entry fields before adding the profile labels to the signed payload.
        var digest = Packets.Digest(scopes);
        if (lastSent is { } sent && digest == sent.Digest && observed - sent.At < TimeSpan.FromHours(4)) return null;

        var cursor = position?.CursorAfter ?? Cursor.Start("bookmark");
        var samples = Split(scopes, profiles, observed).Select(part =>
        {
            var packet = CollectionPacket.Make(host, Channel, host, new JsonObject(),
                [new("snapshot_json", null, part.Snapshot)], "not_proven", new JsonObject(), observed);
            // The v1 continuity object allows signed metadata. Keep the inventory shape readable by older servers.
            if (part.ProfileNames is { } labels) packet["continuity"]![ProfileNamesExtension] = labels.DeepClone();
            return new Sample(WorkstationsModule.ModuleId, host, "workstations", host, cursor, cursor, packet,
                ModuleVersion: WorkstationsModule.ModuleVersion, PolicyRevision: policy.Revision);
        }).ToArray();
        return new(digest, samples);
    }

    public static bool IsPacket(Envelope envelope, JsonObject payload) => envelope.ModuleId == WorkstationsModule.ModuleId
        && JsonRead.TryString((payload["header"] as JsonObject)?["channel"], out var channel) && channel == Channel;
}
