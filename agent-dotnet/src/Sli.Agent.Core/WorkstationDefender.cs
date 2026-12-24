using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

// A fresh bounded observation, independent of the full workstation journal and its cursor.
public static class WorkstationDefender
{
    public const string FirewallHeader = "X-SLI-Workstation-Firewall-State";
    public const string FirewallOffer = "firewall_state_v1";
    public const string FirewallReportHeader = "X-SLI-Workstation-Firewall-Report";
    public const string FirewallRequest = "workstation_firewall_requested";
    public const string FirewallState = "workstation_firewall";
    public sealed record Firewall(bool? Domain = null, bool? Private = null, bool? Public = null,
        bool? ServiceRunning = null, bool? ThirdParty = null, int? ActiveProfiles = null)
    {
        public JsonObject ToJson() => new()
        {
            ["domain"] = Domain, ["private"] = Private, ["public"] = Public,
            ["service_running"] = ServiceRunning, ["third_party"] = ThirdParty,
            ["active_profiles"] = ActiveProfiles is >= 0 and <= 7 ? ActiveProfiles : null,
        };
    }

    public static bool ValidFirewall(JsonNode? node) => node is JsonObject value
        && JsonRead.HasExactly(value, "domain", "private", "public", "service_running", "third_party", "active_profiles")
        && value.All(pair => pair.Value is null || (pair.Key == "active_profiles"
            ? JsonRead.TryInteger(pair.Value, out var mask) && mask >= 0 && mask <= 7
            : pair.Value.GetValueKind() is JsonValueKind.True or JsonValueKind.False));

    public const string Header = "X-SLI-Workstation-Defender";
    public const string Capability = "workstation_defender_v1";
    public const string Request = "workstation_defender_request";
    public const string Report = "workstation_defender_observation";
    public const string Channel = "Microsoft-Windows-Windows Defender/Operational";
    public const string Provider = "Microsoft-Windows-Windows Defender";
    public const int Limit = 128;
    public static readonly int[] Events = [5000,5001,5004,5007,5009,5010,5011,5012,5013,1116,1117,1118,1119,1121,1122,1129,2002,2003];
    public sealed record EventHeader(string? Channel, string? Provider, int EventId, DateTimeOffset? Time);
    public sealed record Snapshot(JsonObject State, string? Engine);
    public sealed record Journal(bool Enabled, IEnumerable<EventHeader> Headers);
    // Dedicated summary consent never re-enables an explicitly excluded event.
    public static bool ProfileAllows(WorkstationPolicy profile)
    {
        static bool Denied(JsonNode? filter) => filter?["deny_event_ids"] is JsonArray ids
            && ids.Any(id => JsonRead.TryInteger(id, out var value) && value >= 0 && value <= int.MaxValue && Events.Contains((int)value));
        return profile.FamilyEnabled("protection") && !Denied(profile.Value) && !Denied(profile.Value["family_filters"]?["protection"]);
    }

    public static Snapshot Missing() => new(ProtectionSnapshot.Unavailable(), null);
    public static bool IsVersion(string? value) => value is { Length: >= 7 and <= 23 }
        && Regex.IsMatch(value, @"\A[0-9]{1,5}(\.[0-9]{1,5}){3}\z", RegexOptions.CultureInvariant);

    public static Snapshot FromOutput(int code, string text)
    {
        if (code != 0 || text.Length > 4096) return Missing();
        try
        {
            if (JsonNode.Parse(text) is not JsonObject values || !values.Remove("engine_version", out var node)) return Missing();
            string? version = JsonRead.TryString(node, out var v) && IsVersion(v) ? v : null;
            return new(ProtectionSnapshot.Validate(new JsonObject { ["state"] = "available", ["components"] = values }), version);
        }
        catch (Exception ex) when (ex is JsonException or AgentException or ArgumentException) { return Missing(); }
    }

    public static JsonObject? Collect(JsonObject request, string agent, string source, long revision, DateTimeOffset now,
        IPacketSigner signer, Func<Snapshot> status, Func<DateTimeOffset,DateTimeOffset,Journal> journal,
        Func<Firewall>? firewall = null)
    {
        string[] keys = ["source_id","from_utc","challenge","revision"];
        bool extended = request[FirewallOffer]?.GetValueKind() == JsonValueKind.True;
        if (!JsonRead.HasExactly(request, extended ? [..keys, FirewallOffer] : keys)
            || !Guid.TryParseExact(request["challenge"]?.ToString(),"D",out _)
            || request["source_id"]?.ToString() != source
            || !JsonRead.TryInteger(request["revision"],out var policy) || policy != revision
            || !Iso8601.TryParseUtc(request["from_utc"]?.ToString(),out var from) || from > now) return null;
        if (from < now.AddHours(-24)) from = now.AddHours(-24);
        Snapshot snapshot;
        try { snapshot = status(); }
        catch (Exception ex) when (ex is not OperationCanceledException) { snapshot = Missing(); }
        var counts = new JsonObject();
        string state = "read";
        try
        {
            var log = journal(from,now);
            if (!log.Enabled) state = "disabled";
            else
            {
                int inspected = 0;
                foreach (var item in log.Headers)
                {
                    if (++inspected > Limit) { state = "partial"; break; }
                    if (item.Channel != Channel || item.Provider != Provider || !Events.Contains(item.EventId)
                        || item.Time is not { } time || time < from || time > now)
                    { state = "partial"; continue; }
                    string key = item.EventId.ToString(CultureInfo.InvariantCulture);
                    counts[key] = (counts[key]?.GetValue<int>() ?? 0) + 1;
                }
            }
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            state = e is UnauthorizedAccessException or System.Security.SecurityException ? "denied" : "unavailable";
            counts.Clear();
        }
        var summary = new JsonObject
        {
            ["agent_id"] = agent, ["source_id"] = source, ["revision"] = revision, ["challenge"] = request["challenge"]!.DeepClone(),
            ["observed_at"] = Iso8601.Format(now), ["from_utc"] = Iso8601.Format(from),
            ["snapshot"] = ProtectionSnapshot.Validate(snapshot.State),
            ["engine_version"] = IsVersion(snapshot.Engine) ? snapshot.Engine : null,
            ["journal"] = state, ["counts"] = counts,
        };
        if (extended)
        {
            Firewall result;
            try { result = firewall?.Invoke() ?? new(); }
            catch (Exception ex) when (ex is not OperationCanceledException) { result = new(); }
            summary["firewall"] = result.ToJson();
        }
        return new JsonObject { [Report] = summary, ["signature"] = Convert.ToBase64String(signer.Sign(CanonicalJson.ToBytes(summary))) };
    }
}
