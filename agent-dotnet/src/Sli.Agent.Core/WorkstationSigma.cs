using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

// The server offers a time-bound grant only to an enrolled workstation. No
// Windows audit setting, channel, process path or additional event is enabled.
public sealed class WorkstationSigma
{
    public const string Header = "X-SLI-Workstation-Sigma-4688";
    public const string Capability = "workstation_sigma_4688_v1";
    public const string Key = "sigma_4688";
    public const int MaxEntries = 16;
    public const int MaxBytes = 8192;
    private static readonly XNamespace Ns = EventXml.Namespace;
    private readonly string challenge;
    private readonly DateTimeOffset start;
    private readonly DateTimeOffset stop;

    private WorkstationSigma(string challenge, DateTimeOffset start, DateTimeOffset stop)
        => (this.challenge, this.start, this.stop) = (challenge, start, stop);

    public static WorkstationSigma? Read(JsonNode? request, string agent, string source, long revision,
        WorkstationPolicy? profile, DateTimeOffset now)
    {
        if (profile is null || !WorkstationAuditPlan.Allows(profile, "processes")
            || request is not JsonObject grant || !JsonRead.HasExactly(grant,
                "agent_id", "source_id", "revision", "challenge", "from_utc", "until_utc")
            || !JsonRead.TryString(grant["agent_id"], out var registration) || registration != agent
            || !JsonRead.TryString(grant["source_id"], out var host) || host != source
            || !JsonRead.TryInteger(grant["revision"], out var value) || value != revision
            || !JsonRead.TryString(grant["challenge"], out var nonce)
            || !Guid.TryParseExact(nonce, "D", out var id) || id == Guid.Empty || nonce != id.ToString("D")
            || !JsonRead.TryString(grant["from_utc"], out var from) || !Iso8601.TryParseUtc(from, out var start)
            || !JsonRead.TryString(grant["until_utc"], out var until) || !Iso8601.TryParseUtc(until, out var stop)
            || start > now || stop <= now || stop - start > TimeSpan.FromDays(1)) return null;
        return new(nonce, start, stop);
    }

    public static bool Complete(string? value) => !string.IsNullOrWhiteSpace(value) && value.Trim() != "-"
        && !value.Contains('\0') && Encoding.UTF8.GetByteCount(value) <= WorkstationsModule.ProcessCommandLineMaxBytes;

    // The original row must have a native CommandLine slot. A version 0 row,
    // a missing slot or a truncated value never becomes evaluable.
    public static XElement? Slot(XElement root)
    {
        if (root.Elements(Ns + "System").ToArray() is not [var system]
            || system.Element(Ns + "EventID")?.Value != "4688"
            || system.Element(Ns + "Channel")?.Value != "Security"
            || system.Element(Ns + "Provider")?.Attribute("Name")?.Value != WorkstationPolicy.Providers[0]
            || system.Element(Ns + "Version")?.Value is not ("1" or "2")
            || root.Elements(Ns + "EventData").ToArray() is not [var data]
            || data.Elements(Ns + "Data").Where(x => x.Attribute("Name")?.Value == "CommandLine").ToArray()
                is not [{ HasElements: false } slot]
            || slot.Attributes().Any(a => a.Name != "Name")
            || data.Elements(Ns + "Data").Any(x => x.Attribute("Name")?.Value is "CollectionFieldsTruncated" or "CommandLineTruncated"))
            return null;
        return slot;
    }

    internal sealed class Batch(WorkstationSigma consent, DateTimeOffset now)
    {
        private readonly JsonObject entries = new();
        private int bytes;
        private int seen;
        private int tooLong;

        internal void Observe(long recordId, string? at, string? value, bool alreadyCollected)
        {
            if (recordId <= 0 || now >= consent.stop || now < consent.start
                || !Iso8601.TryParseUtc(at, out var time)
                || time < consent.start || time > now) return;
            seen++;
            if (!Complete(value))
            {
                if (value is not null && Encoding.UTF8.GetByteCount(value) > WorkstationsModule.ProcessCommandLineMaxBytes)
                    tooLong++;
                return;
            }
            if (entries.Count >= MaxEntries) return;
            // A boolean references a complete value already carried under legacy
            // consent. Never duplicate it or treat a bounded prefix as complete.
            JsonNode field = alreadyCollected ? JsonValue.Create(true)! : JsonValue.Create(value)!;
            var key = recordId.ToString(CultureInfo.InvariantCulture);
            int size = CanonicalJson.Length(field) + key.Length + 4;
            if (bytes + size > MaxBytes - 128) return;
            entries[key] = field;
            bytes += size;
        }

        internal void Attach(JsonObject packet, int available)
        {
            if (seen == 0) return;
            // An optional extension must never displace a normal journal row.
            var part = new JsonObject { ["challenge"] = consent.challenge, ["commands"] = entries, ["too_long"] = tooLong };
            int limit = Math.Min(MaxBytes, available - Key.Length - 4);
            while (entries.Count > 0 && CanonicalJson.Length(part) > limit)
                entries.Remove(entries.Last().Key);
            if (CanonicalJson.Length(part) <= limit) packet["context"]!["workstations"]![Key] = part;
        }
    }
}
