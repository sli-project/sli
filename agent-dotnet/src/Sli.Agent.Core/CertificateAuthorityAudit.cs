using System.Globalization;
using System.Text.Json.Nodes;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

// Independent, read-only diagnostics on a verified member/standalone CA. No general Event Log selector.
public static class CertificateAuthorityAudit
{
    public const string Header = "X-SLI-Certificate-Authority";
    public const string Capability = "certificate_authority_v1";
    public const string Request = "certificate_authority_request";
    public const string Report = "certificate_authority_report";
    public const string Provider = "Microsoft-Windows-Security-Auditing";
    public const string Channel = "Security";
    public const int Limit = 64;

    public sealed record Configuration(bool? ApplicantSan, bool? BroadManagement, bool? UnsafeWeb);
    public sealed record Role(string Status, string? Fingerprint = null, Configuration? Settings = null);
    public sealed record Entry(int Id, long? Record, DateTimeOffset? At, string? Channel, string? Provider, bool Local);
    public sealed record Boundary(long? First, DateTimeOffset? Oldest, DateTimeOffset? Created);
    public interface IJournal
    {
        Role Inspect();
        Boundary Head();
        IEnumerable<Entry> Read(DateTimeOffset from, DateTimeOffset to);
    }

    public static bool Fingerprint(JsonNode? value) => JsonRead.TryString(value, out var text)
        && text.Length == 64 && text.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    private static bool Uuid(JsonNode? value) => JsonRead.TryString(value, out var text)
        && Guid.TryParseExact(text, "D", out var id) && id != Guid.Empty && text == id.ToString("D");

    public static bool ValidRequest(JsonObject request, string agent, string source, long revision, DateTimeOffset clientAt)
        => JsonRead.HasExactly(request, "agent_id", "source_id", "revision", "challenge", "command", "issued_at", "client_at", "authority")
            && Uuid(request["agent_id"]) && request["agent_id"]!.ToString() == agent
            && Uuid(request["source_id"]) && request["source_id"]!.ToString() == source
            && Uuid(request["challenge"]) && JsonRead.TryInteger(request["revision"], out var number)
            && number == revision && revision > 0
            && JsonRead.TryString(request["command"], out var command)
            && (command == "probe" && request["authority"] is null || command == "read" && Fingerprint(request["authority"]))
            && request["client_at"]?.ToString() == Iso8601.Format(clientAt)
            && Iso8601.TryParseUtc(request["issued_at"]?.ToString(), out var issued)
            && (clientAt - issued).Duration() <= TimeSpan.FromSeconds(90);

    public static JsonObject? Collect(JsonObject request, string agent, string source, long revision,
        DateTimeOffset clientAt, DateTimeOffset now, IPacketSigner signer, IJournal journal)
    {
        now = Iso8601.Truncate(now);
        clientAt = Iso8601.Truncate(clientAt);
        if (!ValidRequest(request, agent, source, revision, clientAt)
            || clientAt > now || now - clientAt > TimeSpan.FromMinutes(2)) return null;
        var from = now.AddHours(-24);
        var events = new JsonArray();
        var observation = new JsonObject
        {
            ["observed_at"] = Iso8601.Format(now), ["from_utc"] = Iso8601.Format(from),
            ["channel"] = Channel, ["provider"] = Provider, ["authority"] = null, ["events"] = events,
        };
        string Inspect()
        {
            var role = journal.Inspect();
            if (role.Status != "available") return role.Status;
            if (!Fingerprint(JsonValue.Create(role.Fingerprint))) return "unavailable";
            void Attach()
            {
                observation["authority"] = role.Fingerprint;
                if (role.Settings is { } config)
                    observation["configuration"] = new JsonObject
                    {
                        ["applicant_san"] = config.ApplicantSan, ["broad_management"] = config.BroadManagement,
                        ["unsafe_web"] = config.UnsafeWeb,
                    };
            }
            if (request["command"]!.ToString() == "probe")
            {
                Attach();
                return "available";
            }
            if (request["authority"]!.ToString() != role.Fingerprint) return "changed";
            var head = journal.Head();
            // No proof of a full window if records have rolled out or the log has just been created.
            var status = head.First is null or <= 0 || head.Oldest is null || head.Oldest > from || head.Created > from
                ? "partial" : "read";
            long previous = long.MaxValue;
            foreach (var entry in journal.Read(from, now))
            {
                if (entry is not { Channel: Channel, Provider: Provider, Local: true, Id: 4882 or 4885,
                    Record: > 0, At: { } time } || entry.Record >= previous || time < from || time > now)
                    throw new InvalidDataException();
                if (events.Count == Limit) { status = "partial"; break; }
                previous = entry.Record.Value;
                events.Add(new JsonObject
                {
                    ["id"] = entry.Id, ["record"] = previous.ToString(CultureInfo.InvariantCulture),
                    ["at"] = Iso8601.Format(Iso8601.Truncate(time)),
                });
            }
            if (journal.Inspect() != role || journal.Head() != head)
            {
                events.Clear();
                return "changed";
            }
            Attach();
            return status;
        }
        try { observation["status"] = Inspect(); }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            events.Clear();
            observation["status"] = error is UnauthorizedAccessException or System.Security.SecurityException ? "denied" : "unavailable";
        }
        var report = new JsonObject { ["request"] = request.DeepClone(), ["observation"] = observation };
        return new JsonObject
        {
            [Report] = report, ["signature"] = Convert.ToBase64String(signer.Sign(CanonicalJson.ToBytes(report))),
        };
    }
}
