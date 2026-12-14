using System.Globalization;
using System.Text.Json.Nodes;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

// A separate aggregate contract. Never put server observations into the per-folder file_action path.
public static class FileServerSpn
{
    public const string Header = "X-SLI-File-Server-Spn";
    public const string Capability = "file_server_spn_v1";
    public const string Request = "file_server_spn_request";
    public const string Report = "file_server_spn_summary";
    public const string Contract = "sli.file-server.spn-failure.v1";
    public const string FileShare = "0cce9224-69ae-11d9-bed3-505054503030";
    public const int Limit = 128;
    public const int Days = 7;

    public sealed record HeaderFields(long Record, string? Channel, string? Provider, int Id, byte? Version, long? Keywords,
        DateTimeOffset? Time);
    public sealed record Snapshot(long First, long Last, IEnumerable<HeaderFields> Candidates);

    public static JsonObject? Collect(JsonObject request, string agent, string source, long revision, DateTimeOffset now,
        IPacketSigner signer, Func<int?> mask, Func<long, DateTimeOffset, Snapshot> read)
    {
        if (!JsonRead.HasExactly(request, "challenge", "record_id", "source_id", "from_utc")
            || !Guid.TryParseExact(request["challenge"]?.ToString(), "D", out _)
            || request["source_id"]?.ToString() != source
            || !Iso8601.TryParseUtc(request["from_utc"]?.ToString(), out var start)
            || !JsonRead.TryInteger(request["record_id"], out var number) || number < 0 || number > long.MaxValue) return null;
        var after = (long)number;
        var earliest = new DateTimeOffset(now.UtcDateTime.Date.AddDays(1 - Days));
        if (earliest > start) start = earliest;
        if (start > now) return null;
        string policy;
        try { policy = mask() is int flags ? (flags & 2) != 0 ? "enabled" : "disabled" : "unknown"; }
        catch (Exception ex) when (ex is not OperationCanceledException) { policy = "unknown"; }

        string journal = "ok";
        long through = after;
        var counts = new JsonObject();
        try
        {
            var snapshot = read(after, start);
            if (snapshot.Last < after || after > 0 && snapshot.First - 1 > after)
            {
                // A clear or wrap breaks continuity. Start again at the new tail, without attributing a count.
                journal = "gap";
                through = snapshot.Last;
            }
            else
            {
                int inspected = 0;
                foreach (var item in snapshot.Candidates)
                {
                    if (item.Record <= through || item.Record > snapshot.Last) throw new InvalidDataException();
                    through = item.Record;
                    if (item is { Channel: "Security", Provider: FileAuditPolicy.Provider, Id: 5168, Version: 0,
                            Keywords: long bits, Time: { } time } && (bits & 0x0030000000000000L) == 0x0010000000000000L
                        && time >= start && time <= now)
                    {
                        string day = time.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
                        counts[day] = (counts[day]?.GetValue<int>() ?? 0) + 1;
                    }
                    if (++inspected == Limit && through < snapshot.Last) { journal = "partial"; break; }
                }
                if (journal == "ok") through = snapshot.Last;
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            journal = ex is UnauthorizedAccessException or System.Security.SecurityException ? "denied" : "unavailable";
            counts.Clear();
            through = after;
        }
        var summary = new JsonObject
        {
            ["contract"] = Contract, ["agent_id"] = agent, ["source_id"] = source, ["policy_revision"] = revision,
            ["challenge"] = request["challenge"]!.DeepClone(), ["after"] = after, ["through"] = through,
            ["policy_state"] = policy, ["journal_state"] = journal, ["days"] = counts,
        };
        return new JsonObject
        {
            [Report] = summary, ["signature"] = Convert.ToBase64String(signer.Sign(CanonicalJson.ToBytes(summary))),
        };
    }
}
