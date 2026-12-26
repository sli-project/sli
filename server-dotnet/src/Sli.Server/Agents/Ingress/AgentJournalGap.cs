using System.Numerics;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;

namespace Sli.Server.Agents.Ingress;

internal static class AgentJournalGap
{
    internal static void Validate(JsonObject context, string channel, JsonObject? previous, JsonObject progress,
        bool recovered, BigInteger? start, BigInteger? last, BigInteger[] ids)
    {
        if (start is not null && start == last && !JsonNode.DeepEquals(previous?["record_utc"], progress["record_utc"]))
            throw new ArgumentException();
        if (!context.ContainsKey(JournalBoundary.Capability)) return;
        if (!recovered || start is null || previous is null
            || context[JournalBoundary.Capability] is not JsonObject gap
            || !JsonRead.HasExactly(gap, "channel", "anchor_id", "anchor_utc", "first_id", "first_utc")
            || !JsonRead.TryString(gap["channel"], out var name) || name != channel || name.Length > 256
            || !JsonRead.TryInteger(gap["anchor_id"], out var anchor) || anchor != start || anchor <= 0
            || !JsonRead.TryInteger(gap["first_id"], out var first) || first <= anchor + 1 || first > long.MaxValue
            || last is null || last != start && last < first || ids.Any(id => id < first)
            || !JsonNode.DeepEquals(gap["anchor_utc"], previous["record_utc"])
            || !JsonRead.TryString(gap["anchor_utc"], out var from) || !Iso8601.TryParseUtc(from, out var begin)
            || !JsonRead.TryString(gap["first_utc"], out var to) || to.Length > 33
            || !Iso8601.TryParseUtc(to, out var end) || end <= begin)
            throw new ArgumentException();
    }

    internal static async Task StoreAsync(NpgsqlConnection db, NpgsqlTransaction tx, Guid host,
        JsonObject gap, DateTimeOffset now, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("""
            insert into public.agent_journal_gaps763
                (host_id,channel,anchor_id,anchor_utc,first_id,first_utc,received_at)
            values (@host,@channel,@anchor,@start,@first,@end,@now)
            on conflict do nothing
            """, db, tx);
        cmd.Parameters.AddWithValue("host", host);
        cmd.Parameters.AddWithValue("channel", gap["channel"]!.GetValue<string>());
        cmd.Parameters.AddWithValue("anchor", gap["anchor_id"]!.GetValue<long>());
        cmd.Parameters.AddWithValue("first", gap["first_id"]!.GetValue<long>());
        cmd.Parameters.AddWithValue("start", Iso8601.ParseUtc(gap["anchor_utc"]!.GetValue<string>()));
        cmd.Parameters.AddWithValue("end", Iso8601.ParseUtc(gap["first_utc"]!.GetValue<string>()));
        cmd.Parameters.AddWithValue("now", now);
        await cmd.ExecuteNonQueryAsync(ct);
    }
}
