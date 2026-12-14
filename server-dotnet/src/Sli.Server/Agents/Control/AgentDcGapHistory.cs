using System.Globalization;
using System.Text.Json;
using Npgsql;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Ingress;

namespace Sli.Server.Agents.Control;

// One registration, one requested interval, no payload reads. This is history of
// accepted packets, independent of live health, retries and the mutable active policy.
internal static class AgentDcGapHistory
{
    internal const string Path = "/api/v1/admin/agents/dc-gaps";
    internal const int Limit = 6000;

    private sealed class Totals(string? channel, DateTime received)
    {
        public string? Channel { get; } = channel;
        public DateTime LastReceived { get; } = received;
        public int Packets, Unknown, Failed, Reset, Recovered, Transport, Oversized, Markers;

        public void Add(short? code)
        {
            Packets++;
            if (code is not short value) { Unknown++; return; }
            if ((value & AgentDcGap.ReadError) != 0) Failed++;
            if ((value & AgentDcGap.Reset) != 0) Reset++;
            if ((value & AgentDcGap.Recovered) != 0) Recovered++;
            if ((value & AgentDcGap.Transport) != 0) Transport++;
            int count = AgentDcGap.Markers(value);
            if (count > 0) { Oversized++; Markers += count; }
        }
    }

    // Cap all receipts before filtering/decompressing envelopes. The index on
    // (agent_id,received_at desc) bounds work even if DC traffic is sparse.
    internal static string Query(bool supported) => $$"""
        with candidates as materialized (
            select packet_id,module_id,received_at from public.sli_agent_receipts
            where agent_id=@agent and received_at>=@start and received_at<@end
            order by received_at desc limit {{Limit + 1}}
        ), recent as materialized (
            select * from candidates order by received_at desc,packet_id limit {{Limit}}
        ), dc as materialized (
            select c.received_at,r.code,
                   case when r.envelope->>'continuity_state'='gap' then r.envelope end as gap
            from recent c cross join lateral (
                select envelope,receipt,{{(supported ? "dc_gap607" : "null::smallint")}} as code
                from public.sli_agent_receipts where packet_id=c.packet_id offset 0
            ) r
            where c.module_id='sli.windows.ad-dc' and r.receipt->>'status'='committed'
        ), gaps as (
            select received_at,code,gap->>'record_count' as records,
                   gap->>'filtered_count' as filtered,
                   gap->'lost_count'='null'::jsonb as unknown_loss,
                   gap->'lost_count'='0'::jsonb as zero_loss,
                   case when code is null then gap#>>'{cursor_after,token}' end as legacy_cursor
            from dc where gap is not null
        )
        select counts.capped,g.*,counts.checked
        from (select count(*)>{{Limit}} as capped,(select count(*)::int from dc) as checked from candidates) counts
        left join gaps g on true order by g.received_at desc
        """;

    internal static async Task<JsonElement> ReadAsync(NpgsqlConnection db, NpgsqlTransaction tx,
        IQueryCollection parameters, IAgentControlAudit audit, string actor, DateTimeOffset now, CancellationToken ct)
    {
        if (parameters.Any(p => p.Key is not ("agent_id" or "before" or "minutes") || p.Value.Count != 1))
            throw new AgentControlException("invalid_agent_gap_query");
        Guid agent = AgentControlJson.Id(parameters["agent_id"].ToString());
        int minutes = parameters["minutes"].ToString() switch {
            "" or "20" => 20, "5" => 5, _ => throw new AgentControlException("invalid_agent_gap_query")
        };
        var end = now;
        if (parameters.ContainsKey("before") &&
            (!Iso8601.TryParseUtc(parameters["before"].ToString(), out end) || end > now || end <= now.AddDays(-7)))
            throw new AgentControlException("invalid_agent_gap_query");
        var start = end.AddMinutes(-minutes);
        if (start < now.AddDays(-7)) start = now.AddDays(-7);

        bool supported;
        string? observed = null, suggestedEnd = null;
        await using (var gate = new NpgsqlCommand($$"""
            select {{AgentDcGap.Available}}, a.packet_expiry#>>'{sli.windows.ad-dc,data_gap,to_utc}'
            from public.sli_agents a
            where id=@agent and exists(select from jsonb_array_elements(a.assigned_modules) m
                where m->>'module_id'='sli.windows.ad-dc' or m='"sli.windows.ad-dc"'::jsonb)
            """, db, tx) { CommandTimeout = 3 })
        {
            gate.Parameters.AddWithValue("agent",agent);
            await using var reader = await gate.ExecuteReaderAsync(ct);
            if (!await reader.ReadAsync(ct)) throw new AgentControlException("agent_not_found", 404);
            supported = reader.GetBoolean(0);
            // This tip is agent time and can also describe an expired delivery.
            // It is only a navigation hint, never evidence of a particular receipt.
            if (Iso8601.TryParseUtc(reader[1] as string, out var tip) && tip <= now && tip > now.AddDays(-7))
            {
                observed = Iso8601.Format(tip);
                suggestedEnd = Iso8601.Format(tip < now.AddMinutes(-10) ? tip.AddMinutes(10) : now);
            }
        }
        bool capped = false;
        int checkedPackets = 0;
        var totals = new Dictionary<string, Totals>(StringComparer.Ordinal);
        await using (var command = new NpgsqlCommand(Query(supported), db, tx) { CommandTimeout = 3 })
        {
            command.Parameters.AddWithValue("agent", agent);
            command.Parameters.AddWithValue("start", start.UtcDateTime);
            command.Parameters.AddWithValue("end", end.UtcDateTime);
            await using var reader = await command.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                capped = reader.GetBoolean(0);
                checkedPackets = reader.GetInt32(8);
                if (reader.IsDBNull(1)) continue;
                short? code = reader.IsDBNull(2) ? null : reader.GetInt16(2);
                if (code is short value)
                {
                    long? lost = reader[5] is true ? null : reader[6] is true ? 0L : -1L;
                    if (!long.TryParse(reader[3] as string, NumberStyles.None, CultureInfo.InvariantCulture, out long records)
                        || !long.TryParse(reader[4] as string, NumberStyles.None, CultureInfo.InvariantCulture, out long filtered)
                        || !AgentDcGap.Valid(value, records, filtered, lost)) code = null;
                }
                string? channel = code.HasValue ? AgentDcGap.Channel(code.Value) : AgentDcGap.LegacyChannel(reader[7] as string);
                if (!totals.TryGetValue(channel ?? "", out var item))
                    totals[channel ?? ""] = item = new Totals(channel, reader.GetDateTime(1));
                item.Add(code);
            }
        }
        await audit.AppendAsync(db, tx, "agent_list", actor, "agents", new { }, ct);
        return JsonSerializer.SerializeToElement(new {
            from_utc = Iso8601.Format(start), to_utc = Iso8601.Format(end), capped, supported,
            checked_packets = checkedPackets, last_gap_observed_utc = observed, suggested_end_utc = suggestedEnd,
            can_read_earlier = start > now.AddDays(-7),
            items = totals.Values.Select(row => new {
                channel = row.Channel, last_received_utc = row.LastReceived, packets = row.Packets, unknown = row.Unknown,
                read_errors = row.Failed, channel_resets = row.Reset, bookmark_recoveries = row.Recovered,
                transport_gaps = row.Transport, oversized_packets = row.Oversized, oversized_records = row.Markers
            })
        });
    }
}
