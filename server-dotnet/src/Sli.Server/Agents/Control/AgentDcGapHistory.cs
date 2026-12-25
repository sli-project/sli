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

    // Keyset continuation over (received_at desc, packet_id desc) using the
    // sli_agent_receipts_collection_health index (agent_id, received_at desc) include (packet_id, ...).
    internal static string ListQuery(bool supported, bool hasCursor) => $$"""
        with candidates as materialized (
            select packet_id,module_id,received_at from public.sli_agent_receipts
            where agent_id=@agent and received_at>=@start and received_at<@end
            {{(hasCursor ? "and received_at<=@cursor_at and (received_at<@cursor_at or packet_id<@cursor_packet)" : "")}}
            order by received_at desc,packet_id desc limit {{Limit + 1}}
        ), recent as materialized (
            select packet_id,module_id,received_at from candidates
            order by received_at desc,packet_id desc limit {{Limit}}
        ), boundary as (
            select received_at,packet_id from recent
            order by received_at asc,packet_id asc limit 1
        ), dc as materialized (
            select c.packet_id,c.received_at,r.code,
                   case when r.envelope->>'continuity_state'='gap' then r.envelope end as gap
            from recent c cross join lateral (
                select envelope,receipt,{{(supported ? "dc_gap607" : "null::smallint")}} as code
                from public.sli_agent_receipts where packet_id=c.packet_id offset 0
            ) r
            where c.module_id='sli.windows.ad-dc' and r.receipt->>'status'='committed'
        ), gaps as (
            select packet_id,received_at,gap->>'observed_at_utc' as observed_at_utc,code,
                   gap->>'record_count' as records,
                   gap->>'filtered_count' as filtered,
                   gap->'lost_count'='null'::jsonb as unknown_loss,
                   gap->'lost_count'='0'::jsonb as zero_loss,
                   case when code is null then gap#>>'{cursor_after,token}' end as legacy_cursor
            from dc where gap is not null
        )
        select counts.capped,counts.boundary_at,counts.boundary_packet,
               g.packet_id,g.received_at,g.observed_at_utc,g.code,
               g.records,g.filtered,g.unknown_loss,g.zero_loss,g.legacy_cursor
        from (
            select count(*)>{{Limit}} as capped,
                   (select received_at from boundary) as boundary_at,
                   (select packet_id from boundary) as boundary_packet
            from candidates
        ) counts
        left join gaps g on true
        order by g.received_at desc,g.packet_id desc
        """;

    private static bool TryParseCursor(string raw, out DateTimeOffset receivedAt, out Guid packetId)
    {
        receivedAt = default;
        packetId = default;
        int sep = raw.IndexOf('|');
        if (sep <= 0 || sep != raw.LastIndexOf('|')) return false;
        return Iso8601.TryParseUtc(raw[..sep], out receivedAt)
            && Guid.TryParseExact(raw[(sep + 1)..], "D", out packetId);
    }

    private static short? ValidatedCode(short? code, string? recordsText, string? filteredText, bool unknownLoss, bool zeroLoss)
    {
        if (code is not short value) return null;
        long? lost = unknownLoss ? null : zeroLoss ? 0L : -1L;
        if (!long.TryParse(recordsText, NumberStyles.None, CultureInfo.InvariantCulture, out long records)
            || !long.TryParse(filteredText, NumberStyles.None, CultureInfo.InvariantCulture, out long filtered)
            || !AgentDcGap.Valid(value, records, filtered, lost))
            return null;
        return value;
    }

    internal static async Task<JsonElement> ReadAsync(NpgsqlConnection db, NpgsqlTransaction tx,
        IQueryCollection parameters, IAgentControlAudit audit, string actor, DateTimeOffset now, CancellationToken ct)
    {
        if (parameters.Any(p => p.Key is not ("agent_id" or "before" or "minutes" or "days" or "to" or "cursor") || p.Value.Count != 1))
            throw new AgentControlException("invalid_agent_gap_query");
        if (parameters.ContainsKey("days"))
        {
            if (parameters.ContainsKey("minutes") || parameters.ContainsKey("before"))
                throw new AgentControlException("invalid_agent_gap_query");
            return await ReadDaysAsync(db, tx, parameters, audit, actor, now, ct);
        }
        if (parameters.ContainsKey("to") || parameters.ContainsKey("cursor"))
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
                short? code = ValidatedCode(reader.IsDBNull(2) ? null : reader.GetInt16(2),
                    reader[3] as string, reader[4] as string, reader[5] is true, reader[6] is true);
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

    private static async Task<JsonElement> ReadDaysAsync(NpgsqlConnection db, NpgsqlTransaction tx,
        IQueryCollection parameters, IAgentControlAudit audit, string actor, DateTimeOffset now, CancellationToken ct)
    {
        Guid agent = AgentControlJson.Id(parameters["agent_id"].ToString());
        int days = parameters["days"].ToString() switch {
            "7" => 7, "30" => 30, _ => throw new AgentControlException("invalid_agent_gap_query")
        };
        var end = Iso8601.Truncate(now);
        if (parameters.ContainsKey("to") &&
            (!Iso8601.TryParseUtc(parameters["to"].ToString(), out end) || end > now || end <= now.AddDays(-days)))
            throw new AgentControlException("invalid_agent_gap_query");
        var start = end.AddDays(-days);
        bool hasCursor = parameters.ContainsKey("cursor");
        DateTimeOffset cursorAt = default;
        Guid cursorPacket = default;
        if (hasCursor && (!TryParseCursor(parameters["cursor"].ToString(), out cursorAt, out cursorPacket)
            || cursorAt < start || cursorAt >= end))
            throw new AgentControlException("invalid_agent_gap_query");

        bool supported;
        await using (var gate = new NpgsqlCommand($$"""
            select {{AgentDcGap.Available}}
            from public.sli_agents a
            where id=@agent and exists(select from jsonb_array_elements(a.assigned_modules) m
                where m->>'module_id'='sli.windows.ad-dc' or m='"sli.windows.ad-dc"'::jsonb)
            """, db, tx) { CommandTimeout = 3 })
        {
            gate.Parameters.AddWithValue("agent", agent);
            await using var reader = await gate.ExecuteReaderAsync(ct);
            if (!await reader.ReadAsync(ct)) throw new AgentControlException("agent_not_found", 404);
            supported = reader.GetBoolean(0);
        }

        bool capped = false;
        DateTime? boundaryAt = null;
        Guid? boundaryPacket = null;
        var items = new List<object>();
        await using (var command = new NpgsqlCommand(ListQuery(supported, hasCursor), db, tx) { CommandTimeout = 3 })
        {
            command.Parameters.AddWithValue("agent", agent);
            command.Parameters.AddWithValue("start", start.UtcDateTime);
            command.Parameters.AddWithValue("end", end.UtcDateTime);
            if (hasCursor)
            {
                command.Parameters.AddWithValue("cursor_at", cursorAt.UtcDateTime);
                command.Parameters.AddWithValue("cursor_packet", cursorPacket);
            }
            await using var reader = await command.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                capped = reader.GetBoolean(0);
                if (!reader.IsDBNull(1) && !reader.IsDBNull(2))
                {
                    boundaryAt = DateTime.SpecifyKind(reader.GetDateTime(1), DateTimeKind.Utc);
                    boundaryPacket = reader.GetGuid(2);
                }
                if (reader.IsDBNull(3)) continue;
                Guid packetId = reader.GetGuid(3);
                var receivedAt = new DateTimeOffset(DateTime.SpecifyKind(reader.GetDateTime(4), DateTimeKind.Utc), TimeSpan.Zero);
                string? observedAt = Iso8601.TryParseUtc(reader[5] as string, out var parsedObserved)
                    ? Iso8601.Format(parsedObserved) : null;
                short? code = ValidatedCode(reader.IsDBNull(6) ? null : reader.GetInt16(6),
                    reader[7] as string, reader[8] as string, reader[9] is true, reader[10] is true);
                string? channel = code.HasValue ? AgentDcGap.Channel(code.Value) : AgentDcGap.LegacyChannel(reader[11] as string);
                items.Add(new {
                    packet_id = packetId,
                    observed_at_utc = observedAt,
                    received_at_utc = Iso8601.Format(receivedAt),
                    channel,
                    read_error = code is short v1 && (v1 & AgentDcGap.ReadError) != 0,
                    channel_reset = code is short v2 && (v2 & AgentDcGap.Reset) != 0,
                    bookmark_recovered = code is short v3 && (v3 & AgentDcGap.Recovered) != 0,
                    transport_gap = code is short v4 && (v4 & AgentDcGap.Transport) != 0,
                    oversized_records = code is short v5 ? AgentDcGap.Markers(v5) : 0,
                });
            }
        }
        await audit.AppendAsync(db, tx, "agent_list", actor, "agents", new { }, ct);
        string? nextCursor = capped && boundaryAt is DateTime at && boundaryPacket is Guid id
            ? $"{Iso8601.Format(new DateTimeOffset(at, TimeSpan.Zero))}|{id:D}"
            : null;
        return JsonSerializer.SerializeToElement(new {
            days,
            from_utc = Iso8601.Format(start),
            to_utc = Iso8601.Format(end),
            supported,
            has_more = capped && nextCursor is not null,
            next_cursor = nextCursor,
            items,
        });
    }
}
