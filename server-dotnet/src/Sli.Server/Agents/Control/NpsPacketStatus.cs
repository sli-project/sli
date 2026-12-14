using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Ingress;

namespace Sli.Server.Agents.Control;

internal static class NpsPacketStatus
{
    // Only called for an assigned stream admitted by the same gate as the
    // audit plan. A transport receipt proves neither import nor a VPN session.
    internal static async Task<JsonObject> ReadAsync(NpgsqlConnection db, NpgsqlTransaction tx,
        Guid agentId, JsonObject agent, string module, bool observed, DateTimeOffset now, CancellationToken ct)
    {
        static JsonObject State(string state) => new() { ["state"] = state };
        if (agent["status"]?.ToString() != "active" || !observed ||
            agent["policy_revision"]?.GetValue<long>() != agent["applied_policy_revision"]?.GetValue<long>())
            return State("pending");
        string desired = agent["collection_policy"]?["state"]?.ToString() ?? "active";
        string? applied = agent["applied_collection_state"]?.ToString();
        if (desired != "active" || applied != "active")
            return State(applied == "paused" && desired != "active" ? "paused" : "pending");
        var assignment = AgentPolicyAssignments.FindCurrent(agent["assigned_modules"]!.AsArray(), module)!;
        var policy = NpsPolicy.Parse(module, assignment["config"]!.AsObject());
        if (!policy.Active) return State("paused");
        if (!Guid.TryParse((agent["source_host_id"] ?? agent["host_id"])?.ToString(), out var sourceHost)) return State("pending");

        // Work from the latest sequence, never an older matching packet after
        // a change of registration, source or module revision. An expired
        // or transferred tip without a committed receipt stays unconfirmed.
        await using var query = new NpgsqlCommand($$"""
            with tip as materialized ({{AgentReceiptSummary.LatestSql}})
            select r.received_at, r.envelope->>'observed_at_utc'
              from tip t join public.sli_agent_receipts r
                on r.agent_id=@agent and r.module_id=@module and r.sequence=(t.envelope->>'sequence')::bigint
               and t.received_at=r.received_at and r.envelope=t.envelope
              where r.envelope->>'contract_id'='sli.agent-envelope.v1'
                and r.envelope->>'agent_id'=r.agent_id::text and r.envelope->>'module_id'=r.module_id
                and r.envelope->>'packet_id'=r.packet_id::text and r.envelope->>'source_instance_id'=@source
                and r.envelope->>'generation'=@host and r.envelope->>'policy_revision'=@revision
                and r.envelope->>'channel'=@channel and r.envelope->>'module_version'='1.0.0'
                and r.receipt->>'status'='committed' and r.receipt->>'contract_id'='sli.agent-receipt.v1'
                and r.receipt->>'packet_id'=r.packet_id::text
                and r.receipt->>'payload_sha256'=r.envelope->>'payload_sha256'
                and r.receipt->'committed_cursor'=r.envelope->'cursor_after'
                and r.envelope#>>'{cursor_after,strategy}'=@strategy
                and case when pg_input_is_valid(r.envelope#>>'{cursor_after,token}', 'jsonb')
                    then (r.envelope#>>'{cursor_after,token}')::jsonb ->> @key = @expected else false end
            """, db, tx);
        query.Parameters.AddWithValue("agent",agentId);
        query.Parameters.AddWithValue("module",module);
        query.Parameters.AddWithValue("source",policy.SourceId);
        query.Parameters.AddWithValue("host",sourceHost.ToString("D"));
        query.Parameters.AddWithValue("revision",policy.Revision);
        query.Parameters.AddWithValue("channel",module == NpsPolicy.Nps ? "Security" : "radius-accounting");
        bool security = module == NpsPolicy.Nps;
        query.Parameters.AddWithValue("strategy", security ? "bookmark" : "file_offset");
        query.Parameters.AddWithValue("key", security ? "generation" : "transport_binding");
        query.Parameters.AddWithValue("expected", security ? policy.Text("event_generation")
            : RadiusCursor.Parse(policy.Value["initial_cursor"]).TransportBinding);
        await using var reader = await query.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct)) return State("unconfirmed");
        var stamp = new DateTimeOffset(reader.GetDateTime(0));
        if (stamp > now) return State("unconfirmed");
        var packet = State(now - stamp <= Freshness(agent) ? "received" : "stale");
        packet["received_at"] = Iso8601.Format(stamp);
        if (security && !reader.IsDBNull(1) && Iso8601.TryParseUtc(reader.GetString(1), out var observedAt)
            && observedAt <= now)
        {
            packet["observed_at"] = Iso8601.Format(observedAt);
            packet["observation_stale"] = now - observedAt > Freshness(agent);
        }
        return packet;
    }

    internal static TimeSpan Freshness(JsonObject agent)
    {
        var interval = agent["collection_policy"]?["interval_seconds"]?.GetValue<int>() ?? 60;
        return TimeSpan.FromSeconds(Math.Clamp(interval * 3L, 900, 3600));
    }
}
