using System.Text.Json.Nodes;
using System.Globalization;
using Npgsql;
using NpgsqlTypes;
using Sli.Agent.Protocol;

namespace Sli.Server.Agents.Ingress;

public sealed class AgentSequenceRecovery(NpgsqlConnection connection, NpgsqlTransaction tx)
{
    private async Task<(long Id, JsonObject Details, DateTimeOffset Time)?> LatestAsync(string action, string where, string value, string? module, CancellationToken ct)
    {
        string predicate = where == "target" ? "target=@value and details->>'module_id'=@module" : "details->>'observation_id'=@value";
        await using var command = new NpgsqlCommand($"select id,details::text,occurred_at from sli_agent_audit where action=@action and {predicate} order by id desc limit 1", connection, tx);
        command.Parameters.AddWithValue("action",action); command.Parameters.AddWithValue("value",value);
        if (where == "target") command.Parameters.AddWithValue("module",module!);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? (reader.GetInt64(0),JsonNode.Parse(reader.GetString(1))!.AsObject(),new DateTimeOffset(reader.GetDateTime(2),TimeSpan.Zero)) : null;
    }
    private async Task AuditAsync(string action, string agent, JsonObject details, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("insert into sli_agent_audit(action,actor,target,details) values(@action,@actor,@target,@details)",connection,tx);
        command.Parameters.AddWithValue("action",action); command.Parameters.AddWithValue("actor","agent:"+agent); command.Parameters.AddWithValue("target",agent);
        command.Parameters.AddWithValue("details",NpgsqlDbType.Jsonb,details.ToJsonString()); await command.ExecuteNonQueryAsync(ct);
    }
    public async Task<(DateTimeOffset CapturedAt, DateTimeOffset RestoredAt)?> FindRestoreForTipAsync(DateTimeOffset receivedAt, CancellationToken ct)
    {
        await using var available = new NpgsqlCommand("select to_regclass('public.sli_agent_restore_epochs') is not null", connection, tx);
        if (await available.ExecuteScalarAsync(ct) is not true) return null;

        await using var command = new NpgsqlCommand("""
            select captured_at, restored_at
            from (select captured_at, restored_at from public.sli_agent_restore_epochs
                  order by restored_at desc, restore_id desc limit 1) latest
            where @received < captured_at
            """, connection, tx);
        command.Parameters.AddWithValue("received", receivedAt);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct)
            ? (reader.GetFieldValue<DateTimeOffset>(0), reader.GetFieldValue<DateTimeOffset>(1)) : null;
    }

    public async Task<(string? Observation, bool Authorized, bool ResendDue)> ObserveAsync(AgentIdentity identity,
        Envelope e, JsonObject? previous, DateTimeOffset now, bool canResend, CancellationToken ct, bool restored = false, bool declared = false)
    {
        string agent=e.AgentId; string hash=Packets.Digest(e.ToJson()); string? previousHash=previous is null ? null : Packets.Digest(previous);
        var observed=await LatestAsync("sequence_gap_observed","target",agent,e.ModuleId,ct);
        bool sameTip = observed is { } found && found.Details["previous_hash"]?.GetValue<string>() == previousHash
            && found.Details["key_fingerprint"]?.GetValue<string>() == identity.KeyFingerprint;
        bool samePacket = observed?.Details["envelope_hash"]?.GetValue<string>() == hash;
        var first = Iso8601.TryParseUtc(observed?.Details["first_observed_at"]?.GetValue<string>(), out var stamp)
            ? stamp : observed?.Time ?? now;
        bool resendDue = canResend && now - first > Receipt.FileAuditRetryInterval;
        if (sameTip && !samePacket && !resendDue && !restored && !declared) return default;
        // A gap-marked replacement at the same stalled tip can start resending immediately.
        // The new observation still binds the request token to this exact envelope.
        bool reuseWait = sameTip && resendDue && e.ContinuityState == "gap";
        if (!sameTip || !samePacket)
        {
            long expected=(previous?["sequence"]?.GetValue<long>() ?? 0)+1;
            var details=new JsonObject { ["module_id"]=e.ModuleId,["packet_id"]=e.PacketId,["envelope_hash"]=hash,["previous_hash"]=previousHash,
                ["key_fingerprint"]=identity.KeyFingerprint,["expected_sequence"]=expected.ToString(),["received_sequence"]=e.Sequence.ToString(),
                ["missing_packets"]=(e.Sequence-expected).ToString(),["previous_observed_at"]=previous?["observed_at_utc"]?.DeepClone(),
                ["packet_observed_at"]=e.ObservedAtUtc,["loss_event_count"]=null,["loss_time_bounds_known"]=false,
                ["reason"]="authenticated_sequence_gap",["first_buffer_proven"]=false,
                ["first_observed_at"]=Iso8601.Format(now) };
            await AuditAsync("sequence_gap_observed",agent,details,ct);
            observed=await LatestAsync("sequence_gap_observed","target",agent,e.ModuleId,ct);
            first=now;
        }
        if (observed is null) throw new InvalidOperationException("Recovery observation missing");
        string id=observed.Value.Id.ToString(CultureInfo.InvariantCulture);
        if (await LatestAsync("sequence_gap_accepted","observation",id,null,ct) is not null) return default;
        if (restored || declared) return (id, true, false);
        var authorization=await LatestAsync("sequence_gap_authorized","observation",id,null,ct);
        bool authorized = authorization is not null && now <= authorization.Value.Time.AddMinutes(20);
        return (id, authorized, reuseWait || canResend && now - first > Receipt.FileAuditRetryInterval);
    }
    public Task AcceptAsync(string id, Envelope e, DateTimeOffset now, JsonObject gap, bool unavailable, CancellationToken ct,
        (DateTimeOffset CapturedAt, DateTimeOffset RestoredAt)? restore = null)
    {
        var details = new JsonObject { ["observation_id"]=id,["module_id"]=e.ModuleId,["packet_id"]=e.PacketId,
            ["accepted_at"]=Iso8601.Format(now),["from_sequence"]=gap["from_sequence"]!.DeepClone(),
            ["to_sequence"]=gap["to_sequence"]!.DeepClone(),
            ["reason"]=gap["reason"]?.ToString() == "agent_discarded" ? "agent_discarded" : unavailable ? "agent_resend_unavailable" : "operator_confirmed_sequence_gap" };
        if (restore is { } epoch)
        {
            details["reason"] = "restore";
            details["captured_at"] = Iso8601.Format(epoch.CapturedAt);
            details["restored_at"] = Iso8601.Format(epoch.RestoredAt);
        }
        return AuditAsync("sequence_gap_accepted",e.AgentId,details,ct);
    }
}
