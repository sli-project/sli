using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Ingress;
using Sli.Server.Storage.Direct;

namespace Sli.Server.Agents.Consumer;

internal static class WorkstationJournalInbox
{
    internal static async Task ImportAsync(NpgsqlConnection db, NpgsqlTransaction tx,
        AgentWorkstationInboxConsumer.Inbox row, DirectAdDcRuntime? direct, CancellationToken ct)
    {
        var envelope = Envelope.Parse(row.Envelope);
        if (envelope.ModuleId != WorkstationsModule.ModuleId || envelope.PacketId != row.PacketId.ToString("D")
            || !Guid.TryParseExact(envelope.AgentId, "D", out var agentId)
            || !Guid.TryParseExact(envelope.SourceInstanceId, "D", out var sourceId))
            throw new WorkstationPendingException("agent_packet_attestation_invalid");

        // Serialize publication with the operator assignment and agent lifecycle.
        await using (var agent = new NpgsqlCommand("select id from sli_agents where id=@agent for update", db, tx))
        {
            agent.Parameters.AddWithValue("agent", agentId);
            if (await agent.ExecuteScalarAsync(ct) is null) throw new WorkstationPendingException("module_disabled");
        }
        var scope = await WorkstationJournalAdmission.ReadAsync(db, tx, agentId, envelope.SourceInstanceId, envelope.PolicyRevision, ct)
            ?? throw new WorkstationPendingException("module_disabled");

        if (envelope.ModuleVersion == WorkstationFirewall.ModuleVersion && !scope.Firewall)
            throw new WorkstationPendingException("agent_packet_attestation_invalid");
        bool transportGap;
        int foreignBlocks;
        await using (var receipt = new NpgsqlCommand("""
            select envelope::text,envelope_sha256,(receipt->'transport_gap'='true'::jsonb) is true,
                   receipt->>'journal_sha256', (receipt->>'foreign_machine_count')::bigint,
                   coalesce((receipt->>'foreign_firewall_blocks')::integer,0) from sli_agent_receipts
            where packet_id=@packet and agent_id=@agent and module_id='sli.workstations' and receipt->>'status'='committed'
            """, db, tx))
        {
            receipt.Parameters.AddWithValue("packet", row.PacketId);
            receipt.Parameters.AddWithValue("agent", agentId);
            await using var stored = await receipt.ExecuteReaderAsync(ct);
            if (!await stored.ReadAsync(ct) || !WorkstationJsonEquality.Equals(JsonNode.Parse(stored.GetString(0)), row.Envelope)
                || stored.GetString(1) != Packets.Digest(row.Envelope)
                || (stored.IsDBNull(3) ? envelope.PayloadSha256 : stored.GetString(3)) != Packets.Digest(row.Packet)
                || !stored.IsDBNull(3) && (stored.IsDBNull(4) || stored.GetInt64(4) <= 0
                    || envelope.RecordCount - stored.GetInt64(4) != row.Rows.Count))
                throw new WorkstationPendingException("agent_packet_attestation_invalid");
            transportGap = stored.GetBoolean(2);
            foreignBlocks = stored.GetInt32(5);
            if (foreignBlocks != 0 && (foreignBlocks < 0 || stored.IsDBNull(3) || foreignBlocks > stored.GetInt64(4)))
                throw new WorkstationPendingException("agent_packet_attestation_invalid");
        }
        JsonArray verified;
        try { verified = AgentWorkstationValidator.Validate(envelope, row.Packet, WorkstationPolicy.Parse(scope.Config), sourceId, transportGap, foreignBlocks); }
        catch (ProtocolException) { throw new WorkstationPendingException("agent_packet_attestation_invalid"); }
        if (!WorkstationJsonEquality.Equals(verified, row.Rows) || !WorkstationJournalAdmission.MatchesRows(scope, verified))
            throw new WorkstationPendingException("agent_packet_attestation_invalid");
        if (verified.Count == 0) return;
        if (direct is null) throw new WorkstationPendingException("agent_storage_unavailable");

        var authorization = await DirectRuntimeAuthorization.LoadAsync(db, tx, DateTime.UtcNow, ct)
            ?? throw new WorkstationPendingException("agent_storage_unavailable");
        var inputs = DirectAdDcPacket.PrepareBatch(verified);
        var channel = await DirectDictionaries.ResolveAsync(authorization, direct.Worker,
            inputs.Select(input => ("channel", input.Projection.Channel)).Distinct().ToArray(), ct);
        var reservations = await DirectEventIdentityStore.ReserveBatchAsync(authorization, direct.Worker, scope.ServerId,
            inputs.Select(input => new DirectEventRequest(channel[("channel", input.Projection.Channel)],
                input.Row["record_id"]!.GetValue<long>(), input.Time, input.Row, input.Projection.IdentityHash)).ToArray(), ct);
        var context = row.Packet["context"]!["workstations"]!;
        var signatures = WorkstationSignatureEvidence.Validate(context["process_signatures"], verified,
            row.Packet["header"]!["observed_at_utc"]!.GetValue<string>());
        var events = inputs.Select(input =>
        {
            var result = (ShortEventRow.Create(reservations[input.Ordinal].Id, scope.DomainId, input.Row,
                input.Projection, scope.ServerId, workstation: true) ?? throw new WorkstationPendingException("workstation_journal_event_not_mapped"))
                with { Computer = scope.Computer, PacketId = row.PacketId, PacketOrdinal = input.Ordinal };
            if (input.Projection.EventKind != 4688) return result;
            long recordId = input.Row["record_id"]!.GetValue<long>();
            string? drive = context["process_drive_types"]?[recordId.ToString(System.Globalization.CultureInfo.InvariantCulture)]?.GetValue<string>();
            signatures.TryGetValue(recordId, out var signature);
            string? status = signature?["measurement"]?["status"]?.GetValue<string>();
            if (result.Fields.GetValueOrDefault("NewProcessName") != signature?["path"]?.GetValue<string>()) status = null;
            if (drive is null && status is not ("signed" or "unsigned")) return result;
            var fields = new Dictionary<string, string?>(result.Fields);
            if (drive is not null) fields["ProcessDriveType"] = drive;
            if (status is "signed" or "unsigned") fields["ProcessSignatureStatus"] = status;
            return result with { Fields = fields };
        }).ToArray();
        var payload = ShortEventWriter.Encode(events);
        var retired = reservations.Where(reservation => reservation.Retired).Select(reservation => reservation.Id).ToHashSet();
        if (retired.Count > 0)
        {
            foreach (var item in payload.OfType<JsonObject>())
            {
                if (retired.Contains(item["event_id"]!.GetValue<long>()))
                    item["retired_candidate"] = true;
            }
        }
        await using var publish = new NpgsqlCommand("select public.write_workstation_journal412(@packet,@events)", db, tx);
        publish.Parameters.AddWithValue("packet", row.PacketId);
        publish.Parameters.AddWithValue("events", NpgsqlDbType.Jsonb, payload.ToJsonString());
        try { await publish.ExecuteNonQueryAsync(ct); }
        catch (PostgresException error) when (error.MessageText == "module_disabled")
        { throw new WorkstationPendingException("module_disabled"); }
        if (context[WorkstationSigma.Key] is JsonObject)
        {
            await using var installed = new NpgsqlCommand("select to_regprocedure('public.enqueue_workstation_sigma608(uuid,jsonb,text)') is not null", db, tx);
            if (await installed.ExecuteScalarAsync(ct) is not true) return;
            await using var enqueue = new NpgsqlCommand("select public.enqueue_workstation_sigma608(@packet,@events,@binding)", db, tx);
            enqueue.Parameters.AddWithValue("packet", row.PacketId);
            enqueue.Parameters.AddWithValue("events", NpgsqlDbType.Jsonb, payload.ToJsonString());
            enqueue.Parameters.AddWithValue("binding", AgentWorkstationAuditConsent.ProfileSha256(scope.Config));
            await enqueue.ExecuteNonQueryAsync(ct);
        }
    }
}
