using System.Security.Cryptography.X509Certificates;
using System.Globalization;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Workstations;

namespace Sli.Server.Agents.Ingress;

public interface IAgentPacketService
{
    Task<JsonObject> ReceiveAsync(NpgsqlConnection connection, NpgsqlTransaction transaction, AgentIdentity identity,
        X509Certificate2 peer, JsonNode? packet, CancellationToken ct, string? fileAuditRecovery = null);
}

public sealed class AgentPacketService(TimeProvider clock, AgentInboxLimits limits, AgentIngressDiagnostics diagnostics) : IAgentPacketService
{
    public async Task<JsonObject> ReceiveAsync(NpgsqlConnection connection, NpgsqlTransaction transaction, AgentIdentity identity,
        X509Certificate2 peer, JsonNode? packet, CancellationToken ct, string? fileAuditRecovery = null)
    {
        Envelope envelope;
        using (var ec = peer.GetECDsaPublicKey())
        using (var rsa = peer.GetRSAPublicKey())
            envelope = ec is not null ? PacketVerifier.Verify(packet,ec) : rsa is not null ? PacketVerifier.Verify(packet,rsa)
                : throw new ProtocolException("agent_signature_invalid");
        var payload=packet!["payload"]!.AsObject(); var ledger=new AgentPacketLedger(connection,transaction);
        var now=Iso8601.Truncate(clock.GetUtcNow());
        JsonObject Reject(string code,string status="rejected") => AgentReceipt.Make(envelope,status,code,null);
        JsonObject DcReject(string reason)
        {
            var receipt = Reject(reason);
            receipt["transport_advanced"] = true;
            return receipt;
        }
        JsonObject FileReject(string reason,bool advanced=false,string status="rejected")
        {
            var receipt=Reject(Receipt.FileAuditInvalid,status);
            // Older agents require an allowlisted reason to quarantine a final rejection.
            bool detailed=AgentFileAuditValidator.IsPayloadDetail(reason);
            receipt["error_reason"]=detailed ? Receipt.FileAuditInvalidPayload : reason;
            if (detailed) receipt["error_detail"]=reason;
            receipt["transport_advanced"]=advanced;
            return receipt;
        }
        if (envelope.AgentId != identity.Id.ToString("D")) return Reject("agent_identity_mismatch");
        bool accounting=envelope.ModuleId==NpsPolicy.Accounting;
        bool fileAudit=envelope.ModuleId==FileAuditPolicy.ModuleId;
        Guid? unavailable = Guid.TryParseExact(fileAuditRecovery, "D", out var token) && token != Guid.Empty ? token : null;
        bool canResend = fileAudit && (fileAuditRecovery == Receipt.FileAuditRecoverySupported || unavailable is not null);
        var summary=fileAudit ? await ledger.SummaryAsync(envelope,ct) : null;
        if (summary?["expired_envelope"] is JsonObject rejected && rejected["sequence"]?.GetValue<long>()==envelope.Sequence
            && JsonRead.TryString(summary["expired_envelope_rejection"],out var priorReason) && AgentFileAuditValidator.IsRejectionReason(priorReason))
            return Packets.Digest(rejected)==Packets.Digest(envelope.ToJson()) ? FileReject(priorReason,true) : Reject("agent_sequence_conflict");
        var existing=accounting ? await ledger.ExistingAsync(envelope,ct) : null;
        bool filePermissions=fileAudit &&
            await AgentPolicyAssignments.FilePermissionsAvailableAsync(connection,transaction,ct);
        bool fileActivity=filePermissions && await AgentPolicyAssignments.FileActivityAvailableAsync(connection,transaction,ct);
        using var fileAdmission=filePermissions ? AgentPolicyAssignments.HoldFilePermissions() : null;
        WorkstationJournalScope? workstationScope=null;
        bool fileRevisionMismatch=false;
        bool nativeActivity=filePermissions && !AgentFileAuditValidator.PermissionsOnly(payload);
        bool invalidFileFormat=nativeActivity && !AgentFileAuditValidator.NativeEventsOnly(payload);
        if (existing is null && envelope.ModuleId!="sli.heartbeat")
        {
            bool enabled=filePermissions
                ? await AgentPolicyAssignments.FilePermissionsAllowedAsync(connection,transaction,
                    identity.Id,envelope.PolicyRevision,true,ct)
                : await AgentPolicyAssignments.ModuleEnabledAsync(connection,transaction,envelope.ModuleId,ct);
            if (filePermissions && !enabled)
            {
                // Check current opt-in separately. Neither a stale revision nor a pending apply authorizes intake.
                fileRevisionMismatch=await AgentPolicyAssignments.FilePermissionsAllowedAsync(connection,transaction,identity.Id,null,true,ct);
                if (!fileRevisionMismatch && await AgentPolicyAssignments.FilePermissionsAllowedAsync(connection,transaction,identity.Id,null,false,ct))
                    return FileReject(Receipt.FileAuditActivityUnavailable,status:"retry_later");
            }
            if (envelope.ModuleId==WorkstationsModule.ModuleId && await WorkstationJournalAdmission.AvailableAsync(connection,transaction,ct))
            {
                if (envelope.Channel != "workstations") return Reject("agent_workstations_packet_invalid");
                workstationScope=await WorkstationJournalAdmission.ReadAsync(connection,transaction,identity.Id,
                    envelope.SourceInstanceId,null,ct);
                enabled=workstationScope is not null;
            }
            if(!enabled && !accounting && !fileRevisionMismatch) return Reject("module_disabled");
            if(filePermissions && fileAdmission is null) return Reject("file_audit_plugin_unavailable","retry_later");
            var state=await ledger.AgentStateAsync(identity.Id,ct);
            if(accounting)
            {
                if(AgentPolicyAssignments.FindCurrent(state.Assignments,envelope.ModuleId) is null)
                    return Reject("module_disabled");
                if(!enabled) return Reject("agent_radius_accounting_paused","retry_later");
            }
            else if(state.Assignments.OfType<JsonObject>().Any(m=>m["module_id"]?.ToString()==envelope.ModuleId && m["enabled"] is JsonValue flag
                && flag.TryGetValue<bool>(out var enabled) && !enabled)) return Reject("module_disabled");
        }
        if(!accounting) existing=await ledger.ExistingAsync(envelope,ct);
        if (existing is not null)
        {
            if (existing.Value.Hash != Packets.Digest(envelope.ToJson())) return Reject("agent_sequence_conflict");
            // A lost acknowledgement must resolve to the existing digest even after reassignment.
            if (invalidFileFormat) return FileReject(Receipt.FileAuditInvalidFormat);
            if (nativeActivity && !fileActivity)
                return FileReject(Receipt.FileAuditActivityUnavailable,status:"retry_later");
            var duplicate=existing.Value.Receipt; duplicate["status"]="duplicate"; return duplicate;
        }
        if (!fileAudit) summary=await ledger.SummaryAsync(envelope,ct);
        var expired=summary?["expired_envelope"] as JsonObject;
        if (expired?["sequence"]?.GetValue<long>() == envelope.Sequence)
        {
            if (Packets.Digest(expired)!=Packets.Digest(envelope.ToJson())) return Reject("agent_sequence_conflict");
            if (envelope.ModuleId == AgentAdDcValidator.Live
                && JsonRead.TryString(summary?["expired_envelope_rejection"], out var reason) && Receipt.IsDcRejectionReason(reason))
                return DcReject(reason);
            var refusal = Reject("agent_packet_expired");
            if (summary?["sequence_gap"] is JsonObject gap && gap["packet_id"]?.GetValue<string>() == envelope.PacketId)
                refusal["sequence_gap"] = gap.DeepClone();
            return refusal;
        }
        if (await ledger.PacketExistsAsync(envelope.PacketId,envelope.AgentId,ct)) return Reject("agent_packet_id_conflict");
        // Replays above must resolve against the original digest, even after a policy change.
        if (workstationScope is not null && workstationScope.Config["policy_revision"]?.ToString() != envelope.PolicyRevision)
        {
            var retry = Reject(Receipt.WorkstationRevisionMismatch, "retry_later");
            retry["policy_revision"] = workstationScope.Config["policy_revision"]?.DeepClone();
            return retry;
        }
        var age=now-Iso8601.ParseUtc(envelope.ObservedAtUtc);
        if (age < TimeSpan.FromMinutes(-5)) return Reject("agent_replay_window");
        var (previous, tipReceivedAt)=await ledger.LatestAsync(envelope,ct);
        long lastSequence=previous?["sequence"]?.GetValue<long>() ?? 0;
        bool aheadOfTip = envelope.Sequence - 1 > lastSequence;
        bool pastReplayWindow = age > TimeSpan.FromDays(7);
        bool declared = workstationScope is not null && aheadOfTip && envelope.ContinuityState == "gap"
            && payload["continuity"] is JsonObject continuity
            && JsonRead.TryInteger(continuity[Receipt.DiscardedFrom], out var first) && first == lastSequence + 1;
        if (pastReplayWindow && !declared && !(canResend && aheadOfTip))
        {
            // Only the next signed packet can move the transport tip. No events or delivery receipt are stored.
            bool known=envelope.ModuleId is "sli.heartbeat" or "sli.windows-eventlog" or AgentAdDcValidator.Live or AgentAdDcValidator.History
                or SnapshotPolicy.Ad or SnapshotPolicy.Gpo or WorkstationsModule.ModuleId or FileAuditPolicy.ModuleId or NpsPolicy.Nps or NpsPolicy.Accounting;
            if (known && Follows(envelope,previous)) await ledger.ExpireAsync(envelope,previous,summary,ct);
            return Reject("agent_packet_expired");
        }
        bool transportGap=summary?["expiry_pending"]?.GetValue<bool>() == true && Follows(envelope,previous);
        if (transportGap && envelope.ContinuityState != "gap") return Reject("agent_reset_invalid");
        bool markedTransportGap = transportGap || aheadOfTip && envelope.ContinuityState == "gap";
        int foreignMachines = 0, foreignBlocks = 0;
        JsonArray? rows=null; SnapshotPrepared? snapshot=null; JsonObject? workstationCurrent=null, hardware=null, software=null;
        if (envelope.ModuleId == "sli.heartbeat")
        {
            if (envelope.SourceInstanceId != identity.HostId.ToString("D") || !HeartbeatValidator.IsValid(identity.HostId,envelope.Channel,envelope.Generation,envelope.ModuleVersion,envelope.PolicyRevision,payload,transportGap ? "not_proven" : envelope.ContinuityState,envelope.FilteredCount,envelope.LostCount)) return Reject("agent_heartbeat_invalid");
        }
        else if (envelope.ModuleId == "sli.windows-eventlog")
        {
            var state=await ledger.AgentStateAsync(identity.Id,ct);
            bool assigned=state.Assignments.Any(n => n is JsonValue v && v.TryGetValue<string>(out var s) && s == envelope.ModuleId
                || n is JsonObject o && o["module_id"] is JsonValue module && module.TryGetValue<string>(out var name) && name == envelope.ModuleId
                && o["enabled"] is JsonValue enabled && enabled.TryGetValue<bool>(out var on) && on);
            if (!assigned) return Reject("agent_module_not_assigned");
            var binding=await ledger.BindingAsync(envelope,ct);
            if (binding is null || binding.Value.SourceId != envelope.SourceInstanceId || binding.Value.Channel != envelope.Channel
                || binding.Value.Version != envelope.ModuleVersion || binding.Value.Revision != envelope.PolicyRevision) return Reject("agent_source_not_bound");
            if (envelope.PayloadContract != CollectionPacket.Contract) return Reject("agent_module_unsupported");
            try { rows=EventLogValidator.Validate(envelope,payload,binding.Value.SourceName); }
            catch (ProtocolException) { return Reject("agent_collection_packet_invalid"); }
        }
        else if (envelope.ModuleId is AgentAdDcValidator.Live or AgentAdDcValidator.History)
        {
            var state=await ledger.AgentStateAsync(identity.Id,ct);
            bool assigned=state.Assignments.Any(n => n is JsonValue v && v.TryGetValue<string>(out var s) && s==envelope.ModuleId
                || n is JsonObject o && o["module_id"] is JsonValue module && module.TryGetValue<string>(out var name) && name==envelope.ModuleId
                && o["enabled"] is JsonValue enabled && enabled.TryGetValue<bool>(out var on) && on);
            if (!assigned) return Reject("agent_module_not_assigned");
            // A refusal can advance only this authenticated DC's next signed bookmark.
            // Keep the transport checkpoint separate from accepted receipts and event rows.
            async Task<JsonObject> RefuseDcAsync(string reason)
            {
                if (envelope.ModuleId != AgentAdDcValidator.Live || !Follows(envelope, previous)
                    || !AgentAdDcValidator.CanAdvanceRejected(envelope, payload, state.SourceHost ?? identity.HostId))
                    return Reject(reason);
                await ledger.ExpireAsync(envelope, previous, summary, ct, reason);
                return DcReject(reason);
            }
            JsonObject? policy=null; string? sourceName=null;
            if (AgentPolicyAssignments.FindCurrent(state.Assignments,envelope.ModuleId) is not null)
            {
                var assignment=await AgentPolicyAssignments.ResolveAsync(connection,transaction,state.Assignments,identity.Id,envelope.ModuleId,envelope.PolicyRevision,ct);
                if (assignment is null) return await RefuseDcAsync("agent_source_not_bound");
                try
                {
                    if (assignment["config"] is not null and not JsonObject) return Reject("agent_source_not_bound");
                    policy=AgentAdDcValidator.NormalizePolicy(assignment["config"] as JsonObject ?? new JsonObject(),envelope.ModuleId==AgentAdDcValidator.History);
                    sourceName=policy["source_name"]!.GetValue<string>();
                    if (envelope.SourceInstanceId!=(state.SourceHost ?? identity.HostId).ToString("D") || envelope.Channel!="ad-dc"
                        || !AgentAdDcValidator.SupportsVersion(envelope.ModuleVersion) || envelope.PolicyRevision!=policy["policy_revision"]!.GetValue<string>()) return Reject("agent_source_not_bound");
                }
                catch(Exception e) when (e is AgentException or ProtocolException or ArgumentException or InvalidOperationException or FormatException)
                { return Reject("agent_source_not_bound"); }
            }
            else
            {
                var binding=await ledger.BindingAsync(envelope,ct);
                if (binding is null || binding.Value.SourceId!=envelope.SourceInstanceId || binding.Value.Channel!=envelope.Channel
                    || !AgentAdDcValidator.SupportsVersion(envelope.ModuleVersion) || binding.Value.Revision!=envelope.PolicyRevision) return Reject("agent_source_not_bound");
                sourceName=binding.Value.SourceName;
            }
            if (envelope.PayloadContract!=CollectionPacket.Contract) return Reject("agent_module_unsupported");
            // Only the stored assignment for the signed revision can authorize a log.
            // Draining an older revision never changes the current collection settings.
            string? optional = envelope.ModuleId == AgentAdDcValidator.Live && payload["header"] is JsonObject header
                && JsonRead.TryString(header["channel"], out var channel) && (DcCursor.Optional(channel) || channel == DcCursor.DfsReplication)
                ? channel : null;
            if (optional is not null && policy?["channels"]?[optional]?.GetValue<bool>() != true)
                return await RefuseDcAsync(Receipt.DcChannelNotConfigured);
            try { rows=AgentAdDcValidator.Validate(envelope,payload,policy,sourceName,transportGap); }
            catch (ProtocolException) { return await RefuseDcAsync("agent_collection_packet_invalid"); }
            // Repair policies saved before channel registration was introduced.
            if (optional is not null && rows.Count > 0)
                await Control.AgentPolicyStore.RegisterChannelsAsync(connection, transaction, [optional], ct);
            // Both names must resolve uniquely. A shared short label across domains
            // is never enough to accuse or merge two computers.
            var expectedSource=await Registry.AgentEnrollmentService.ResolveDcAsync(connection,transaction,sourceName,ct,identity.Id);
            if(expectedSource is {} expectedDc)
                foreach(var machine in rows.OfType<JsonObject>().Select(r=>r["machine_name"]?.GetValue<string>()).Where(n=>n is { Length: >0 and <=253 }).Distinct(StringComparer.OrdinalIgnoreCase))
                    if(await Registry.AgentEnrollmentService.ResolveDcAsync(connection,transaction,machine!,ct) is {} actualDc && actualDc.Server!=expectedDc.Server)
                    {
                        await using var conflict=new NpgsqlCommand("update sli_agents set rights_probe=jsonb_set(rights_probe,'{identity_conflict}',@details::jsonb) where id=@id",connection,transaction);
                        conflict.Parameters.AddWithValue("id",identity.Id);
                        conflict.Parameters.AddWithValue("details",new JsonObject { ["computer"]=expectedDc.Name,["other_computer"]=actualDc.Name,["observed_at"]=now.ToString("O") }.ToJsonString());
                        await conflict.ExecuteNonQueryAsync(ct);
                        return Reject("agent_identity_computer_conflict");
                    }
        }
        else if (envelope.ModuleId is SnapshotPolicy.Ad or SnapshotPolicy.Gpo)
        {
            var state=await ledger.AgentStateAsync(identity.Id,ct);
            try { snapshot=await SnapshotIngress.ValidateAsync(connection,transaction,identity,envelope,payload,state.Assignments,ct,transportGap); }
            catch (ProtocolException e) { return Reject(e.Code); }
        }
        else if (envelope.ModuleId == WorkstationsModule.ModuleId)
        {
            var state=await ledger.AgentStateAsync(identity.Id,ct);
            try
            {
                var current=AgentPolicyAssignments.FindCurrent(state.Assignments,envelope.ModuleId) ?? throw new AgentException("agent_module_not_assigned");
                var assignment=await AgentPolicyAssignments.ResolveAsync(connection,transaction,state.Assignments,identity.Id,envelope.ModuleId,envelope.PolicyRevision,ct)
                    ?? throw new AgentException("agent_module_not_assigned");
                var selected=WorkstationPolicy.Parse(assignment["config"] as JsonObject ?? new JsonObject());
                if (WorkstationHardware.IsPacket(envelope, payload))
                {
                    if (workstationScope is null || !await WorkstationHardwareInventory.AvailableAsync(connection, transaction, ct))
                        return Reject("agent_workstation_inventory_unavailable", "retry_later");
                    hardware = WorkstationHardwareInventory.Validate(envelope, payload, selected, state.SourceHost ?? identity.HostId);
                }
                else if (WorkstationSoftware.IsPacket(envelope, payload))
                {
                    if (workstationScope is null || !await WorkstationSoftwareInventory.AvailableAsync(connection, transaction, ct))
                        return Reject("agent_workstation_inventory_unavailable", "retry_later");
                    software = WorkstationSoftwareInventory.Validate(envelope, payload, selected, state.SourceHost ?? identity.HostId);
                }
                else
                {
                    if (envelope.ModuleVersion == WorkstationFirewall.ModuleVersion && workstationScope?.Firewall != true)
                        return Reject("agent_workstations_packet_invalid");
                    workstationCurrent=current["config"] as JsonObject ?? new JsonObject();
                    rows=AgentWorkstationValidator.Validate(envelope,payload,selected,state.SourceHost ?? identity.HostId,markedTransportGap && workstationScope is not null);
                    if (payload["context"]?["workstations"]?[WorkstationSigma.Key] is JsonObject sigma
                        && (workstationScope is null || !await Control.WorkstationSigmaControl.WasGrantedAsync(
                            connection, transaction, envelope, workstationScope, sigma, rows, ct)))
                        return Reject("agent_workstations_packet_invalid");
                    if (workstationScope is not null)
                    {
                        foreignMachines = WorkstationJournalAdmission.FilterComputer(workstationScope, rows, ref payload, out foreignBlocks);
                        if (!WorkstationJournalAdmission.MatchesRows(workstationScope, rows))
                            return Reject("agent_workstations_packet_invalid");
                    }
                }
            }
            catch (Exception e) when (e is AgentException or ProtocolException or InvalidOperationException or ArgumentException)
            { return Reject("agent_workstations_packet_invalid"); }
        }
        else if (fileAudit)
        {
            var state=await ledger.AgentStateAsync(identity.Id,ct);
            var host=state.SourceHost ?? identity.HostId;
            string? reason=null;
            try
            {
                if (!AgentFileAuditValidator.MatchesHost(envelope,host))
                    throw new ProtocolException(Receipt.FileAuditInvalid,Receipt.FileAuditHostMismatch);
                if (fileRevisionMismatch)
                {
                    // The verified current assignment authorizes a new submission, never intake of the old packet.
                    var current=AgentPolicyAssignments.FindCurrent(state.Assignments,FileAuditPolicy.ModuleId);
                    if (current?["config"] is not JsonObject config) return Reject("module_disabled");
                    var revision=AgentFileAuditPolicy.Parse(config).Revision;
                    var refusal=FileReject(Receipt.FileAuditRevisionMismatch);
                    if (await AgentPolicyAssignments.FilePermissionsAllowedAsync(connection,transaction,identity.Id,revision,true,ct))
                        refusal["policy_revision"]=revision;
                    return refusal;
                }
                var assignment=await AgentPolicyAssignments.ResolveAsync(connection,transaction,state.Assignments,identity.Id,envelope.ModuleId,envelope.PolicyRevision,ct)
                    ?? throw new ProtocolException(Receipt.FileAuditInvalid,Receipt.FileAuditRevisionMismatch);
                var policy=AgentFileAuditPolicy.Parse(assignment["config"] as JsonObject ?? new JsonObject());
                if (invalidFileFormat)
                    throw new ProtocolException(Receipt.FileAuditInvalid,Receipt.FileAuditInvalidFormat);
                if (nativeActivity && !fileActivity)
                    return FileReject(Receipt.FileAuditActivityUnavailable,status:"retry_later");
                rows=AgentFileAuditValidator.Validate(envelope,payload,policy,host,
                    serverFileEventsOnly:nativeActivity,transportGap:markedTransportGap);
            }
            catch (ProtocolException e) { reason=e.Reason ?? Receipt.FileAuditInvalidPayload; }
            catch (Exception e) when (e is AgentException or InvalidOperationException or ArgumentException)
            { reason=AgentFileAuditValidator.InvalidPolicy; }
            if (reason is not null)
            {
                // Only a signed packet on the bound, contiguous stream can move the transport tip.
                // Its events and receipt never enter the accepted inbox or evidence ledger.
                bool advanced=fileActivity && AgentFileAuditValidator.CanAdvanceRejected(envelope,host) && Follows(envelope,previous);
                if (advanced) await ledger.ExpireAsync(envelope,previous,summary,ct,reason);
                return FileReject(reason,advanced);
            }
        }
        else if (envelope.ModuleId is NpsPolicy.Nps or NpsPolicy.Accounting)
        {
            var state=await ledger.AgentStateAsync(identity.Id,ct);
            try
            {
                var current=AgentPolicyAssignments.FindCurrent(state.Assignments,envelope.ModuleId) ?? throw new AgentException("agent_module_not_assigned");
                var currentPolicy=NpsPolicy.Parse(envelope.ModuleId,current["config"] as JsonObject ?? new JsonObject());
                var assignment=await AgentPolicyAssignments.ResolveAsync(connection,transaction,state.Assignments,identity.Id,envelope.ModuleId,envelope.PolicyRevision,ct)
                    ?? throw new AgentException("agent_nps_policy_not_retained");
                var policy=NpsPolicy.Parse(envelope.ModuleId,assignment["config"] as JsonObject ?? new JsonObject());
                if (policy.SourceId != currentPolicy.SourceId) throw new AgentException("agent_nps_policy_not_retained");
                rows=envelope.ModuleId==NpsPolicy.Nps
                    ? AgentNpsValidator.Validate(envelope,payload,policy,state.SourceHost ?? identity.HostId)
                    : AgentRadiusValidator.Validate(envelope,payload,policy,state.SourceHost ?? identity.HostId);
                if (envelope.ModuleId == NpsPolicy.Accounting &&
                    !await AgentPolicyAssignments.AccountingSourceEnabledAsync(connection,transaction,currentPolicy,policy,ct))
                    return Reject("agent_radius_accounting_paused","retry_later");
            }
            catch (Exception e) when (e is AgentException or ProtocolException or InvalidOperationException or ArgumentException)
            { return Reject("agent_nps_packet_invalid"); }
        }
        else throw new NotSupportedException("Agent module is not implemented by this ingress slice");
        if (previous is not null && (previous["source_instance_id"]!.GetValue<string>() != envelope.SourceInstanceId || previous["channel"]!.GetValue<string>() != envelope.Channel)) return Reject("agent_stream_identity_changed");
        if (envelope.Sequence <= lastSequence) return Reject("agent_sequence_replayed");
        long expected=checked(lastSequence+1);
        var recovery=new AgentSequenceRecovery(connection,transaction);
        string? observation=null;
        JsonObject? sequenceGap=null;
        bool confirmedUnavailable=false;
        (DateTimeOffset CapturedAt, DateTimeOffset RestoredAt)? restore=null;
        if (aheadOfTip)
        {
            if (envelope.ModuleId == "sli.heartbeat" && (envelope.CursorAfter.Strategy != "record_id" || envelope.CursorAfter.Token != envelope.Sequence.ToString(System.Globalization.CultureInfo.InvariantCulture))) return Reject("agent_heartbeat_invalid");
            if (!declared && !pastReplayWindow && previous is not null && tipReceivedAt is { } receivedAt)
                restore=await recovery.FindRestoreForTipAsync(receivedAt,ct);
            var decision=await recovery.ObserveAsync(identity,envelope,previous,now,canResend,ct,restore is not null,declared);
            observation=decision.Observation;
            if (!decision.Authorized)
            {
                var retry=Reject("agent_sequence_gap","retry_later");
                if (workstationScope is not null) retry["expected_sequence"] = expected;
                var request=summary?["sequence_resend"] as JsonObject;
                bool requestMatches = canResend && observation is not null && request?["observation_id"]?.GetValue<string>() == observation;
                if (!decision.ResendDue && !requestMatches) return retry;
                if (!requestMatches)
                {
                    summary ??= new JsonObject();
                    request=new JsonObject { ["observation_id"]=observation,["token"]=Guid.NewGuid().ToString("D") };
                    summary["sequence_resend"]=request;
                    await ledger.SaveSummaryAsync(envelope,summary,ct);
                }
                var requestedToken=Guid.Parse(request!["token"]!.GetValue<string>());
                confirmedUnavailable=unavailable==requestedToken;
                if (!confirmedUnavailable)
                {
                    retry["resend"]=new JsonObject { ["from_sequence"]=expected,["token"]=requestedToken.ToString("D") };
                    return retry;
                }
            }
            sequenceGap=new JsonObject {
                ["module_id"]=envelope.ModuleId,["packet_id"]=envelope.PacketId,["accepted_at"]=Iso8601.Format(now),
                ["from_sequence"]=expected.ToString(CultureInfo.InvariantCulture),
                ["to_sequence"]=(envelope.Sequence-1).ToString(CultureInfo.InvariantCulture)
            };
            if (declared) sequenceGap["reason"] = "agent_discarded";
        }
        if (pastReplayWindow)
        {
            // The missing interval is recorded, but the packet itself still expires.
            summary ??= new JsonObject();
            summary["sequence_gap"] = sequenceGap!.DeepClone();
            summary.Remove("sequence_resend");
            await ledger.ExpireAsync(envelope,previous,summary,ct);
            await recovery.AcceptAsync(observation!,envelope,now,sequenceGap,confirmedUnavailable,ct);
            var refusal=Reject("agent_packet_expired");
            refusal["sequence_gap"]=sequenceGap;
            return refusal;
        }
        if (observation is null)
        {
            if (previous is not null && previous["generation"]!.GetValue<string>() == envelope.Generation)
            {
                if (!JsonNode.DeepEquals(previous["cursor_after"],envelope.CursorBefore.ToJson())) return Reject("agent_cursor_mismatch");
            }
            else if (envelope.CursorBefore.Token != "" || previous is not null && envelope.ContinuityState != "gap") return Reject("agent_reset_invalid");
        }
        if (envelope.ModuleId == "sli.heartbeat" && (envelope.CursorAfter.Strategy != "record_id" || envelope.CursorAfter.Token != envelope.Sequence.ToString(System.Globalization.CultureInfo.InvariantCulture))) return Reject("agent_heartbeat_invalid");
        if (workstationCurrent is not null)
        {
            var workstationPolicy=WorkstationPolicy.Parse(workstationCurrent);
            if (await AgentWorkstationRate.IsLimitedAsync(connection,transaction,identity.Id,rows!,workstationPolicy,ct))
                return Reject("agent_workstations_rate_limit","retry_later");
        }
        if (envelope.ModuleId==AgentAdDcValidator.History && await ledger.HistoryPendingAsync(identity.Id,ct))
            return Reject("agent_history_pending","retry_later");
        var receipt=AgentReceipt.Make(envelope,"committed",null,now);
        if ((fileAudit || workstationScope is not null) && markedTransportGap
            || envelope.ModuleId == AgentAdDcValidator.Live && transportGap) receipt["transport_gap"]=true;
        if (sequenceGap is not null && (fileAudit || declared)) receipt["sequence_gap"]=sequenceGap.DeepClone();
        if (foreignMachines > 0)
        {
            // Keep the signed digest for retransmission and bind the reduced inbox to this receipt.
            receipt["journal_sha256"] = Packets.Digest(payload);
            receipt["foreign_machine_count"] = foreignMachines;
            if (foreignBlocks > 0) receipt["foreign_firewall_blocks"] = foreignBlocks;
        }
        (string? quota, short? dcGap) = snapshot is null
            ? await AgentInboxQuota.AssessAsync(connection,transaction,envelope,payload,hardware is null && software is null ? rows : new JsonArray(),
                receipt,limits,diagnostics,AgentDcGap.ForValidatedPacket(envelope,payload,markedTransportGap),ct)
            : (await SnapshotIngress.CheckQuotaAsync(connection,transaction,snapshot,receipt,limits,ct), (short?)null);
        if (quota is not null) return Reject(quota,"retry_later");
        if (software is not null
            && !await WorkstationSoftwareInventory.StoreAsync(connection, transaction, workstationScope!,
                Guid.Parse(envelope.SourceInstanceId), now, software, ct))
            return Reject("agent_workstations_packet_invalid");
        await ledger.StoreAsync(envelope,payload,rows,receipt,ct,dcGap);
        if (foreignMachines > 0)
        {
            summary ??= new JsonObject();
            summary["foreign_machine_count"] = (summary["foreign_machine_count"]?.GetValue<long>() ?? 0) + foreignMachines;
            if (envelope.ContinuityState != "gap") await ledger.SaveSummaryAsync(envelope,summary,ct);
        }
        if (hardware is not null)
            await WorkstationHardwareInventory.StoreAsync(connection, transaction, workstationScope!, Guid.Parse(envelope.SourceInstanceId),
                Guid.Parse(envelope.PacketId), Iso8601.ParseUtc(envelope.ObservedAtUtc), hardware, ct);
        if (filePermissions)
            await RecordFileAuditEventAsync(connection,transaction,identity.Id,envelope.PolicyRevision,payload,now,ct);
        if (envelope.ContinuityState=="gap")
        {
            var gapContext = envelope.ModuleId switch
            {
                WorkstationsModule.ModuleId when hardware is null && software is null => payload["context"]?["workstations"],
                FileAuditPolicy.ModuleId => payload["context"],
                _ => null,
            };
            var journalContext = envelope.ModuleId == AgentAdDcValidator.Live ? payload["context"]?["ad_dc"]
                : envelope.ModuleId == WorkstationsModule.ModuleId ? gapContext : null;
            if (journalContext?[JournalBoundary.Capability] is JsonObject loss)
                await AgentJournalGap.StoreAsync(connection, transaction, Guid.Parse(envelope.SourceInstanceId), loss, now, ct);
            string? channel = gapContext?["oversized_records"] is JsonArray ? payload["header"]!["channel"]!.GetValue<string>() : null;
            bool intervalGap = markedTransportGap || gapContext?["read_error"] is not null
                || gapContext?["channel_reset"]?.GetValue<bool>() == true || gapContext?["bookmark_recovered"]?.GetValue<bool>() == true
                || JsonRead.TryInteger(gapContext?["dropped_count"], out var dropped) && dropped > 0;
            await ledger.GapAsync(envelope,previous,summary ??= new JsonObject(),channel,intervalGap,ct);
        }
        if (snapshot is not null) await SnapshotIngress.StoreAsync(connection,transaction,snapshot,ct);
        if (sequenceGap is not null)
        {
            if (fileAudit || declared)
            {
                summary ??= new JsonObject();
                summary["sequence_gap"]=sequenceGap.DeepClone();
                if (restore is not null) summary["sequence_gap"]!["reason"]="restore";
                summary["expiry_pending"]=false;
                summary.Remove("sequence_resend");
                await ledger.SaveSummaryAsync(envelope,summary,ct);
            }
            await recovery.AcceptAsync(observation!,envelope,now,sequenceGap,confirmedUnavailable,ct,restore);
        }
        return receipt;
    }

    // Update the card in the same transaction as the signed packet receipt.
    private static async Task RecordFileAuditEventAsync(NpgsqlConnection db,NpgsqlTransaction tx,Guid agent,
        string revision,JsonObject payload,DateTimeOffset received,CancellationToken ct)
    {
        var latest = payload["records"]!.AsArray().OfType<JsonObject>()
            .Where(record => record["format"]?.ToString() == "file_action")
            .Select(record => record["payload"]!.AsObject())
            .MaxBy(row => AgentAdDcUtc.Parse(row["last_seen_utc"]!.GetValue<string>()));
        if (latest is null) return;
        string scope=latest["collection_scope_id"]!.GetValue<string>();
        var observed=AgentAdDcUtc.Parse(latest["last_seen_utc"]!.GetValue<string>());
        var activity=new JsonObject { ["collection_scope_id"]=scope,["observed_at"]=Iso8601.Format(observed),["received_at"]=Iso8601.Format(received) };
        await using var write=new NpgsqlCommand("""
            update public.sli_agents set file_audit=jsonb_set(file_audit,'{last_event}',@activity)
            where id=@agent and file_audit->>'permissions_scope'=@scope
              and file_audit#>>'{request,command,policy_revision}'=@revision
              and (file_audit#>>'{last_event,observed_at}' is null
                   or (file_audit#>>'{last_event,observed_at}')::timestamptz < @observed)
            """,db,tx);
        write.Parameters.AddWithValue("agent",agent);
        write.Parameters.AddWithValue("scope",scope);
        write.Parameters.AddWithValue("revision",revision);
        write.Parameters.AddWithValue("observed",observed);
        write.Parameters.AddWithValue("activity",NpgsqlTypes.NpgsqlDbType.Jsonb,activity.ToJsonString());
        await write.ExecuteNonQueryAsync(ct);
    }

    private static bool Follows(Envelope envelope, JsonObject? previous)
    {
        long sequence=previous?["sequence"]?.GetValue<long>() ?? 0;
        if (sequence==long.MaxValue || envelope.Sequence!=sequence+1) return false;
        if (previous is null) return envelope.CursorBefore.Token=="";
        if (previous["source_instance_id"]!.GetValue<string>()!=envelope.SourceInstanceId || previous["channel"]!.GetValue<string>()!=envelope.Channel) return false;
        return previous["generation"]!.GetValue<string>()==envelope.Generation
            ? JsonNode.DeepEquals(previous["cursor_after"],envelope.CursorBefore.ToJson())
            : envelope.CursorBefore.Token=="" && envelope.ContinuityState=="gap";
    }
}

public static class AgentReceipt
{
    public static JsonObject Make(Envelope envelope, string status, string? code, DateTimeOffset? now) => new()
    {
        ["contract_id"]="sli.agent-receipt.v1", ["packet_id"]=envelope.PacketId, ["payload_sha256"]=envelope.PayloadSha256,
        ["status"]=status, ["committed_cursor"]=status is "committed" or "duplicate" ? envelope.CursorAfter.ToJson() : null,
        ["evidence_ref"]=status is "committed" or "duplicate" ? "agent-packet:"+envelope.PacketId : null,
        ["committed_at_utc"]=now is null ? null : Iso8601.Format(now.Value), ["error_code"]=code
    };
}

