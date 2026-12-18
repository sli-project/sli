using System.Text.Json.Nodes;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

public interface IPacketTransport
{
    /// <summary>Posts one packet and returns the server's answer. A transport failure throws <see cref="TransportException"/>.</summary>
    Task<JsonNode?> PostPacketAsync(SignedPacket packet, CancellationToken cancellationToken);

    Task<JsonNode?> PostPacketAsync(SignedPacket packet, Guid? unavailable, CancellationToken cancellationToken) =>
        PostPacketAsync(packet, cancellationToken);
}

public sealed class TransportException(string code = "agent_transport_failed", int? httpStatus = null) : AgentException(code)
{
    public int? HttpStatus { get; } = httpStatus;
    internal string? EnrollmentRejectionReason { get; init; }
    public string Detail => EnrollmentRejectionReason ?? TransportErrors.Detail(Code, HttpStatus);
}

public sealed record DeliveryResult(bool Success, int Attempted, int Acknowledged)
{
    public IReadOnlySet<string> DisabledModules { get; init; } = new HashSet<string>();
    public TransportException? TransportFailure { get; init; }
    public bool FileAuditGapOnly { get; init; }
}

/// <summary>
/// Receipt-driven delivery (<c>sli_agent/runtime.py: deliver_once</c>). Per module the oldest packet goes first; a packet that
/// is not exactly acknowledged blocks that module for this cycle and is sent again next time. The server treats a repeat as a duplicate.
/// A matching module-disable refusal closes that module's queue without claiming delivery.
/// File Audit also requires an explicit disable in the current policy.
/// </summary>
public sealed class PacketDelivery(IPacketQueue queue, IPacketTransport transport, IPacketSigner? signer = null)
{
    private (string PacketId, Guid Token)? _fileAuditResend;

    public async Task<DeliveryResult> DeliverOnceAsync(int batchSize = 16, int? limit = null,
        ISet<string>? batchedModules = null, CancellationToken cancellationToken = default, bool deferFileAudit = false,
        bool fileAuditDisabledByPolicy = false, bool deferWorkstationSoftware = false, string? workstationRevision = null)
    {
        var blocked = new HashSet<string>();
        var disabled = new HashSet<string>();
        var counts = new Dictionary<string, int>();
        var success = true;
        var fileAuditGap = false;
        var attempts = 0;
        var acknowledged = 0;
        TransportException? transportFailure = null;
        // Historical backfill goes last so it never delays live evidence.
        var pending = queue.Pending().OrderBy(packet => packet.Envelope.ModuleId == FilePacketQueue.HistoryModuleId).ToList();
        foreach (var packet in pending)
        {
            var module = packet.Envelope.ModuleId;
            if (deferFileAudit && module == FileAuditPolicy.ModuleId) continue;
            if (deferWorkstationSoftware && WorkstationSoftware.IsPacket(packet.Envelope, packet.Payload))
            {
                // Later workstation packets share the same ordered sequence.
                blocked.Add(module);
                continue;
            }
            if (module == FilePacketQueue.HistoryModuleId
                && (!success || fileAuditGap || deferFileAudit || limit is { } cap && attempts >= cap - 1)) continue;
            counts[module] = counts.GetValueOrDefault(module) + 1;
            if (blocked.Contains(module) || batchedModules?.Contains(module) == true && counts[module] > batchSize) continue;
            if (limit is { } max && attempts >= max) break;
            attempts++;
            var accepted = false;
            var sequenceGap = false;
            try
            {
                var prepared = queue.PrepareDelivery(packet, signer);
                // Delivery is ordered. Any retained earlier File Audit packet is sent first and
                // must be resolved before we can answer a resend request for the current head.
                Guid? unavailable = _fileAuditResend is { } request && request.PacketId == prepared.Envelope.PacketId
                    ? request.Token : null;
                var receipt=await transport.PostPacketAsync(prepared, unavailable, cancellationToken).ConfigureAwait(false);
                if (module == FileAuditPolicy.ModuleId && signer is not null
                    && queue.RestampFileAudit(prepared, receipt, signer) is { } updated)
                {
                    _fileAuditResend = null;
                    // One immediate retry, charged to the same rate limit. The new signature is already durable.
                    if (limit is { } budget && attempts >= budget) break;
                    attempts++;
                    prepared = updated;
                    receipt = await transport.PostPacketAsync(prepared, null, cancellationToken).ConfigureAwait(false);
                }
                bool moduleDisabled = Receipt.IsModuleDisabled(prepared.Envelope, receipt);
                // A disable stops collection but does not advance the server's file-audit sequence.
                if (module == FileAuditPolicy.ModuleId && moduleDisabled)
                {
                    _fileAuditResend = null;
                    blocked.Add(module);
                    if (fileAuditDisabledByPolicy) disabled.Add(module);
                    else success = false;
                    continue;
                }
                accepted = queue.Acknowledge(prepared, receipt);
                if (!accepted && module == WorkstationsModule.ModuleId && signer is not null)
                    queue.RetryWorkstation(prepared, receipt, workstationRevision, signer);
                sequenceGap = !accepted && Receipt.IsFileAuditSequenceGap(prepared.Envelope, receipt);
                if (module == FileAuditPolicy.ModuleId)
                    _fileAuditResend = Receipt.FileAuditResendToken(prepared.Envelope, receipt) is { } token
                        ? (prepared.Envelope.PacketId, token) : null;
                if (accepted && (Receipt.IsFinalFileAuditRejection(prepared.Envelope,receipt)
                    || Receipt.IsFinalDcRejection(prepared.Envelope,receipt))) continue;
                if(accepted && moduleDisabled) {
                    disabled.Add(module); blocked.Add(module);
                    continue;
                }
            }
            catch (AgentException exception) when (!TransportErrors.IsDiagnostic(exception.Code))
            {
                // A failure is not a receipt: keep the packet and retry in the next cycle.
                if (exception is TransportException transportError) transportFailure ??= transportError;
            }
            catch (HttpRequestException)
            {
            }
            catch (IOException)
            {
            }
            if (accepted)
            {
                acknowledged++;
                continue;
            }
            blocked.Add(module);
            if (sequenceGap) fileAuditGap = true;
            else if (module != FilePacketQueue.HistoryModuleId) success = false;
        }
        return new DeliveryResult(success && !fileAuditGap, attempts, acknowledged)
        {
            DisabledModules = disabled, TransportFailure = transportFailure, FileAuditGapOnly = success && fileAuditGap
        };
    }
}
