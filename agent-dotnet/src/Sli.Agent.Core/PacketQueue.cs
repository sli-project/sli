using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Globalization;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

public interface IPacketQueue
{
    /// <summary>Where the module's last capture ended, or null for a new stream.</summary>
    CapturedPosition? Captured(string moduleId);

    /// <summary>Signs and stores one sample. Only a durable write lets the caller advance its source.</summary>
    SignedPacket Capture(IPacketSigner signer, string agentId, Sample sample, DateTimeOffset now);

    IReadOnlyList<SignedPacket> Pending();

    SignedPacket PrepareDelivery(SignedPacket packet, IPacketSigner? signer);

    SignedPacket? RestampFileAudit(SignedPacket packet, JsonNode? receipt, IPacketSigner signer);

    void RetryWorkstation(SignedPacket packet, JsonNode? receipt, string? revision, IPacketSigner signer);

    /// <summary>Closes the oldest packet on exact proof or a final refusal; module disable closes that module's queue.</summary>
    bool Acknowledge(SignedPacket packet, JsonNode? receipt);

    long MaxBytes { get; set; }
}

/// <summary>
/// The durable, ordered packet queue. The size limit pauses capture and never evicts evidence;
/// a packet is deleted only after the server's exact receipt, and the delivery checkpoint is saved before the file is removed.
/// A second process on the same directory is refused.
/// </summary>
public sealed class FilePacketQueue : IPacketQueue, IDisposable
{
    public const string HistoryModuleId = "sli.windows.ad-dc-history";
    private const int QuarantineRetention = 64;
    private readonly string _root;
    private readonly IDurableFiles _files;
    private readonly TimeProvider _clock;
    private readonly FileStream _lock;
    private readonly object _gate = new();
    private Dictionary<string, ModuleState> _state = [];
    private bool _recoverSoftwareStage = true;

    public FilePacketQueue(string root, IDurableFiles files, long maxBytes, long maxAgeSeconds, TimeProvider? clock = null)
    {
        if (maxBytes <= 0 || maxAgeSeconds <= 0) throw new AgentException("agent_spool_limits_invalid");
        _root = root;
        _files = files;
        _clock = clock ?? TimeProvider.System;
        MaxBytes = maxBytes;
        files.EnsureDirectory(root);
        try
        {
            _lock = new FileStream(Path.Combine(root, ".lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        }
        catch (IOException)
        {
            throw new AgentException("agent_state_locked");
        }
        try
        {
            lock (_gate) Recover();
        }
        catch
        {
            // A queue that cannot start must not keep the directory locked.
            _lock.Dispose();
            throw;
        }
    }

    public long MaxBytes { get; set; }

    public void Dispose() => _lock.Dispose();

    private sealed class ModuleState
    {
        public long Committed { get; set; }

        public Envelope? Captured { get; set; }

        public bool GapPending { get; set; }
        public long? DiscardedFrom { get; set; }
        public string? ExpiredFromUtc { get; set; }
        public string? ExpiredToUtc { get; set; }
        public long Quarantined { get; set; }
        public string? LastRejectionReason { get; set; }
        public string? HardwareDigest { get; set; }
        public (string Digest, DateTimeOffset At)? SoftwareSent { get; set; }
        public (string Digest, long LastSequence)? SoftwarePending { get; set; }

        public ModuleState Clone() => new() { Committed = Committed, Captured = Captured,
            GapPending = GapPending, DiscardedFrom = DiscardedFrom, ExpiredFromUtc = ExpiredFromUtc, ExpiredToUtc = ExpiredToUtc,
            Quarantined = Quarantined, LastRejectionReason = LastRejectionReason, HardwareDigest = HardwareDigest,
            SoftwareSent = SoftwareSent, SoftwarePending = SoftwarePending };
    }

    private string StatePath => Path.Combine(_root, "checkpoints.json");
    private string SoftwareStagePath => Path.Combine(_root, "workstation-software-stage.json");

    private string PacketPath(string packetId) => Path.Combine(_root, packetId + ".packet");

    private List<(string Path, SignedPacket Packet)> Entries()
    {
        try
        {
            var entries = new List<(string, SignedPacket)>();
            foreach (var path in _files.List(_root, "*.packet"))
            {
                var packet = SignedPacket.FromJson(JsonNode.Parse(_files.ReadAll(path)!));
                if (Path.GetFileNameWithoutExtension(path) != packet.Envelope.PacketId) throw new AgentException("agent_spool_corrupt");
                entries.Add((path, packet));
            }
            return [.. entries.OrderBy(item => item.Item2.Envelope.ModuleId, StringComparer.Ordinal).ThenBy(item => item.Item2.Envelope.Sequence)];
        }
        catch (Exception exception) when (exception is JsonException or ProtocolException or IOException or ArgumentException or InvalidOperationException)
        {
            throw new AgentException("agent_spool_corrupt");
        }
    }

    private List<(string Path, SignedPacket Packet)> Recover()
    {
        var state = LoadState();
        if (_recoverSoftwareStage) RecoverWorkstationSoftware(state);
        var changed = false;
        var entries = Entries();
        var pending = new List<(string Path, SignedPacket Packet)>(entries.Count);
        foreach (var (path, packet) in entries)
        {
            var envelope = packet.Envelope;
            if (!state.TryGetValue(envelope.ModuleId, out var module)) state[envelope.ModuleId] = module = new ModuleState();
            if (envelope.Sequence <= module.Committed)
            {
                // Crash after the delivery checkpoint but before the delete: the receipt already authorized it.
                _files.Delete(path);
                continue;
            }
            pending.Add((path, packet));
            if (module.Captured is null || envelope.Sequence > module.Captured.Sequence)
            {
                module.Captured = envelope;
                changed = true;
            }
        }
        if (changed) SaveState(state);
        _state = state;
        return pending;
    }

    private Dictionary<string, ModuleState> LoadState()
    {
        var raw = _files.ReadAll(StatePath);
        var state = new Dictionary<string, ModuleState>();
        if (raw is null) return state;
        try
        {
            if (JsonNode.Parse(raw) is not JsonObject root) throw new AgentException("agent_spool_corrupt");
            foreach (var (moduleId, node) in root)
            {
                if (node is not JsonObject item || !JsonRead.TryInteger(item["committed"], out var committed) || committed < 0 || committed > long.MaxValue)
                    throw new AgentException("agent_spool_corrupt");
                state[moduleId] = new ModuleState
                {
                    Committed = (long)committed,
                    Captured = JsonRead.IsNull(item["captured"]) ? null : Envelope.Parse(item["captured"]),
                    DiscardedFrom = item[Receipt.DiscardedFrom]?.GetValue<long>(),
                    GapPending = item["gap_pending"]?.GetValue<bool>() ?? false,
                    ExpiredFromUtc = item["expired_from_utc"]?.GetValue<string>(),
                    ExpiredToUtc = item["expired_to_utc"]?.GetValue<string>(),
                    Quarantined = item["quarantined"]?.GetValue<long>() ?? 0,
                    LastRejectionReason = item["last_rejection_reason"]?.GetValue<string>(),
                    HardwareDigest = item["hardware_digest"]?.GetValue<string>(),
                    SoftwareSent = item["software_sent"] is JsonObject sent
                        ? (sent["digest"]!.GetValue<string>(), Iso8601.ParseUtc(sent["at"]!.GetValue<string>())) : null,
                    SoftwarePending = item["software_pending"] is JsonObject pending
                        ? (pending["digest"]!.GetValue<string>(), pending["last_sequence"]!.GetValue<long>()) : null,
                };
            }
            return state;
        }
        catch (Exception exception) when (exception is JsonException or ProtocolException)
        {
            throw new AgentException("agent_spool_corrupt");
        }
    }

    private void SaveState(Dictionary<string, ModuleState> state)
    {
        var root = new JsonObject();
        foreach (var (moduleId, module) in state)
        {
            root[moduleId] = new JsonObject
            {
                ["committed"] = module.Committed,
                ["captured"] = module.Captured?.ToJson(),
                ["gap_pending"] = module.GapPending,
                ["expired_from_utc"] = module.ExpiredFromUtc,
                ["expired_to_utc"] = module.ExpiredToUtc,
                ["quarantined"] = module.Quarantined,
                ["last_rejection_reason"] = module.LastRejectionReason,
            };
            if (module.DiscardedFrom is long first) root[moduleId]![Receipt.DiscardedFrom] = first;
            if (module.HardwareDigest is not null) root[moduleId]!["hardware_digest"] = module.HardwareDigest;
            if (module.SoftwareSent is { } sent)
                root[moduleId]!["software_sent"] = new JsonObject { ["digest"] = sent.Digest, ["at"] = Iso8601.Format(sent.At) };
            if (module.SoftwarePending is { } pending)
                root[moduleId]!["software_pending"] = new JsonObject { ["digest"] = pending.Digest, ["last_sequence"] = pending.LastSequence };
        }
        _files.WriteAtomic(StatePath, CanonicalJson.ToBytes(root));
    }

    public CapturedPosition? Captured(string moduleId)
    {
        lock (_gate)
        {
            Recover();
            var captured = _state.GetValueOrDefault(moduleId)?.Captured;
            return captured is null ? null : new CapturedPosition(captured.Generation, captured.CursorAfter);
        }
    }

    public IReadOnlyList<SignedPacket> Pending()
    {
        lock (_gate)
        {
            // Disk usage, not packet age, limits capture.
            return Recover().Select(item => item.Packet).ToList();
        }
    }

    public string? WorkstationHardwareDigest()
    {
        lock (_gate)
        {
            Recover();
            return _state.GetValueOrDefault(WorkstationsModule.ModuleId)?.HardwareDigest;
        }
    }

    public (string Digest, DateTimeOffset At)? WorkstationSoftwareSent()
    {
        lock (_gate)
        {
            Recover();
            return _state.GetValueOrDefault(WorkstationsModule.ModuleId)?.SoftwareSent;
        }
    }

    public (long Count, string? Reason) FileAuditQuarantine()
    {
        lock (_gate)
        {
            var state = _state.GetValueOrDefault(FileAuditPolicy.ModuleId);
            return state is null ? (0,null) : (state.Quarantined,state.LastRejectionReason);
        }
    }

    public SignedPacket Capture(IPacketSigner signer, string agentId, Sample sample, DateTimeOffset now)
    {
        lock (_gate)
        {
            var entries = Recover();
            // An interrupted atomic write was never a captured packet.
            foreach (var temporary in _files.List(_root, ".*.tmp")) _files.Delete(temporary);
            var state = _state.ToDictionary(pair => pair.Key, pair => pair.Value.Clone());
            if (!state.TryGetValue(sample.ModuleId, out var module)) state[sample.ModuleId] = module = new ModuleState();
            var packet = MakePacket(signer, agentId, sample, now, module.Captured, module);
            var raw = Encoding.ASCII.GetBytes(packet.ToCanonical());
            if (entries.Sum(item => _files.Length(item.Path)) + raw.Length > MaxBytes) throw new QueueFullException("agent_spool_size_limit");
            _files.WriteAtomic(PacketPath(packet.Envelope.PacketId), raw);
            module.Captured = packet.Envelope;
            SaveState(state); // the packet is stored before the captured cursor
            _state = state;
            return packet;
        }
    }

    private static SignedPacket MakePacket(IPacketSigner signer, string agentId, Sample sample, DateTimeOffset now,
        Envelope? previous, ModuleState module)
    {
        if (previous is not null)
        {
            if (previous.AgentId != agentId) throw new AgentException("agent_spool_identity_mismatch");
            if (previous.SourceInstanceId != sample.SourceInstanceId || previous.Channel != sample.Channel) throw new AgentException("agent_capture_stream_changed");
            if (previous.Generation == sample.Generation && previous.CursorAfter != sample.CursorBefore) throw new AgentException("agent_capture_cursor_mismatch");
        }
        if (module.GapPending && (previous?.Sequence ?? 0) == module.Committed) sample = sample with { ContinuityState = "gap" };
        return Packets.Make(signer, agentId, (previous?.Sequence ?? 0) + 1, sample, now);
    }

    public int CaptureWorkstationSoftware(IPacketSigner signer, string agentId, WorkstationSoftwareBatch batch, DateTimeOffset now)
    {
        lock (_gate)
        {
            var entries = Recover();
            if (batch.Samples.Count == 0 || entries.Any(entry => WorkstationSoftware.IsPacket(entry.Packet.Envelope, entry.Packet.Payload)))
                return 0;
            var module = _state.GetValueOrDefault(WorkstationsModule.ModuleId) ?? new ModuleState();
            var previous = module.Captured;
            var packets = new JsonArray();
            long bytes = entries.Sum(entry => _files.Length(entry.Path));
            foreach (var sample in batch.Samples)
            {
                var packet = MakePacket(signer, agentId, sample, now, previous, module);
                if (!WorkstationSoftware.IsPacket(packet.Envelope, packet.Payload))
                    throw new AgentException("agent_workstation_software_batch_invalid");
                var packetJson = packet.ToJson();
                bytes += CanonicalJson.Length(packetJson);
                if (bytes > MaxBytes) throw new QueueFullException("agent_spool_size_limit");
                packets.Add(packetJson);
                previous = packet.Envelope;
            }
            // Publish a whole batch before exposing any of its packets. Recovery finishes
            // the writes with the original packet IDs after an interrupted capture.
            _recoverSoftwareStage = true;
            _files.WriteAtomic(SoftwareStagePath, CanonicalJson.ToBytes(new JsonObject
                { ["digest"] = batch.Digest, ["packets"] = packets }));
            RecoverWorkstationSoftware(_state);
            return packets.Count;
        }
    }

    private void RecoverWorkstationSoftware(Dictionary<string, ModuleState> state)
    {
        if (_files.ReadAll(SoftwareStagePath) is not { } raw)
        {
            _recoverSoftwareStage = false;
            return;
        }
        try
        {
            if (JsonNode.Parse(raw) is not JsonObject stage || !JsonRead.TryString(stage["digest"], out var digest)
                || stage["packets"] is not JsonArray { Count: > 0 } rows)
                throw new AgentException("agent_spool_corrupt");
            var packets = rows.Select(SignedPacket.FromJson).ToArray();
            var moduleId = WorkstationsModule.ModuleId;
            if (!state.TryGetValue(moduleId, out var module)) state[moduleId] = module = new ModuleState();
            var previous = packets[0].Envelope.Sequence - 1;
            var captured = module.Captured?.Sequence ?? 0;
            if (module.Committed > previous || (captured != previous && captured != packets[^1].Envelope.Sequence))
                throw new AgentException("agent_spool_corrupt");
            foreach (var packet in packets)
            {
                if (!WorkstationSoftware.IsPacket(packet.Envelope, packet.Payload) || packet.Envelope.Sequence != ++previous)
                    throw new AgentException("agent_spool_corrupt");
            }
            foreach (var packet in packets)
                _files.WriteAtomic(PacketPath(packet.Envelope.PacketId), Encoding.ASCII.GetBytes(packet.ToCanonical()));
            module.Captured = packets[^1].Envelope;
            module.SoftwarePending = (digest, module.Captured.Sequence);
            SaveState(state);
            _files.Delete(SoftwareStagePath);
            _recoverSoftwareStage = false;
        }
        catch (Exception exception) when (exception is JsonException or ProtocolException)
        {
            throw new AgentException("agent_spool_corrupt");
        }
    }

    public SignedPacket PrepareDelivery(SignedPacket packet, IPacketSigner? signer)
    {
        lock (_gate)
        {
            Recover();
            var module = _state.GetValueOrDefault(packet.Envelope.ModuleId);
            if (module?.GapPending != true) return packet;
            if (module.DiscardedFrom is long first && packet.Envelope.Sequence == module.Committed + 1
                && packet.Payload["continuity"] is JsonObject continuity && !continuity.ContainsKey(Receipt.DiscardedFrom))
                return ResignWorkstation(packet, signer, packet.Envelope.PolicyRevision, first);
            if (packet.Envelope.ContinuityState == "gap") return packet;
            if (signer is null) throw new AgentException("agent_gap_signer_required");
            var envelope = packet.Envelope with { ContinuityState = "gap" };
            var updated = packet with { Envelope = envelope, Signature = Convert.ToBase64String(signer.Sign(Packets.SignedMessage(envelope))) };
            _files.WriteAtomic(PacketPath(envelope.PacketId), Encoding.ASCII.GetBytes(updated.ToCanonical()));
            return updated;
        }
    }

    public SignedPacket? RestampFileAudit(SignedPacket packet, JsonNode? receipt, IPacketSigner signer)
    {
        var envelope = packet.Envelope;
        if (Receipt.FileAuditRestampRevision(envelope, receipt) is not { } revision) return null;
        lock (_gate)
        {
            var head = Recover().FirstOrDefault(item => item.Packet.Envelope.ModuleId == FileAuditPolicy.ModuleId).Packet;
            if (head?.ToCanonical() != packet.ToCanonical()) return null;
            if (Packets.Digest(packet.Payload) != envelope.PayloadSha256 || packet.Payload["context"] is not JsonObject context
                || context["policy_revision"]?.ToString() != envelope.PolicyRevision)
                throw new AgentException("agent_spool_corrupt");
            var payload = packet.Payload.DeepClone().AsObject();
            payload["context"]!["policy_revision"] = revision;
            var updated = envelope with {
                PolicyRevision = revision, PayloadSha256 = Packets.Digest(payload), PayloadBytes = CanonicalJson.Length(payload)
            };
            var signed = new SignedPacket(updated, payload, Convert.ToBase64String(signer.Sign(Packets.SignedMessage(updated))));
            var raw = Encoding.ASCII.GetBytes(signed.ToCanonical());
            if (raw.Length > Packets.MaxPacketBytes) throw new AgentException("agent_packet_size_limit");
            _files.WriteAtomic(PacketPath(updated.PacketId), raw);
            return signed;
        }
    }

    // Only change a refused head. A lost success response must replay the original signature and digest.
    public void RetryWorkstation(SignedPacket packet, JsonNode? receipt, string? revision, IPacketSigner signer)
    {
        var envelope = packet.Envelope;
        var stale = Receipt.IsWorkstationRetry(envelope, receipt, Receipt.WorkstationRevisionMismatch);
        if (!stale && !Receipt.IsWorkstationRetry(envelope, receipt, "agent_sequence_gap")) return;
        lock (_gate)
        {
            var head = Recover().FirstOrDefault(item => item.Packet.Envelope.ModuleId == WorkstationsModule.ModuleId).Packet;
            if (head?.ToCanonical() != packet.ToCanonical()) return;
            if (stale)
            {
                if (revision is not null && revision != envelope.PolicyRevision && receipt!["policy_revision"]?.ToString() == revision)
                    ResignWorkstation(packet, signer, revision, null);
                return;
            }
            // Older checkpoints stored only the durable gap flag and the end of the discarded tail.
            // Complete that range from the server's next requested sequence, then sign it explicitly.
            var module = _state[WorkstationsModule.ModuleId];
            if (module.GapPending && module.DiscardedFrom is null && module.Committed == envelope.Sequence - 1
                && JsonRead.TryInteger(receipt!["expected_sequence"], out var first) && first > 0 && first <= module.Committed)
                ResignWorkstation(packet, signer, envelope.PolicyRevision, (long)first);
        }
    }

    private SignedPacket ResignWorkstation(SignedPacket packet, IPacketSigner? signer, string revision, long? first)
    {
        if (signer is null) throw new AgentException("agent_gap_signer_required");
        if (packet.Envelope.ModuleId != WorkstationsModule.ModuleId || Packets.Digest(packet.Payload) != packet.Envelope.PayloadSha256)
            throw new AgentException("agent_spool_corrupt");
        var payload = packet.Payload.DeepClone().AsObject();
        if (payload["context"]?["workstations"] is JsonObject context) context["policy_revision"] = revision;
        // The signed sequence is the exclusive upper bound of the discarded interval.
        if (first.HasValue) payload["continuity"]![Receipt.DiscardedFrom] = first.Value;
        var envelope = packet.Envelope with {
            PolicyRevision = revision, PayloadSha256 = Packets.Digest(payload), PayloadBytes = CanonicalJson.Length(payload),
            ContinuityState = first.HasValue ? "gap" : packet.Envelope.ContinuityState
        };
        var updated = new SignedPacket(envelope, payload, Convert.ToBase64String(signer.Sign(Packets.SignedMessage(envelope))));
        var raw = Encoding.ASCII.GetBytes(updated.ToCanonical());
        if (raw.Length > Packets.MaxPacketBytes) throw new AgentException("agent_packet_size_limit");
        _files.WriteAtomic(PacketPath(envelope.PacketId), raw);
        return updated;
    }

    public bool Acknowledge(SignedPacket packet, JsonNode? receipt)
    {
        var envelope = packet.Envelope;
        var expired = Receipt.IsExpired(envelope, receipt);
        var disabled = Receipt.IsModuleDisabled(envelope, receipt);
        if (disabled && envelope.ModuleId == FileAuditPolicy.ModuleId) return false;
        var dcRejected = Receipt.IsFinalDcRejection(envelope, receipt);
        var rejected = dcRejected || Receipt.IsFinalFileAuditRejection(envelope, receipt);
        if (!expired && !disabled && !rejected && !Receipt.IsDeliveryProof(envelope, receipt)) return false;
        lock (_gate)
        {
            var entries = Recover().Where(item => item.Packet.Envelope.ModuleId == envelope.ModuleId).ToList();
            if (entries.Count == 0 || entries[0].Packet.ToCanonical() != packet.ToCanonical()) return false;
            var state = _state.ToDictionary(pair => pair.Key, pair => pair.Value.Clone());
            var module = state[envelope.ModuleId];
            if (envelope.Sequence != module.Committed + 1 && !Receipt.HasRecordedFileAuditGap(envelope, receipt)) return false;
            if (disabled && envelope.ModuleId == WorkstationsModule.ModuleId)
                module.DiscardedFrom ??= envelope.Sequence;
            module.Committed = disabled ? entries[^1].Packet.Envelope.Sequence : envelope.Sequence;
            if (expired || disabled || rejected)
            {
                if (!module.GapPending) module.ExpiredFromUtc = envelope.ObservedAtUtc;
                module.ExpiredToUtc = disabled ? entries[^1].Packet.Envelope.ObservedAtUtc : envelope.ObservedAtUtc;
                module.GapPending = true;
            }
            else if (envelope.ContinuityState == "gap") module.GapPending = false;
            if (!disabled) module.DiscardedFrom = null;
            if (!expired && !disabled && !rejected && WorkstationHardware.IsPacket(envelope, packet.Payload))
                module.HardwareDigest = Packets.Digest(packet.Payload["records"]![0]!["payload"]!);
            if (module.SoftwarePending is { } software)
            {
                if (disabled) module.SoftwarePending = null;
                else if (WorkstationSoftware.IsPacket(envelope, packet.Payload))
                {
                    if (!expired && !rejected && envelope.Sequence == software.LastSequence)
                        module.SoftwareSent = (software.Digest, _clock.GetUtcNow());
                    if (expired || rejected || envelope.Sequence == software.LastSequence) module.SoftwarePending = null;
                }
            }
            if (rejected)
            {
                var name = envelope.Sequence.ToString("D19",CultureInfo.InvariantCulture) + "-" + envelope.PacketId + ".rejected";
                _files.WriteAtomic(Path.Combine(_root,name),Encoding.ASCII.GetBytes(packet.ToCanonical()));
                module.Quarantined++;
                module.LastRejectionReason = dcRejected ? Receipt.ErrorCode(receipt) : Receipt.FileAuditRejectionReason(receipt);
            }
            SaveState(state); // the delivery checkpoint before the evidence is deleted
            _state = state;
            foreach(var entry in disabled ? entries : entries.Take(1)) _files.Delete(entry.Path);
            if (rejected)
                foreach (var path in _files.List(_root,"*.rejected").Reverse().Skip(QuarantineRetention)) _files.Delete(path);
            return true;
        }
    }
}
