using System.Text.Json.Nodes;

namespace Sli.Agent.Protocol;

/// <summary>
/// The server's answer to a packet (<c>sli.agent-receipt.v1</c>). Only an exact, matching
/// <c>committed</c>/<c>duplicate</c> receipt proves delivery. An exact expiration or module-disable refusal
/// permits deletion only with a durable gap checkpoint.
/// </summary>
public static class Receipt
{
    public const string ContractId = "sli.agent-receipt.v1";
    public const string WorkstationRevisionMismatch = "agent_workstation_revision_mismatch";
    public const string DiscardedFrom = "discarded_from_sequence";
    public const string DcChannelNotConfigured = "agent_ad_dc_channel_not_configured";
    public const string FileAuditInvalid = "agent_file_audit_packet_invalid";
    public const string FileAuditWrongEvent = "event_id_not_file_audit";
    public const string FileAuditScopeMismatch = "scope_mismatch";
    public const string FileAuditHostMismatch = "host_mismatch";
    public const string FileAuditRevisionMismatch = "revision_mismatch";
    public const string FileAuditInvalidPayload = "invalid_payload";
    public const string FileAuditInvalidFormat = "invalid_record_format";
    public const string FileAuditActivityUnavailable = "file_activity_unavailable";
    public const string FileAuditRecoveryHeader = "X-SLI-File-Audit-Recovery";
    public const string FileAuditRecoverySupported = "1";
    public static readonly TimeSpan FileAuditRetryInterval = TimeSpan.FromMinutes(1);

    public static string? FileAuditRejectionReason(JsonNode? node) =>
        node is JsonObject receipt && ErrorCode(receipt) == FileAuditInvalid
        && JsonRead.TryString(receipt["error_reason"],out var reason) && IsFileAuditRejectionReason(reason) ? reason : null;

    public static bool IsFileAuditRejectionReason(string? reason) => reason is FileAuditWrongEvent or FileAuditScopeMismatch
        or FileAuditHostMismatch or FileAuditRevisionMismatch or FileAuditInvalidPayload or FileAuditInvalidFormat or FileAuditActivityUnavailable;

    public static bool IsDcRejectionReason(string? code) =>
        code is DcChannelNotConfigured or "agent_source_not_bound" or "agent_collection_packet_invalid";

    public static bool IsFinalDcRejection(Envelope envelope, JsonNode? node) =>
        envelope.ModuleId == "sli.windows.ad-dc" && ErrorCode(node) is { } code
        && IsDcRejectionReason(code) && IsRefusal(envelope, node, code)
        && node!["transport_advanced"] is JsonValue advanced && advanced.TryGetValue<bool>(out var confirmed) && confirmed;

    public static bool IsFinalFileAuditRejection(Envelope envelope, JsonNode? node) =>
        envelope.ModuleId == "sli.file-audit" && IsRefusal(envelope,node,FileAuditInvalid)
        && FileAuditRejectionReason(node) is not null
        && node!["transport_advanced"] is JsonValue advanced && advanced.TryGetValue<bool>(out var confirmed) && confirmed;

    /// <summary>An exact permanent refusal permits discarding this packet, never claiming delivery.</summary>
    public static bool IsExpired(Envelope envelope, JsonNode? node) => IsRefusal(envelope,node,"agent_packet_expired");

    public static bool IsModuleDisabled(Envelope envelope, JsonNode? node) => IsRefusal(envelope,node,"module_disabled");

    public static bool IsWorkstationRetry(Envelope envelope, JsonNode? node, string code) =>
        envelope.ModuleId == "sli.workstations" && IsRefusal(envelope, node, code, "retry_later");

    public static bool IsFileAuditSequenceGap(Envelope envelope, JsonNode? node) =>
        envelope.ModuleId == "sli.file-audit" && IsRefusal(envelope, node, "agent_sequence_gap", "retry_later");

    public static string? FileAuditRestampRevision(Envelope envelope, JsonNode? node) =>
        envelope.ModuleId == "sli.file-audit" && IsRefusal(envelope, node, FileAuditInvalid)
        && FileAuditRejectionReason(node) == FileAuditRevisionMismatch
        && node!["transport_advanced"] is JsonValue flag && flag.TryGetValue<bool>(out var advanced) && !advanced
        && JsonRead.TryString(node["policy_revision"], out var revision) && revision.Length is > 0 and <= 16
        && revision[0] != '0' && revision.All(char.IsAsciiDigit) && long.TryParse(revision, out var current)
        && current <= 9007199254740991 && long.TryParse(envelope.PolicyRevision, out var previous) && current > previous
            ? revision : null;

    public static Guid? FileAuditResendToken(Envelope envelope, JsonNode? node) =>
        IsFileAuditSequenceGap(envelope, node) && node!["resend"] is JsonObject resend
        && JsonRead.TryInteger(resend["from_sequence"], out var from) && from > 0 && from < envelope.Sequence
        && JsonRead.TryString(resend["token"], out var token) && Guid.TryParseExact(token, "D", out var id) && id != Guid.Empty
            ? id : null;

    public static bool HasRecordedFileAuditGap(Envelope envelope, JsonNode? node) =>
        envelope.ModuleId == "sli.file-audit" && (IsDeliveryProof(envelope, node) || IsExpired(envelope, node))
        && node!["sequence_gap"] is JsonObject gap
        && JsonRead.TryString(gap["from_sequence"], out var from) && long.TryParse(from, out long first) && first > 0
        && JsonRead.TryString(gap["to_sequence"], out var to) && long.TryParse(to, out long last)
        && first <= last && last == envelope.Sequence - 1;

    private static bool IsRefusal(Envelope envelope, JsonNode? node, string code, string status = "rejected") =>
        node is JsonObject receipt
        && JsonRead.TryString(receipt["contract_id"], out var contract) && contract == ContractId
        && Status(receipt) == status && ErrorCode(receipt) == code
        && JsonRead.TryString(receipt["packet_id"], out var id) && id == envelope.PacketId
        && JsonRead.TryString(receipt["payload_sha256"], out var sha) && sha == envelope.PayloadSha256
        && receipt.ContainsKey("committed_cursor") && JsonRead.IsNull(receipt["committed_cursor"])
        && receipt.ContainsKey("evidence_ref") && JsonRead.IsNull(receipt["evidence_ref"])
        && receipt.ContainsKey("committed_at_utc") && JsonRead.IsNull(receipt["committed_at_utc"]);

    public static bool IsDeliveryProof(Envelope envelope, JsonNode? node)
    {
        if (node is not JsonObject receipt) return false;
        if (!JsonRead.TryString(receipt["contract_id"], out var contract) || contract != ContractId) return false;
        if (!JsonRead.TryString(receipt["status"], out var status) || status is not ("committed" or "duplicate")) return false;
        if (!JsonRead.TryString(receipt["packet_id"], out var packetId) || packetId != envelope.PacketId) return false;
        if (!JsonRead.TryString(receipt["payload_sha256"], out var sha) || sha != envelope.PayloadSha256) return false;
        if (!SameCursor(receipt["committed_cursor"], envelope.CursorAfter)) return false;
        if (!JsonRead.TryString(receipt["evidence_ref"], out var evidence) || evidence.Length == 0) return false;
        if (!JsonRead.TryString(receipt["committed_at_utc"], out var committed) || !Iso8601.TryParseUtc(committed, out _)) return false;
        return JsonRead.IsNull(receipt["error_code"]);
    }

    private static bool SameCursor(JsonNode? node, Cursor expected) =>
        node is JsonObject obj && JsonRead.HasExactly(obj, "strategy", "token")
        && JsonRead.TryString(obj["strategy"], out var strategy) && strategy == expected.Strategy
        && JsonRead.TryString(obj["token"], out var token) && token == expected.Token;

    /// <summary>The server's refusal reason, if any, for logs and the local status file. Never a data value.</summary>
    public static string? ErrorCode(JsonNode? node) =>
        node is JsonObject receipt && JsonRead.TryString(receipt["error_code"], out var code) ? code : null;

    public static string? Status(JsonNode? node) =>
        node is JsonObject receipt && JsonRead.TryString(receipt["status"], out var status) ? status : null;
}
