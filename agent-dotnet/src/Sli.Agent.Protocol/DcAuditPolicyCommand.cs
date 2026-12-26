using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace Sli.Agent.Protocol;

public sealed record DcAuditSelection(string Group, string Setting);
public sealed record DcAuditObservation(string Setting, bool Success, bool Failure);
public sealed record DcAuditController(Guid ControllerId, DcAuditObservation[] Observations);
public sealed record DcAuditOwner(Guid PolicyId, uint Version);
public sealed record DcAuditPolicyResult(Guid OperationId, string Outcome, string Phase, DcAuditOwner? Policy, string At);
public sealed record DcAuditPolicyReport(Guid SessionId, string Challenge, Guid DomainId, Guid ControllerId,
    DcAuditOwner? Owner, DcAuditPolicyResult? Result);

public sealed record DcAuditPolicyCommand(Guid OperationId, Guid SessionId, string Challenge, Guid AgentId,
    Guid DomainId, long Revision, string Action, DcAuditOwner? Expected, DcAuditSelection[] Selections,
    DcAuditController[] Controllers, string PreviewDigest, bool Reauthenticated)
{
    public const string Capability = "dc_audit_policy_v1";
    public const string Request = "dc_audit_policy_command";
    public const string Header = "X-SLI-DC-Audit-Policy";

    private static readonly JsonSerializerOptions Wire = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
    };

    public static JsonObject Json<T>(T value) => JsonSerializer.SerializeToNode(value, Wire)!.AsObject();

    public static T Read<T>(JsonObject body) where T : class
    {
        var parsed = body.Deserialize<T>(Wire) ?? throw new JsonException();
        if (!JsonNode.DeepEquals(Json(parsed), body)) throw new JsonException();
        return parsed;
    }

    // Never accept the signature of a packet, an inventory report or a policy assignment.
    public static byte[] Message(JsonObject body) =>
        [.. "SLI-SERVER-DC-AUDIT-POLICY-V1\0"u8, .. CanonicalJson.ToBytes(body)];

    public JsonObject Sign(IPacketSigner signer)
    {
        var body = Json(this);
        return new() { ["command"] = body, ["signature"] = Convert.ToBase64String(signer.Sign(Message(body))) };
    }

    public static DcAuditPolicyCommand Verify(JsonObject packet, AsymmetricAlgorithm serverKey)
    {
        if (!JsonRead.HasExactly(packet, "command", "signature") || packet["command"] is not JsonObject body
            || !JsonRead.TryString(packet["signature"], out var text) || text.Length > 1024
            || CanonicalJson.Length(packet) > Packets.MaxPacketBytes) throw new JsonException();
        var signature = Convert.FromBase64String(text);
        var message = Message(body);
        bool valid = serverKey switch
        {
            ECDsa ec when ec.KeySize == 256 => ec.VerifyData(message, signature, HashAlgorithmName.SHA256,
                DSASignatureFormat.Rfc3279DerSequence),
            RSA rsa when rsa.KeySize >= 2048 => rsa.VerifyData(message, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
            _ => false
        };
        if (!valid || Convert.ToBase64String(signature) != text) throw new CryptographicException();
        return Read<DcAuditPolicyCommand>(body);
    }

    public static bool IsDigest(string? value) => value is { Length: 64 } && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    public static bool ValidReport(JsonObject body, DateTimeOffset now)
    {
        try
        {
            var report = Read<DcAuditPolicyReport>(body);
            if (report.SessionId == Guid.Empty || !IsDigest(report.Challenge) || report.DomainId == Guid.Empty
                || report.ControllerId == Guid.Empty || report.Owner?.PolicyId == Guid.Empty) return false;
            if (report.Result is not { } result) return true;
            if (result.OperationId == Guid.Empty || result.Policy?.PolicyId == Guid.Empty
                || !Iso8601.TryParseUtc(result.At, out var at) || at > now) return false;
            return result.Outcome switch
            {
                "written" => result.Phase == "verify" && result.Policy is not null && result.Policy == report.Owner,
                "removed" => result.Phase == "delete" && result.Policy is not null && report.Owner is null,
                "refused" => result.Phase is "authorize" or "preflight",
                "compensated" or "failed" => result.Phase is "create" or "stage" or "files" or "version" or "link"
                    or "verify" or "unlink" or "delete" or "recover",
                _ => false
            };
        }
        catch (JsonException) { return false; }
    }
}
