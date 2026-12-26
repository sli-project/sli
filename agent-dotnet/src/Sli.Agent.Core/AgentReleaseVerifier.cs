using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using Org.BouncyCastle.Bcpg;
using Org.BouncyCastle.Bcpg.OpenPgp;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Sli.Agent.Core;

public sealed record VerifiedAgentRelease(string Version, long Size, string Sha256, string SourceCommit, long Serial, string KeyId);

/// <summary>The caller supplies the pinned archive primaries. No system key store or network lookup is used.</summary>
public sealed class AgentReleaseVerifier(PgpPublicKeyRingBundle trustedKeyRing)
{
    private const int MaxBytes = 8192;
    private const string Invalid = "agent_update_signature_invalid";
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
        AllowDuplicateProperties = false,
        // Canonical Base64 can contain literal '+'.
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    private sealed record Envelope(string Certificate, string KeyId, string Signature, string Statement);
    private sealed record Certificate(string KeyId, string PublicKey, string Purpose, string[] RevokedKeyIds, long Serial);
    private sealed record Statement(string Format, string Product, string Sha256, long Size, string SourceCommit, string Version);
    internal sealed record VerifiedCertificate(string KeyId, byte[] PublicKey, long Serial, string Hash, string[] RevokedKeyIds);

    public VerifiedAgentRelease Verify(ReadOnlySpan<byte> envelope, AgentReleaseTrustState state)
    {
        try
        {
            Require(envelope.Length <= MaxBytes);
            var fields = JsonSerializer.Deserialize<Envelope>(envelope, Json)!;
            var certificate = VerifyCertificate(fields.Certificate);
            state.Accept(certificate, this);

            Require(fields.KeyId == certificate.KeyId);
            var signature = Decode(fields.Signature);
            var statement = Decode(fields.Statement);
            Require(signature.Length == 64);
            var signer = new Ed25519Signer();
            signer.Init(false, new Ed25519PublicKeyParameters(certificate.PublicKey));
            signer.BlockUpdate("SLI-AGENT-MSI-V1\0"u8);
            signer.BlockUpdate(statement);
            Require(signer.VerifySignature(signature));

            var data = Canonical<Statement>(statement);
            Require(data.Format == "msi" && data.Product == "sli.agent" && data.Size >= 0 &&
                Hex(data.Sha256, 64) && Hex(data.SourceCommit, 40));
            var parts = data.Version.Split('.');
            Require(parts.Length == 3 && parts.All(part => part.Length > 0 && part.All(char.IsAsciiDigit)));
            return new(data.Version, data.Size, data.Sha256, data.SourceCommit, certificate.Serial, certificate.KeyId);
        }
        catch (Exception)
        {
            // Never expose parser diagnostics, filesystem paths or attacker-controlled text.
            throw new AgentException(Invalid);
        }
    }

    public static void VerifyInstaller(Stream installer, VerifiedAgentRelease release)
    {
        try
        {
            if (installer.CanSeek) installer.Position = 0;
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            Span<byte> buffer = stackalloc byte[8192];
            long remaining = release.Size;
            while (remaining > 0)
            {
                int read = installer.Read(buffer[..(int)Math.Min(remaining, buffer.Length)]);
                Require(read > 0);
                hash.AppendData(buffer[..read]);
                remaining -= read;
            }
            Require(remaining == 0 && installer.ReadByte() == -1 &&
                Convert.ToHexStringLower(hash.GetHashAndReset()) == release.Sha256);
        }
        catch (Exception)
        {
            throw new AgentException(Invalid);
        }
    }

    internal VerifiedCertificate VerifyCertificate(string armor)
    {
        Require(armor.Length <= MaxBytes && armor.All(char.IsAscii));
        var lines = armor.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        int end = lines.Length - 1;
        if (lines[end] == "") end--;
        // Canonical JSON is one ASCII line beginning with '{'. No dash escaping,
        // trailing whitespace or line ending is part of the signed bytes.
        Require(end >= 7 && lines[0] == "-----BEGIN PGP SIGNED MESSAGE-----" &&
            lines[2] == "" && lines[3].StartsWith('{') && lines[3].EndsWith('}') &&
            lines[4] == "-----BEGIN PGP SIGNATURE-----" && lines[end] == "-----END PGP SIGNATURE-----");
        var text = Encoding.ASCII.GetBytes(lines[3]);
        var signature = ReadSignature(lines, end);
        string hash = signature.HashAlgorithm switch
        {
            HashAlgorithmTag.Sha256 => "SHA256",
            HashAlgorithmTag.Sha384 => "SHA384",
            HashAlgorithmTag.Sha512 => "SHA512",
            HashAlgorithmTag.Sha3_256 => "SHA3-256",
            HashAlgorithmTag.Sha3_512 => "SHA3-512",
            _ => throw new AgentException(Invalid),
        };
        Require(lines[1] == "Hash: " + hash && signature.SignatureType == PgpSignature.CanonicalTextDocument);
        var primary = trustedKeyRing.GetKeyRings().Select(ring => ring.GetPublicKey())
            .Single(key => key.KeyId == signature.KeyId);
        // Archive expiry governs APT. Only a revocation removes this trust anchor.
        Require(primary.IsMasterKey && !primary.HasRevocation());
        signature.InitVerify(primary);
        signature.Update(text);
        Require(signature.Verify());

        var cert = Canonical<Certificate>(text);
        Require(cert.Purpose == "sli-agent-msi-build-v1" && cert.Serial >= 1);
        var key = Decode(cert.PublicKey);
        Require(key.Length == 32 && cert.KeyId == Convert.ToHexStringLower(SHA256.HashData(key)));
        string? previous = null;
        foreach (string id in cert.RevokedKeyIds)
        {
            Require(Hex(id, 64) && id != cert.KeyId && string.CompareOrdinal(previous, id) < 0);
            previous = id;
        }
        // Bind the serial to the entire certificate, including the archive signature.
        var fingerprint = Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(armor)));
        return new(cert.KeyId, key, cert.Serial, fingerprint, cert.RevokedKeyIds);
    }

    private static PgpSignature ReadSignature(string[] lines, int end)
    {
        int start = 5;
        while (lines[start].StartsWith("Version: ", StringComparison.Ordinal) ||
               lines[start].StartsWith("Comment: ", StringComparison.Ordinal))
            start++;
        Require(lines[start++] == "");
        int stop = lines[end - 1].StartsWith('=') ? end - 1 : end;
        if (stop != end) Require(lines[stop].Length == 5);
        Require(start < stop && lines[start..stop].All(line => line.Length > 0));
        var packet = Decode(string.Concat(lines[start..stop]));
        // Check the optional armor CRC as well as the entire Base64 payload.
        var block = string.Join('\n', lines[4..(end + 1)]) + "\n";
        using var armor = new ArmoredInputStream(new MemoryStream(Encoding.ASCII.GetBytes(block)));
        using var decoded = new MemoryStream();
        armor.CopyTo(decoded);
        Require(packet.AsSpan().SequenceEqual(decoded.ToArray()));
        using var input = new BcpgInputStream(new MemoryStream(packet));
        Require(input.NextPacketTag() == PacketTag.Signature);
        var factory = new PgpObjectFactory(input);
        var signatures = (PgpSignatureList)factory.NextPgpObject();
        Require(signatures.Count == 1 && factory.NextPgpObject() is null);
        return signatures[0];
    }

    private static T Canonical<T>(byte[] bytes)
    {
        var value = JsonSerializer.Deserialize<T>(bytes, Json)!;
        Require(bytes.AsSpan().SequenceEqual(JsonSerializer.SerializeToUtf8Bytes(value, Json)));
        return value;
    }

    private static byte[] Decode(string encoded)
    {
        var bytes = Convert.FromBase64String(encoded);
        Require(Convert.ToBase64String(bytes) == encoded);
        return bytes;
    }

    private static bool Hex(string text, int length) => text.Length == length && text.All(char.IsAsciiHexDigitLower);

    private static void Require(bool condition)
    {
        if (!condition) throw new AgentException(Invalid);
    }
}
