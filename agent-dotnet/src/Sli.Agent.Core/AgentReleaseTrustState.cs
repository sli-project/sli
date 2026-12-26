using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using static Sli.Agent.Core.AgentReleaseVerifier;

namespace Sli.Agent.Core;

/// <summary>Lives at the agent state root so cleaning up a staged update cannot reset trust.</summary>
public sealed class AgentReleaseTrustState(string stateDirectory, IDurableFiles files, string builtInCertificate)
{
    private readonly string _path = Path.Combine(stateDirectory, "release-trust.json");
    private sealed record Trust(long Serial, string CertificateHash, string[] RevokedKeyIds)
    {
        public static Trust From(VerifiedCertificate cert) => new(cert.Serial, cert.Hash, cert.RevokedKeyIds);

        public void Check(VerifiedCertificate next)
        {
            if (next.Serial < Serial || (next.Serial == Serial && next.Hash != CertificateHash) ||
                RevokedKeyIds.Contains(next.KeyId) || RevokedKeyIds.Except(next.RevokedKeyIds).Any())
                throw new AgentException("agent_update_signature_invalid");
        }
    }

    private sealed record Stored(Trust Trust, string Checksum);

    internal void Accept(VerifiedCertificate certificate, AgentReleaseVerifier verifier)
    {
        var floor = Trust.From(verifier.VerifyCertificate(builtInCertificate));
        floor.Check(certificate);

        // Serialize read/check/replace even across independent verifier instances and processes.
        var path = Path.GetFullPath(_path).ToUpperInvariant();
        using var mutex = new Mutex(false, "SLI-AgentRelease-" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(path))));
        try { mutex.WaitOne(); }
        catch (AbandonedMutexException) { /* We own it now. Re-read the atomic file below. */ }
        try
        {
            var bytes = files.ReadAll(_path);
            if (bytes is not null)
            {
                var stored = JsonSerializer.Deserialize<Stored>(bytes)!;
                // Detect damage even when a changed digit or id still parses as valid JSON.
                if (stored.Checksum != Checksum(stored.Trust) ||
                    !bytes.AsSpan().SequenceEqual(JsonSerializer.SerializeToUtf8Bytes(stored)))
                    throw new AgentException("agent_update_signature_invalid");
                stored.Trust.Check(certificate);
                if (stored.Trust.Serial == certificate.Serial) return;
            }

            var next = Trust.From(certificate);
            files.WriteAtomic(_path, JsonSerializer.SerializeToUtf8Bytes(new Stored(next, Checksum(next))));
        }
        finally { mutex.ReleaseMutex(); }
    }

    private static string Checksum(Trust trust) => Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(trust)));
}
