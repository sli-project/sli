using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Hosting;

namespace Sli.Server.Agents.ClientControl;

internal sealed record AgentServerTrust(string? CurrentFingerprint, bool Pending, ServerCaPin? Next)
{
    internal static AgentServerTrust Read(IConfiguration config, DateTimeOffset now)
    {
        const string currentSetting = "SLI_TLS_CA_FILE";
        const string nextSetting = "SLI_TLS_CA_NEXT_FILE";
        string currentPath = config["Sli:AgentServerCaFile"] ?? config[currentSetting] ?? "/var/lib/sli/tls-ca.crt";
        using var current = ReadCertificate(currentPath, currentSetting, out _);
        using var next = ReadCertificate(config[nextSetting], nextSetting, out bool pending);
        return new(current is null ? null : ServerCaPin.FingerprintOf(current), pending,
            next is not null && ValidNext(next, now)
                ? new(ServerCaPin.FingerprintOf(next), Convert.ToBase64String(next.RawData)) : null);

        X509Certificate2? ReadCertificate(string? path, string setting, out bool exists)
        {
            exists = false;
            if (string.IsNullOrWhiteSpace(path)) return null;
            try
            {
                string pem = File.ReadAllText(InstalledConfiguration.CredentialPath(config, path, setting));
                exists = true;
                return X509Certificate2.CreateFromPem(pem);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or CryptographicException
                or ArgumentException or ServerConfigurationException)
            {
                return null;
            }
        }
    }

    private static bool ValidNext(X509Certificate2 certificate, DateTimeOffset now)
    {
        try { return ServerCaPin.IsValidCa(certificate, now, requireP384: true); }
        catch (CryptographicException) { return false; }
    }

    internal void AddIdentityFields(JsonObject result)
    {
        result["current_ca_sha256"] = CurrentFingerprint;
        if (Next is { } next)
            result["server_trust"] = new JsonObject
            {
                ["next_ca_certificate"] = next.Certificate,
                ["next_ca_sha256"] = next.Fingerprint,
            };
    }

    internal static async Task RecordAsync(NpgsqlConnection db, NpgsqlTransaction tx, AgentIdentity agent,
        string header, CancellationToken ct)
    {
        string[] fingerprints = header.Length is 64 or 129 ? header.Split(',') : [];
        if (!fingerprints.All(ServerCaPin.IsFingerprint)) fingerprints = [];
        await using var command = new NpgsqlCommand("""
            insert into public.sli_agent_server_trust552(agent_id,accepted_sha256)
            values(@agent,@fingerprints)
            on conflict(agent_id) do update
            set accepted_sha256=excluded.accepted_sha256, reported_at=excluded.reported_at
            """, db, tx);
        command.Parameters.AddWithValue("agent", agent.Id);
        command.Parameters.AddWithValue("fingerprints", fingerprints.Select(pin => pin.ToLowerInvariant()).Distinct().ToArray());
        await command.ExecuteNonQueryAsync(ct);
    }
}
