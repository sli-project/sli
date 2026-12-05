using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Sli.Server.Agents.ClientControl;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class AgentServerTrustTests
{
    [Fact]
    public async Task IdentityOffersOnlyTheConfiguredValidP384Ca()
    {
        var ct = TestContext.Current.CancellationToken;
        var now = DateTimeOffset.UtcNow;
        string directory = Directory.CreateTempSubdirectory("sli-test-trust-").FullName;
        try
        {
            var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["SLI_TLS_CA_FILE"] = "%d/tls_ca",
                ["CREDENTIALS_DIRECTORY"] = directory,
            }).Build();
            using var current = Ca(ECCurve.NamedCurves.nistP256, true, now);
            await File.WriteAllTextAsync(Path.Combine(directory, "tls_ca"), current.ExportCertificatePem(), ct);
            using var next = Ca(ECCurve.NamedCurves.nistP384, true, now);
            string nextPath = Path.Combine(directory, "tls_ca_next");
            await File.WriteAllTextAsync(nextPath, next.ExportCertificatePem(), ct);

            JsonObject Identity()
            {
                var result = new JsonObject { ["agent_id"] = "synthetic" };
                AgentServerTrust.Read(config, now).AddIdentityFields(result);
                Assert.Equal("synthetic", result["agent_id"]!.GetValue<string>());
                Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(current.RawData)), result["current_ca_sha256"]!.GetValue<string>());
                return result;
            }

            Assert.False(Identity().ContainsKey("server_trust"));
            config["SLI_TLS_CA_NEXT_FILE"] = "%d/tls_ca_next";
            var offer = Identity()["server_trust"]!.AsObject();
            Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(next.RawData)), offer["next_ca_sha256"]!.GetValue<string>());
            Assert.Equal(next.RawData, Convert.FromBase64String(offer["next_ca_certificate"]!.GetValue<string>()));
            using var wrongCurve = Ca(ECCurve.NamedCurves.nistP256, true, now);
            using var leaf = Ca(ECCurve.NamedCurves.nistP384, false, now);
            using var expired = Ca(ECCurve.NamedCurves.nistP384, true, now.AddDays(-3));
            foreach (var wrong in new[] { wrongCurve, leaf, expired })
            {
                await File.WriteAllTextAsync(nextPath, wrong.ExportCertificatePem(), ct);
                Assert.False(Identity().ContainsKey("server_trust"));
            }
            File.Delete(nextPath);
            Assert.False(Identity().ContainsKey("server_trust"));
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    private static X509Certificate2 Ca(ECCurve curve, bool isCa, DateTimeOffset now)
    {
        using var key = ECDsa.Create(curve);
        var request = new CertificateRequest("CN=Synthetic Server CA", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(isCa, false, 0, true));
        return request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
    }
}
