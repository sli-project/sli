using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Sli.Server.Operations;
using Xunit;

namespace Sli.Server.Tests.Operations;

// System Status «Службы сервера»: an agent that has not yet learned the server CA
// must be reported, not turn the whole services block into an error.
public sealed class ServerTrustRolloverStatusTests
{
    [Fact]
    public async Task Workers_view_reports_agents_waiting_for_the_server_ca()
    {
        string directory = Directory.CreateTempSubdirectory("sli-trust-status-").FullName;
        try
        {
            string caPath = Path.Combine(directory, "tls-ca.crt");
            using (var key = ECDsa.Create(ECCurve.NamedCurves.nistP256))
            {
                var request = new CertificateRequest("CN=SLI test CA", key, HashAlgorithmName.SHA256);
                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
                using var ca = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
                File.WriteAllText(caPath, ca.ExportCertificatePem());
            }
            var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Sli:ProjectRoot"] = directory, ["Sli:DataDirectory"] = directory, ["Sli:AgentServerCaFile"] = caPath,
            }).Build();
            var service = new OperationsService(new RolloverQueries(), new OperationsFiles(configuration), new OperationsCatalog(),
                new OperationsJobs(), TimeProvider.System);

            var workers = await service.WorkersAsync(TestContext.Current.CancellationToken);

            var rollover = Assert.IsType<JsonObject>(workers["server_trust_rollover"]);
            Assert.Equal(2, (long?)rollover["total_agents"]);
            Assert.Equal(1, (long?)rollover["ready_agents"]);
            Assert.Equal("LAB-DC01", (string?)rollover["waiting_agents"]?[0]);
            Assert.Equal(false, (bool?)rollover["pending"]);
        }
        finally { Directory.Delete(directory, true); }
    }

    private sealed class RolloverQueries : IOperationsQueries
    {
        public Task<JsonArray> ReadAsync(string sql, CancellationToken ct, params (string Name, object? Value)[] parameters)
            => Task.FromResult(sql == OperationsService.ServerTrustRolloverSql
                ? new JsonArray(new JsonObject
                {
                    ["total_agents"] = 2L, ["ready_agents"] = 1L, ["waiting_agents"] = new JsonArray("LAB-DC01"),
                })
                : new JsonArray());
    }
}
