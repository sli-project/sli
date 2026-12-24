using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Runtime.Versioning;
using Microsoft.Extensions.Options;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Agent.Service;
using Sli.Agent.Tests.Support;
using Sli.Agent.Windows;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class AgentRuntimeTests : IDisposable
{
    private sealed class UnreachableServer : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            throw new HttpRequestException("synthetic connection refused");
    }

    private sealed class EnrollmentServer(Func<HttpRequestMessage, CancellationToken, Task<JsonObject>> enroll) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.RequestUri!.AbsolutePath != "/api/v1/agent/enroll")
                throw new HttpRequestException("synthetic check-in refusal");
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(await enroll(request, ct)) };
        }
    }

    private sealed class TrustReportServer : HttpMessageHandler
    {
        public List<string?> Reports { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = new JsonObject();
            if (request.RequestUri!.AbsolutePath == "/api/v1/agent/identity")
            {
                Reports.Add(request.Headers.TryGetValues(ServerCaPin.ReportHeader, out var values) ? values.Single() : null);
                body["agent_id"] = Helpers.AgentId;
                body["policy_revision"] = 1;
                body["collection_policy"] = new JsonObject { ["state"] = "paused" };
                body["assigned_modules"] = new JsonArray();
            }
            else Assert.Contains(request.RequestUri.AbsolutePath,
                new[] { "/api/v1/agent/policy-report", "/api/v1/agent/windows-audit-report" });
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(body) });
        }
    }

    private sealed class InactiveAudit : IWindowsAudit
    {
        public JsonObject Reconcile(AgentPolicy policy, DateTimeOffset now) => new();
    }

    private sealed class FirewallPolicyServer(bool requestFirewall, bool includeDcModule = false) : HttpMessageHandler
    {
        public string? FirewallReportHeader { get; private set; }
        public JsonObject? PolicyReport { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = new JsonObject();
            if (request.RequestUri!.AbsolutePath == "/api/v1/agent/identity")
            {
                FirewallReportHeader = request.Headers.TryGetValues(WorkstationDefender.FirewallReportHeader, out var values)
                    ? values.Single() : null;
                body["agent_id"] = Helpers.AgentId;
                body["policy_revision"] = 1;
                body["collection_policy"] = new JsonObject { ["state"] = "paused" };
                var modules = new JsonArray();
                if (includeDcModule)
                {
                    modules.Add(new JsonObject
                    {
                        ["module_id"] = AdDcModule.ModuleId,
                        ["enabled"] = true,
                        ["config"] = new JsonObject
                        {
                            ["source_name"] = "dc.example.test",
                            ["connect_address"] = "localhost",
                            ["channels"] = new JsonObject(DcCursor.Channels.Take(3)
                                .Select(name => KeyValuePair.Create(name, (JsonNode?)JsonValue.Create(name == "Security")))),
                        },
                    });
                }
                body["assigned_modules"] = modules;
                if (requestFirewall) body[WorkstationDefender.FirewallRequest] = true;
            }
            else if (request.RequestUri.AbsolutePath == "/api/v1/agent/policy-report")
            {
                PolicyReport = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellationToken))!.AsObject();
            }
            else Assert.Equal("/api/v1/agent/windows-audit-report", request.RequestUri.AbsolutePath);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(body) };
        }
    }

    [Fact]
    public async Task WorkstationFirewallPolicyReportHonorsServerRequestAndReaderFailures()
    {
        var expected = new WorkstationDefender.Firewall(true, true, false, true, false, 5);
        async Task<(CycleStatus Status, string? Header, JsonObject? Report, int Reads)> RunAsync(
            bool requestFirewall, Func<WorkstationDefender.Firewall> reader, bool includeDcModule = false)
        {
            var dir = Path.Combine(_directory, Guid.NewGuid().ToString("N"));
            var options = new AgentOptions
            {
                ServerUrl = "https://synthetic.example.test/",
                CaBundle = Path.Combine(dir, "server-ca.pem"),
                StateDir = Path.Combine(dir, "state"),
                TokenFile = Path.Combine(dir, "bootstrap-token"),
            };
            var store = AgentRuntime.CreateIdentityStore(options);
            store.Prepare();
            using var authority = new TestAuthority();
            using (store.Accept(authority.Issue(store), Helpers.Now)) { }
            int reads = 0;
            using var server = new FirewallPolicyServer(requestFirewall, includeDcModule);
            using var runtime = new AgentRuntime(Microsoft.Extensions.Options.Options.Create(options), new TestClock(), _ =>
                new AgentHttpClient(new HttpClient(server, disposeHandler: false) { BaseAddress = new Uri(options.ServerUrl) }),
                audit: new InactiveAudit(),
                firewallReader: () => { reads++; return reader(); });
            var status = await runtime.RunCycleAsync(CancellationToken.None);
            return (status, server.FirewallReportHeader, server.PolicyReport, reads);
        }

        var (askedStatus, askedHeader, askedReport, askedReads) = await RunAsync(true, () => expected);
        Assert.Null(askedStatus.ErrorCode);
        Assert.False(askedStatus.DeliveryFailed);
        Assert.Equal(1, askedReads);
        Assert.Equal(OperatingSystem.IsWindows() ? "1" : null, askedHeader);
        Assert.NotNull(askedReport);
        Assert.True(JsonNode.DeepEquals(expected.ToJson(), askedReport[WorkstationDefender.FirewallState]));

        var (notAskedStatus, _, notAskedReport, notAskedReads) = await RunAsync(false, () => expected);
        Assert.Null(notAskedStatus.ErrorCode);
        Assert.Equal(0, notAskedReads);
        Assert.NotNull(notAskedReport);
        Assert.False(notAskedReport.ContainsKey(WorkstationDefender.FirewallState));

        var (failedStatus, _, failedReport, failedReads) = await RunAsync(true, () => throw new InvalidOperationException("firewall reader unavailable"));
        Assert.Null(failedStatus.ErrorCode);
        Assert.False(failedStatus.DeliveryFailed);
        Assert.Equal(1, failedReads);
        Assert.NotNull(failedReport);
        Assert.False(failedReport.ContainsKey(WorkstationDefender.FirewallState));

        var (dcStatus, _, dcReport, dcReads) = await RunAsync(true, () => expected, includeDcModule: true);
        Assert.Null(dcStatus.ErrorCode);
        Assert.Equal(0, dcReads);
        Assert.NotNull(dcReport);
        Assert.False(dcReport.ContainsKey(WorkstationDefender.FirewallState));
    }

    private readonly string _directory = Helpers.TempDirectory();

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private AgentOptions Options(string url = "https://localhost:1/") => new()
    {
        ServerUrl = url,
        CaBundle = Path.Combine(_directory, "server-ca.pem"),
        StateDir = Path.Combine(_directory, "state"),
        TokenFile = Path.Combine(_directory, "bootstrap-token"),
    };

    private AgentRuntime Runtime(AgentOptions options) => new(Microsoft.Extensions.Options.Options.Create(options), TimeProvider.System);

    private JsonNode Status() => JsonNode.Parse(File.ReadAllText(Path.Combine(_directory, "state", "status.json")))!;

    [Theory]
    [InlineData("valid", null)]
    [InlineData("empty", "agent_server_ca_bundle_certificate_count")]
    [InlineData("two", "agent_server_ca_bundle_certificate_count")]
    [InlineData("malformed_second", "agent_server_ca_bundle_certificate_count")]
    [InlineData("invalid_der", "agent_server_ca_bundle_invalid")]
    [InlineData("expired", "agent_server_ca_bundle_invalid_ca")]
    [InlineData("non_ca", "agent_server_ca_bundle_invalid_ca")]
    [InlineData("missing", "agent_server_ca_bundle_unreadable")]
    [InlineData("registry_mismatch", "agent_server_ca_bundle_registry_mismatch")]
    [InlineData("write_denied", "agent_server_trust_save_failed")]
    [InlineData("pinned", null)]
    public async Task StartupBundleMigrationReportsOnlyAPersistedPin(string scenario, string? reason)
    {
        var options = Options("https://synthetic.example.test/");
        var store = AgentRuntime.CreateIdentityStore(options);
        store.Prepare();
        using var authority = new TestAuthority();
        using var expired = new TestAuthority(Helpers.Now.AddDays(-91));
        using var identity = store.Accept(authority.Issue(store), Helpers.Now);
        var bundle = options.CaBundle;
        var pem = authority.Root.ExportCertificatePem();
        var fingerprint = Convert.ToHexStringLower(SHA256.HashData(authority.Root.RawData));
        var certificate = Convert.ToBase64String(authority.Root.RawData);
        if (scenario != "missing")
            File.WriteAllText(bundle, scenario switch
            {
                "empty" => "# No certificates",
                "two" => pem + "\n" + expired.Root.ExportCertificatePem(),
                "malformed_second" => pem + "\n-----BEGIN CERTIFICATE-----\n?\n-----END CERTIFICATE-----",
                "invalid_der" => "-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----",
                "expired" => expired.Root.ExportCertificatePem(),
                "non_ca" => identity.Certificate.ExportCertificatePem(),
                _ => pem,
            });
        if (scenario == "pinned")
        {
            options.CaFingerprint = fingerprint;
            options.CaCertificate = certificate;
        }
        else if (scenario == "valid") options.CaFingerprint = "";

        using var server = new TrustReportServer();
        using var runtime = new AgentRuntime(Microsoft.Extensions.Options.Options.Create(options), new TestClock(), _ =>
            new AgentHttpClient(new HttpClient(server, disposeHandler: false) { BaseAddress = new Uri(options.ServerUrl) }),
            audit: new InactiveAudit());
        var writes = 0;
        Assert.Equal(reason, runtime.MigrateServerCaFromBundle((path, pin) =>
        {
            writes++;
            Assert.Equal(bundle, path);
            Assert.Equal(new ServerCaPin(fingerprint, certificate), pin);
            if (scenario == "write_denied") throw new UnauthorizedAccessException();
            return scenario != "registry_mismatch";
        }));
        Assert.Equal(scenario is "valid" or "registry_mismatch" or "write_denied" ? 1 : 0, writes);
        Assert.Equal(reason is null ? fingerprint : null, options.CaFingerprint);
        Assert.Equal(reason is null ? certificate : null, options.CaCertificate);
        Assert.Equal(bundle, options.CaBundle);

        var status = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(status.ErrorCode);
        Assert.False(status.DeliveryFailed);
        Assert.Equal(reason is null ? fingerprint : null, Assert.Single(server.Reports));
    }

    [Fact]
    public async Task LocalSharesDoNotAffectEnrollment()
    {
        var options = Options();
        var store = AgentRuntime.CreateIdentityStore(options);
        var clock = new TestClock();
        using var authority = new TestAuthority();
        options.CaCertificate = Convert.ToBase64String(authority.Root.RawData);
        var tokenFile = options.TokenFile!;
        File.WriteAllText(tokenFile, new string('t', 43));
        File.SetLastWriteTimeUtc(tokenFile, clock.GetUtcNow().UtcDateTime);
        int shareReads = 0;
        JsonNode? enrollment = null;
        using var runtime = new AgentRuntime(Microsoft.Extensions.Options.Options.Create(options), clock,
            _ => new AgentHttpClient(new HttpClient(new EnrollmentServer(async (request, ct) =>
            {
                enrollment = JsonNode.Parse(await request.Content!.ReadAsStringAsync(ct));
                return authority.Issue(store);
            })) { BaseAddress = new Uri(options.ServerUrl) }),
            localShareReader: _ =>
            {
                shareReads++;
                return new LocalSmbCatalog(LocalSmbCatalogState.Ready, [new("Users", @"C:\Users")]);
            });

        await runtime.RunCycleAsync(CancellationToken.None);

        Assert.NotNull(enrollment);
        Assert.Equal(0, shareReads);
        var productType = (string?)enrollment["windows_product_type"];
        Assert.Equal(Enrollment.RoleForProductType(productType) ?? "workstation", (string?)enrollment["machine_role"]);
    }

    [Fact]
    public async Task WithoutServerSettingsItReportsAConfigurationErrorAndDoesNothing()
    {
        using var runtime = Runtime(Options(string.Empty));
        var status = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Equal("agent_config_invalid", status.ErrorCode);
        Assert.False(status.CollectionActive);
        Assert.Equal("agent_config_invalid", Status()["error_code"]!.GetValue<string>());
    }

    [Fact]
    public async Task EveryFinishedCycleAtomicallyReplacesLastCycleWithOnlyUtcCodeAndCounts()
    {
        var clock = new TestClock();
        var options = Options(string.Empty);
        using var runtime = new AgentRuntime(Microsoft.Extensions.Options.Options.Create(options), clock);
        await runtime.RunCycleAsync(CancellationToken.None);
        var path = Path.Combine(options.StateDir, "last-cycle.json");
        var first = JsonNode.Parse(File.ReadAllText(path))!.AsObject();
        Assert.Equal(new[] { "collection_active", "error_code", "observed_at_utc", "pending_packets" }, first.Select(p => p.Key).Order());
        Assert.Equal("2026-10-07T12:00:00+00:00", first["observed_at_utc"]!.GetValue<string>());
        Assert.Equal("agent_config_invalid", first["error_code"]!.GetValue<string>());
        Assert.False(first["collection_active"]!.GetValue<bool>());
        Assert.Equal(0, first["pending_packets"]!.GetValue<int>());
        options.ServerUrl = "https://core.example.test/";
        clock.Now = clock.Now.AddMinutes(1);
        await runtime.RunCycleAsync(CancellationToken.None);
        var next = JsonNode.Parse(File.ReadAllText(path))!;
        Assert.Equal("2026-10-07T12:01:00+00:00", next["observed_at_utc"]!.GetValue<string>());
        Assert.Equal("agent_not_enrolled", next["error_code"]!.GetValue<string>());
        Assert.Empty(Directory.GetFiles(options.StateDir, "*.tmp"));
    }

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public async Task LastCycleInheritsTheRestrictedStateDirectoryAcl()
    {
        if (!OperatingSystem.IsWindows()) return;
        var options = Options(string.Empty);
        using var runtime = Runtime(options);
        await runtime.RunCycleAsync(CancellationToken.None);
        var rules = new FileInfo(Path.Combine(options.StateDir, "last-cycle.json")).GetAccessControl()
            .GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToArray();
        var principals = rules.Select(r => r.IdentityReference.Value).Distinct().Order();
        Assert.Equal(new[] { WindowsIdentity.GetCurrent().User!.Value, "S-1-5-18", "S-1-5-32-544" }.Distinct().Order(), principals);
        Assert.All(rules, rule => { Assert.True(rule.IsInherited); Assert.Equal(AccessControlType.Allow, rule.AccessControlType); });
    }

    [Fact]
    public async Task BeforeEnrollmentItPreparesTheIdentityAndWaits()
    {
        using var runtime = Runtime(Options());
        var status = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Equal("agent_not_enrolled", status.ErrorCode);
        Assert.True(File.Exists(Path.Combine(_directory, "state", "identity-key.json")));
        Assert.True(File.Exists(Path.Combine(_directory, "state", "host.json")));
    }

    [Fact]
    public async Task WhenTheServerIsUnreachableTheQueuedPacketsStayAndTheErrorIsAFixedCode()
    {
        var options = Options();
        var store = AgentRuntime.CreateIdentityStore(options);
        var prepared = store.Prepare();
        using var key = store.LoadKey();
        var request = new CertificateRequest("CN=" + Helpers.AgentId, key, HashAlgorithmName.SHA256);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(1));
        File.WriteAllBytes(Path.Combine(options.StateDir, "identity.json"), CanonicalJson.ToBytes(new JsonObject
        {
            ["agent_id"] = Helpers.AgentId,
            ["certificate_pem"] = certificate.ExportCertificatePem(),
            ["ca_chain_pem"] = certificate.ExportCertificatePem(),
        }));
        File.WriteAllText(options.CaBundle, certificate.ExportCertificatePem());
        using (var queue = new FilePacketQueue(Path.Combine(options.StateDir, "queue"), new PhysicalDurableFiles(), options.SpoolMaxBytes, options.SpoolMaxAgeSeconds))
        {
            queue.Capture(new EcdsaPacketSigner(key), Helpers.AgentId, Helpers.Sample("", "1") with { SourceInstanceId = prepared.HostId }, DateTimeOffset.UtcNow);
        }
        using var runtime = new AgentRuntime(Microsoft.Extensions.Options.Options.Create(options), TimeProvider.System,
            _ => new AgentHttpClient(new HttpClient(new UnreachableServer()) { BaseAddress = new Uri(options.ServerUrl) }));
        var status = await runtime.RunCycleAsync(CancellationToken.None);
        // Stage 2 requires a fresh check-in before any delivery. An unreachable server fails closed there.
        Assert.Equal("agent_transport_failed", status.ErrorCode);
        Assert.True(status.DeliveryFailed);
        Assert.Equal(1, status.Pending);
        // Collection is off in stage 1 unless enabled and on Windows: nothing was captured.
        Assert.Equal(0, status.Captured);
        Assert.False(status.CollectionActive);
        Assert.Equal(1, Status()["pending_packets"]!.GetValue<int>());
    }

    [Fact]
    public async Task AQueueThatBecomesUnreadableIsReportedInTheStatusAndKeepsItsPackets()
    {
        var options = Options();
        var store = AgentRuntime.CreateIdentityStore(options);
        var prepared = store.Prepare();
        using var key = store.LoadKey();
        var request = new CertificateRequest("CN=" + Helpers.AgentId, key, HashAlgorithmName.SHA256);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(1));
        File.WriteAllBytes(Path.Combine(options.StateDir, "identity.json"), CanonicalJson.ToBytes(new JsonObject
        {
            ["agent_id"] = Helpers.AgentId,
            ["certificate_pem"] = certificate.ExportCertificatePem(),
            ["ca_chain_pem"] = certificate.ExportCertificatePem(),
        }));
        File.WriteAllText(options.CaBundle, certificate.ExportCertificatePem());
        using (var queue = new FilePacketQueue(Path.Combine(options.StateDir, "queue"), new PhysicalDurableFiles(), options.SpoolMaxBytes, options.SpoolMaxAgeSeconds))
        {
            queue.Capture(new EcdsaPacketSigner(key), Helpers.AgentId, Helpers.Sample("", "1") with { SourceInstanceId = prepared.HostId }, DateTimeOffset.UtcNow);
        }
        using var runtime = new AgentRuntime(Microsoft.Extensions.Options.Options.Create(options), TimeProvider.System,
            _ => new AgentHttpClient(new HttpClient(new UnreachableServer()) { BaseAddress = new Uri(options.ServerUrl) }));
        var status = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Equal(1, status.Pending);
        // A packet file turns unreadable while the service runs: the queue cannot be listed any more.
        var queueDirectory = Path.Combine(options.StateDir, "queue");
        File.WriteAllText(Path.Combine(queueDirectory, "00000000-0000-4000-8000-000000000001.packet"), "{not json");
        var packets = Directory.GetFiles(queueDirectory, "*.packet").Length;
        File.Delete(Path.Combine(options.StateDir, "last-cycle.json"));

        var broken = await runtime.RunCycleAsync(CancellationToken.None);

        Assert.NotNull(broken.ErrorCode);
        Assert.True(broken.DeliveryFailed);
        Assert.Equal(broken.ErrorCode, Status()["error_code"]!.GetValue<string>());
        Assert.True(File.Exists(Path.Combine(options.StateDir, "last-cycle.json")));
        Assert.Equal(packets, Directory.GetFiles(queueDirectory, "*.packet").Length);

        // Once the unreadable file is gone, reading works again with the old packet intact.
        File.Delete(Path.Combine(queueDirectory, "00000000-0000-4000-8000-000000000001.packet"));
        var recovered = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.NotEqual("agent_spool_corrupt", recovered.ErrorCode);
        Assert.Equal(1, recovered.Pending);
    }

    [Fact]
    public void StatusCarriesOnlySafeDiagnosticsAndCounts()
    {
        // Allow only counters and diagnostics at both levels of the status model.
        var keys = typeof(CycleStatus).GetProperties().Select(property => property.Name).Order().ToArray();
        Assert.Equal(new[] { "Captured", "CollectionActive", "DeliveryFailed", "ErrorCode", "ErrorDetail",
            "FileAuditCatalog", "Pending", "SnapshotFailures" }, keys);
        Assert.Equal(typeof(FileAuditCatalogDiagnostic),
            typeof(CycleStatus).GetProperty(nameof(CycleStatus.FileAuditCatalog))!.PropertyType);
        var catalogKeys = typeof(FileAuditCatalogDiagnostic).GetProperties().Select(property => property.Name).Order().ToArray();
        Assert.Equal(new[] { "EnumerationError", "HttpStatus", "NativeStatus", "ReportError" }, catalogKeys);
        Assert.Equal(typeof(IReadOnlyDictionary<string, SnapshotFailure>),
            typeof(CycleStatus).GetProperty(nameof(CycleStatus.SnapshotFailures))!.PropertyType);
        var snapshotKeys = typeof(SnapshotFailure).GetProperties().Select(property => property.Name).Order().ToArray();
        Assert.Equal(new[] { "Code", "Detail" }, snapshotKeys);
    }

    [Theory]
    [InlineData("agent_tls_client_key_unusable")]
    [InlineData("agent_tls_server_untrusted")]
    [InlineData("agent_tls_name_mismatch")]
    public async Task AFailedTlsClientCreationPreservesIdentityAndReportsItsCode(string code)
    {
        var options = Options();
        var store = AgentRuntime.CreateIdentityStore(options);
        store.Prepare();
        using var authority = new TestAuthority();
        using (store.Accept(authority.Issue(store), Helpers.Now)) { }
        var savedIdentity = File.ReadAllBytes(Path.Combine(options.StateDir, "identity.json"));
        var savedKey = File.ReadAllBytes(Path.Combine(options.StateDir, "identity-key.json"));
        using var runtime = new AgentRuntime(Microsoft.Extensions.Options.Options.Create(options), new TestClock(), identity =>
        {
            Assert.NotNull(identity);
            throw new TransportException(code);
        });
        var status = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Equal(code, status.ErrorCode);
        Assert.True(status.DeliveryFailed);
        Assert.False(status.CollectionActive);
        Assert.Equal(code, JsonNode.Parse(File.ReadAllText(Path.Combine(options.StateDir, "last-cycle.json")))!["error_code"]!.GetValue<string>());
        Assert.Equal(savedIdentity, File.ReadAllBytes(Path.Combine(options.StateDir, "identity.json")));
        Assert.Equal(savedKey, File.ReadAllBytes(Path.Combine(options.StateDir, "identity-key.json")));
    }

    [Fact]
    public async Task ExpiredBootstrapWithoutIdentityRequiresReenrollment()
    {
        var options = Options();
        options.TokenFile = Path.Combine(_directory, "token");
        File.WriteAllText(options.TokenFile, new string('t', 43));
        File.SetLastWriteTimeUtc(options.TokenFile, Helpers.Now.AddHours(-2).UtcDateTime);
        using var runtime = new AgentRuntime(Microsoft.Extensions.Options.Options.Create(options), new TestClock(),
            _ => throw new InvalidOperationException("No HTTP request may be made with an expired token"));
        for (var i = 0; i < 2; i++)
            Assert.Equal("agent_identity_missing_reenroll_required", (await runtime.RunCycleAsync(CancellationToken.None)).ErrorCode);
    }

    [Fact]
    public async Task ACorruptKeyRequiresReenrollmentWithoutReplacingIt()
    {
        var options = Options();
        AgentRuntime.CreateIdentityStore(options).Prepare();
        var path = Path.Combine(options.StateDir, "identity-key.json");
        File.WriteAllText(path, "broken");
        using var runtime = new AgentRuntime(Microsoft.Extensions.Options.Options.Create(options), new TestClock());
        Assert.Equal("agent_identity_missing_reenroll_required", (await runtime.RunCycleAsync(CancellationToken.None)).ErrorCode);
        Assert.Equal("broken", File.ReadAllText(path));
    }
}
