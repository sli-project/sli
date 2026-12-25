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

    // A domain controller with a backlog of events and a server that accepts them, for failures of other parts.
    private sealed class Controller : IDisposable
    {
        private sealed class Handler(Func<HttpRequestMessage, Task<HttpResponseMessage>> send) : HttpMessageHandler
        {
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => send(request);
        }

        private sealed class Events(Func<long, string, int, string> xml, Action<int> beforeRead) : IEventLogSource
        {
            public SourceBatch Read(string channel, ChannelProgress progress, int limit)
            {
                beforeRead(limit);
                var start = progress.RecordId ?? 0;
                return new SourceBatch(Enumerable.Range(1, limit)
                    .Select(i => new EventRow(xml(start + i, channel, limit), "bm-" + (start + i))).ToList());
            }
        }

        public sealed class Audit : IWindowsAudit
        {
            public Action? Fail { get; set; }
            public Guid[]? Keys { get; set; }
            public int Reconciled { get; private set; }
            public JsonObject Reconcile(AgentPolicy policy, DateTimeOffset now)
            {
                Reconciled++;
                Fail?.Invoke();
                return new() { ["windows_audit"] = new JsonObject() };
            }
            public Guid[]? BackupKeyObjects() => Keys;
        }

        private readonly TestAuthority _authority = new();
        private readonly AgentOptions _options;
        public readonly TestClock Clock = new();
        private AgentRuntime? _runtime;
        public readonly Audit WindowsAudit = new();
        public readonly FileAuditManagerTests.FakeFileApi FileApi;
        public readonly List<SignedPacket> Delivered = [];
        public readonly TaskCompletionSource FileReport = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public readonly Dictionary<string, HttpStatusCode> Rejected = [];
        public readonly List<string> Paths = [];
        public Func<long, string, int, string> Xml = (id, channel, _) => AdDcModuleTests.Xml(id, channel);
        public Action<int> BeforeRead = _ => { };
        public INpsEventSource? Nps;
        public string Journal => Path.Combine(_options.StateDir, "file-audit", "state.json");
        public bool ContinueImmediately => _runtime!.ContinueImmediately;
        public JsonNode Status => JsonNode.Parse(File.ReadAllText(Path.Combine(_options.StateDir, "status.json")))!;
        public JsonObject Assignment { get; } = new()
        {
            ["agent_id"] = Helpers.AgentId, ["policy_revision"] = 1,
            ["assigned_modules"] = new JsonArray(new JsonObject
            {
                ["module_id"] = AdDcModule.ModuleId, ["enabled"] = true,
                ["config"] = new JsonObject
                {
                    ["source_name"] = "dc.example.test", ["connect_address"] = "localhost",
                    ["channels"] = new JsonObject(DcCursor.Channels.Select(channel =>
                        KeyValuePair.Create<string, JsonNode?>(channel, JsonValue.Create(channel == "Security")))),
                },
            }),
            ["collection_policy"] = new JsonObject
                { ["state"] = "active", ["interval_seconds"] = 120, ["batch_size"] = 32, ["rate_limit_per_minute"] = 10000 },
        };

        public Controller(AgentOptions options)
        {
            _options = options;
            var store = AgentRuntime.CreateIdentityStore(options);
            store.Prepare();
            using (store.Accept(_authority.Issue(store), Helpers.Now)) { }
            FileApi = new FileAuditManagerTests.FakeFileApi(Path.Combine(options.StateDir, "file-audit"));
        }

        public void AssignFileAudit() => Assignment["file_audit"] = FileAuditManagerTests.Request("check");

        public void Restart() { _runtime?.Dispose(); _runtime = null; }

        public Task<CycleStatus> Cycle() => (_runtime ??= new(Microsoft.Extensions.Options.Options.Create(_options), Clock,
            _ => new AgentHttpClient(new HttpClient(new Handler(SendAsync)) { BaseAddress = new Uri(_options.ServerUrl) }),
            new Events(Xml, BeforeRead), WindowsAudit, fileAuditApi: FileApi, npsEventSource: Nps)).RunCycleAsync(CancellationToken.None);

        private async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request)
        {
            var path = request.RequestUri!.AbsolutePath;
            Paths.Add(path);
            if (Rejected.TryGetValue(path, out var status)) return new HttpResponseMessage(status);
            var result = new JsonObject();
            if (path == "/api/v1/agent/identity") result = (JsonObject)Assignment.DeepClone();
            else if (path == AgentHttpClient.PacketsPath)
            {
                var packet = SignedPacket.FromJson(JsonNode.Parse(await request.Content!.ReadAsStringAsync()));
                Delivered.Add(packet);
                result = Helpers.Receipt(packet);
            }
            else if (path == "/api/v1/agent/file-audit-report")
            {
                result["status"] = "accepted";
                FileReport.TrySetResult();
            }
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(result) };
        }

        public void AssertInOrder() => Assert.Equal(
            Enumerable.Range(1, Delivered.Count(p => p.Envelope.ModuleId == AdDcModule.ModuleId)).Select(n => (long)n),
            Delivered.Where(p => p.Envelope.ModuleId == AdDcModule.ModuleId).Select(p => p.Envelope.Sequence));

        // Several cycles: what was queued is delivered, new events are read and the backlog is still chased.
        public async Task AssertEventsGoOnAsync(string code)
        {
            for (var cycle = 0; cycle < 3; cycle++)
            {
                var waiting = Delivered.Count;
                var status = await Cycle();
                Assert.Equal(code, status.ErrorCode);
                Assert.Equal(code, Status["error_code"]!.GetValue<string>());
                Assert.True(status.CollectionActive);
                Assert.False(status.DeliveryFailed);
                Assert.True(status.Captured > 0);
                Assert.True(ContinueImmediately);
                Assert.True(Delivered.Count > waiting);
            }
            AssertInOrder();
        }

        public void Dispose() { _runtime?.Dispose(); _authority.Dispose(); }
    }

    [Theory]
    [InlineData("unreadable", "file_audit_unavailable")]
    [InlineData("corrupt", "file_audit_state_invalid")]
    [InlineData("io", "file_audit_unavailable")]
    [InlineData("state_limit", "file_audit_state_limit")]
    public async Task AFileAuditFailureNeverStopsEventsAndEndsByItself(string failure, string code)
    {
        using var controller = new Controller(Options("https://core.example.test/"));
        var queued = await controller.Cycle(); // Events left in the queue before the agent restarts.
        Assert.True(queued.Pending > 0);
        controller.Restart();
        controller.AssignFileAudit();
        FileStream? locked = null;
        if (failure is "unreadable" or "corrupt")
        {
            Directory.CreateDirectory(Path.GetDirectoryName(controller.Journal)!);
            File.WriteAllText(controller.Journal, "{");
            if (failure == "unreadable") locked = new FileStream(controller.Journal, FileMode.Open, FileAccess.Read, FileShare.None);
        }
        else controller.WindowsAudit.Fail = failure == "io" ? () => throw new IOException("synthetic")
            : () => throw new AgentException("file_audit_state_limit");
        var reconciled = controller.WindowsAudit.Reconciled;

        await controller.AssertEventsGoOnAsync(code);

        // File audit's own call carries the masks it owns. Without them the shared policy is left alone.
        Assert.Equal(reconciled + (failure is "io" or "state_limit" ? 3 : 0), controller.WindowsAudit.Reconciled);

        locked?.Dispose();
        if (failure is "unreadable" or "corrupt") File.Delete(controller.Journal);
        controller.WindowsAudit.Fail = null;
        Assert.Null((await controller.Cycle()).ErrorCode);
        await controller.FileReport.Task.WaitAsync(TimeSpan.FromSeconds(10));
    }

    // The closing walk of a turn-off has no page of rows to stop it: the cycle's time budget does.
    [Fact]
    public async Task AClosingWalkOfALargeTreeTakesOneBudgetPerCycleAndEventsGoOn()
    {
        using var controller = new Controller(Options("https://core.example.test/"));
        controller.FileApi.Persistent = true;
        for (var i = 0; i < 200; i++) controller.FileApi.Add(@"C:\synthetic\f" + i.ToString("D3"), true);
        var visited = 0;
        controller.FileApi.Opening = _ => { visited++; controller.Clock.Now = controller.Clock.Now.AddSeconds(1); };
        controller.Assignment["collection_policy"]!["manage_windows_audit"] = true;
        controller.Assignment["file_audit"] = FileAuditManagerTests.Request("restore", "off");

        var cycles = 0;
        for (; cycles < 20; cycles++)
        {
            var before = visited;
            var status = await controller.Cycle();
            Assert.Null(status.ErrorCode);
            Assert.True(status.Captured > 0);
            if (visited == before && cycles > 0) break;
            Assert.InRange(visited - before, 0, 40); // 30 seconds of budget at one object a second.
            await Task.Delay(100); // The report is sent beside the cycle.
        }
        Assert.True(visited >= 201);
        Assert.InRange(cycles, 6, 19);
        Assert.NotNull(JsonNode.Parse(File.ReadAllText(controller.Journal))!["completed_at"]);
    }

    [Theory]
    [InlineData("windows_audit", "windows_audit_unavailable")]
    [InlineData("rights_probe", "rights_probe_unavailable")]
    [InlineData("policy_report", "agent_server_rejected_400")]
    [InlineData("audit_report", "agent_server_rejected_400")]
    [InlineData("nps", "nps_collection_unavailable")]
    public async Task AFailedPartOfTheCycleDoesNotStopEvents(string part, string code)
    {
        using var controller = new Controller(Options("https://core.example.test/"));
        switch (part)
        {
            case "windows_audit": controller.WindowsAudit.Fail = () => throw new IOException("synthetic"); break;
            case "rights_probe":
                controller.Assignment["rights_probe_request"] = new JsonObject { ["request_id"] = Guid.NewGuid().ToString("D") };
                controller.BeforeRead = limit => { if (limit == 1) throw new IOException("synthetic"); };
                break;
            case "policy_report": controller.Rejected["/api/v1/agent/policy-report"] = HttpStatusCode.BadRequest; break;
            case "audit_report": controller.Rejected["/api/v1/agent/windows-audit-report"] = HttpStatusCode.BadRequest; break;
            case "nps":
                controller.Assignment["assigned_modules"]!.AsArray().Add((JsonNode)new JsonObject
                {
                    ["module_id"] = NpsPolicy.Nps, ["enabled"] = true,
                    ["config"] = NpsTests.Scenario("nps-continuity-restart")["steps"]![0]!["config"]!.DeepClone(),
                });
                controller.Nps = new NpsTests.Events(NpsTests.Scenario("nps-continuity-restart")["steps"]![0]!.AsObject())
                    { OnRead = () => throw new IOException("synthetic") };
                break;
        }
        await controller.Cycle();
        await controller.AssertEventsGoOnAsync(code);
    }

    [Fact]
    public async Task ARejectedAuditReportOfAMemberServerDoesNotStopItsEvents()
    {
        using var controller = new Controller(Options("https://core.example.test/"));
        var step = NpsTests.Scenario("nps-continuity-restart")["steps"]![0]!.AsObject();
        controller.Assignment["assigned_modules"] = new JsonArray(new JsonObject
            { ["module_id"] = NpsPolicy.Nps, ["enabled"] = true, ["config"] = step["config"]!.DeepClone() });
        controller.Nps = new NpsTests.Events(step);
        controller.Rejected["/api/v1/agent/windows-audit-report"] = HttpStatusCode.BadRequest;
        var status = await controller.Cycle();
        Assert.Equal("agent_server_rejected_400", status.ErrorCode);
        Assert.True(status.Captured > 0);
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.Forbidden)]
    public async Task ARefusedAgentStillEndsTheCycle(HttpStatusCode refusal)
    {
        using var controller = new Controller(Options("https://core.example.test/"));
        controller.Rejected["/api/v1/agent/policy-report"] = refusal;
        var status = await controller.Cycle();
        Assert.True(status.DeliveryFailed);
        Assert.False(status.CollectionActive);
        Assert.Equal(0, status.Captured);
    }

    [Fact]
    public async Task ReadsOfBackupKeysAreStillRecordedWhileFileAuditIsBroken()
    {
        using var controller = new Controller(Options("https://core.example.test/"));
        var key = Guid.Parse("11111111-2222-3333-4444-555555555555");
        controller.WindowsAudit.Keys = [key];
        controller.Assignment["dc_audit_report_v1"] = true;
        controller.Assignment["collection_policy"]!["manage_windows_audit"] = true;
        controller.Assignment["collection_policy"]!["dc_audit_groups"] = new JsonArray(DcAuditPlan.DpapiBackupKey);
        controller.Xml = (id, _, _) => $"""
            <Event xmlns="{EventXml.Namespace}"><System><Provider Name="{DcDpapiAudit.Provider}"/><EventID>4662</EventID>
            <EventRecordID>{id}</EventRecordID><Channel>Security</Channel><Computer>dc.example.test</Computer>
            <Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime="2026-10-07T11:00:00.000000000Z"/></System>
            <EventData><Data Name="SubjectUserSid">S-1-5-21-1-2-3-1105</Data><Data Name="SubjectUserName">someone</Data>
            <Data Name="SubjectDomainName">EXAMPLE</Data><Data Name="SubjectLogonId">0x1234</Data>
            <Data Name="ObjectName">%{key:B}</Data><Data Name="ObjectType">secret</Data>
            <Data Name="AccessMask">0x10</Data></EventData></Event>
            """;
        controller.AssignFileAudit();
        Directory.CreateDirectory(Path.GetDirectoryName(controller.Journal)!);
        File.WriteAllText(controller.Journal, "{");

        await controller.Cycle();
        await controller.Cycle();

        Assert.NotEmpty(controller.Delivered);
        Assert.All(controller.Delivered, packet => Assert.True(packet.Envelope.RecordCount > 0));
    }
}
