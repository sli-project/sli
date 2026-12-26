using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Logging;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Agent.Service;
using Sli.Agent.Windows;
using Sli.Agent.Tests.Support;
using Xunit;
using Xunit.Abstractions;

namespace Sli.Agent.Tests;

public sealed class PolicyCycleTests : IDisposable
{
    private readonly string _directory = Helpers.TempDirectory();
    private readonly TestAuthority _ca = new();
    private readonly TestClock _clock = new();
    private readonly List<(string Path, JsonNode? Body)> _requests = [];
    private readonly Source _source = new();
    private readonly Audit _audit = new();
    private readonly AgentOptions _options;
    private readonly ITestOutputHelper _output;
    private JsonObject _assignment = Assignment();
    private bool _receiptLost;
    private bool _moduleDisabled;
    private bool _failNextSession;
    private string? _timeoutPath;
    private HttpStatusCode? _enrollStatus;
    private string? _identityRejection;
    private string? _closedConnectionThumbprint;
    private int _closedConnectionFailures = int.MaxValue;
    private int _anonymousIdentityResponses = int.MaxValue;
    private bool _connectionBroken;
    private string? _identityJson;
    private JsonObject? _renewalResponse;
    private AgentRuntime? _runtime;
    private IDirectorySnapshotReader? _snapshotReader;
    private IFileAuditApi? _fileApi;
    private IFileAuditEventSource? _fileSource;
    private INpsEventSource? _npsSource;
    private IRadiusTailSource? _radiusSource;
    private Func<JsonObject>? _protectionReader;
    private Func<CancellationToken, LocalSmbCatalog>? _catalogReader;
    private Func<CancellationToken, Task<JsonObject?>>? _hardwareReader;
    private Func<CancellationToken, Task<JsonArray>>? _softwareReader;
    private Func<JsonNode, CancellationToken, Task<HttpResponseMessage>>? _catalogReport;
    private Func<JsonNode, CancellationToken, Task<HttpResponseMessage>>? _fileAuditReport;
    private bool _catalogAdvertised;

    public PolicyCycleTests(ITestOutputHelper output)
    {
        _output = output;
        _options = new AgentOptions { ServerUrl = "https://core.example.test/", StateDir = Path.Combine(_directory, "state"), TokenFile = Path.Combine(_directory, "token") };
        File.WriteAllText(_options.TokenFile, new string('t', 43));
        File.SetLastWriteTimeUtc(_options.TokenFile, Helpers.Now.UtcDateTime);
    }
    public void Dispose() { _runtime?.Dispose(); _ca.Dispose(); Directory.Delete(_directory, true); }
    public static JsonObject Assignment(string state = "active") => new()
    {
        ["agent_id"] = Helpers.AgentId, ["policy_revision"] = 1,
        ["assigned_modules"] = new JsonArray(new JsonObject { ["module_id"] = "sli.workstations", ["enabled"] = true, ["config"] = new JsonObject
        { ["policy_revision"] = "1", ["families"] = new JsonObject { ["logons"] = true, ["processes"] = false, ["usb"] = false, ["local_admins"] = false, ["protection"] = false } } }),
        ["collection_policy"] = new JsonObject { ["state"] = state, ["interval_seconds"] = 120, ["batch_size"] = 32, ["rate_limit_per_minute"] = 2 },
    };
    private sealed class Source : IEventLogSource
    {
        public int Reads { get; private set; }
        public Func<string, ChannelProgress, int, SourceBatch>? ReadOverride { get; set; }
        public SourceBatch Read(string channel, ChannelProgress progress, int limit)
        {
            Reads++;
            return ReadOverride?.Invoke(channel, progress, limit) ?? new SourceBatch([]);
        }
    }
    private sealed class Audit : IWindowsAudit
    {
        public string? ReadbackError { get; set; }
        public JsonObject Reconcile(AgentPolicy policy, DateTimeOffset now) => new() {
            ["windows_audit"] = policy.AdDc is null ? new JsonObject()
                : new JsonObject { ["dc_audit_support"] = "v1", ["dc_settings"] = new JsonArray() }
        };
    }
    private sealed class Handler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => send(request, cancellationToken);
    }
    private AgentRuntime Runtime() => _runtime ??= new(Options.Create(_options), _clock, identity =>
    {
        if (identity is not null && _failNextSession) { _failNextSession = false; throw new AgentException("agent_config_invalid"); }
        return new AgentHttpClient(new HttpClient(new Handler(async (request, cancellationToken) =>
        {
            var body = request.Content is null ? null : JsonNode.Parse(await request.Content.ReadAsStringAsync());
            var path = request.RequestUri!.AbsolutePath;
            if (path == "/api/v1/agent/file-audit-catalog-report" && _catalogReport is { } report)
                return await report(body!, cancellationToken);
            if (path == "/api/v1/agent/file-audit-report" && _fileAuditReport is { } fileReport)
                return await fileReport(body!, cancellationToken);
            if (path == "/api/v1/agent/identity")
                _catalogAdvertised = request.Headers.TryGetValues("X-SLI-File-Audit-Catalog", out var support) && support.Single() == "1";
            foreach (var header in new[] { DcAuditPlan.SupportHeader, DcAuditPlan.ChannelsHeader, DcAuditPlan.NtlmHeader })
                if (path == "/api/v1/agent/identity") Assert.Equal("1", Assert.Single(request.Headers.GetValues(header)));
                else Assert.False(request.Headers.Contains(header));
            _requests.Add((path, body?.DeepClone()));
            if (_connectionBroken) throw new HttpRequestException("synthetic closed connection");
            if (path == _timeoutPath) throw new TaskCanceledException("synthetic private details");
            JsonObject result;
            if (path.EndsWith("/enroll", StringComparison.Ordinal))
            {
                Assert.Null(identity);
                if (_enrollStatus is { } status) return new HttpResponseMessage(status);
                var enrollStore = Directory.Exists(AgentRuntime.ReenrollmentDirectory(_options))
                    ? AgentRuntime.CreateReenrollmentStore(_options)
                    : AgentRuntime.CreateIdentityStore(_options);
                result = _ca.Issue(enrollStore);
            }
            else if (path.EndsWith("/identity", StringComparison.Ordinal))
            {
                if (identity is null)
                {
                    if (_anonymousIdentityResponses == 0)
                        throw new HttpRequestException("synthetic closed connection");
                    _anonymousIdentityResponses--;
                    return new HttpResponseMessage(HttpStatusCode.Unauthorized)
                    { Content = new StringContent("""{"error":"agent_mtls_required"}""") };
                }
                if (identity.Certificate.Thumbprint == _closedConnectionThumbprint && _closedConnectionFailures > 0)
                {
                    _closedConnectionFailures--;
                    throw new HttpRequestException("synthetic closed connection");
                }
                if (identity.Certificate.Thumbprint == _identityRejection)
                    return new HttpResponseMessage(HttpStatusCode.Unauthorized)
                    { Content = new StringContent("""{"error":"agent_certificate_rejected"}""") };
                if (_identityJson is { } json)
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
                result = _assignment;
            }
            else
            {
                Assert.NotNull(identity);
                if (path.EndsWith("/renew", StringComparison.Ordinal)) result = _renewalResponse ?? new JsonObject();
                else if (path.EndsWith("/packets", StringComparison.Ordinal))
                {
                    if (body!["envelope"]!["module_id"]!.ToString() is NpsPolicy.Nps or NpsPolicy.Accounting)
                        Assert.Equal(body["payload"]!["header"]!["observed_at_utc"]!.ToString(), body["envelope"]!["observed_at_utc"]!.ToString());
                    if (_receiptLost) throw new HttpRequestException("synthetic lost response");
                    result = Helpers.Receipt(SignedPacket.FromJson(body), "duplicate");
                    if(_moduleDisabled) {
                        result=Helpers.ExpiredReceipt(SignedPacket.FromJson(body)); result["error_code"]="module_disabled";
                    }
                }
                else result = new JsonObject();
            }
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(result.ToJsonString(), Encoding.UTF8, "application/json") };
        })) { BaseAddress = new Uri(_options.ServerUrl) });
    }, _source, _audit, _snapshotReader, _fileSource, _fileApi, (_,_) => { }, _ => true, _npsSource, _radiusSource, _protectionReader, _catalogReader, _hardwareReader, _softwareReader);

    private void UseWorkstationBacklog(int count, int eventDataLength = 0)
    {
        var eventData = new string('x', eventDataLength);
        _source.ReadOverride = (channel, progress, limit) =>
        {
            if (channel != "Security") return new SourceBatch([]);
            var start = checked((int)(progress.RecordId ?? 0));
            return new SourceBatch(Enumerable.Range(start + 1, Math.Min(limit, count - start)).Select(id => new EventRow(
                $"<Event xmlns='{EventXml.Namespace}'><System><Provider Name='Microsoft-Windows-Security-Auditing'/>"
                + $"<EventID>4624</EventID><EventRecordID>{id}</EventRecordID><Channel>Security</Channel>"
                + "<Computer>workstation.example.test</Computer><TimeCreated SystemTime='2026-10-07T00:00:00Z'/>"
                + $"</System><EventData><Data Name='ExampleData'>{eventData}</Data></EventData></Event>", $"bookmark-{id}")).ToList());
        };
    }

    [Fact]
    public async Task WorkstationDrainsTwentyThousandEventsWithoutWaitingExceptAtTheDefaultRateLimit()
    {
        const int eventCount = 20000;
        const int packetsPerMinute = 120;
        _assignment["collection_policy"] = new JsonObject();
        _assignment["assigned_modules"]![0]!["config"] = new JsonObject();
        _protectionReader = ProtectionSnapshot.Unavailable;
        UseWorkstationBacklog(eventCount, eventDataLength: 700);
        var runtime = Runtime();
        var packetsSent = 0;
        var minuteStart = 0;
        var started = _clock.Now;
        for (var cycleNumber = 1; ; cycleNumber++)
        {
            Assert.InRange(cycleNumber, 1, 1000);
            var requestStart = _requests.Count;
            var status = await runtime.RunCycleAsync(CancellationToken.None);
            Assert.Null(status.ErrorCode);
            Assert.False(status.DeliveryFailed);
            var requests = _requests.Skip(requestStart).ToList();
            Assert.Equal("/api/v1/agent/identity", requests.First(r => r.Path != "/api/v1/agent/enroll").Path);
            packetsSent += requests.Count(r => r.Path == AgentHttpClient.PacketsPath);
            var sentThisMinute = packetsSent - minuteStart;
            Assert.InRange(sentThisMinute, 0, packetsPerMinute);
            if (runtime.ContinueImmediately)
            {
                Assert.True(sentThisMinute < packetsPerMinute);
                continue;
            }
            if (sentThisMinute < packetsPerMinute) break;
            minuteStart = packetsSent;
            _clock.Now += Backoff.Delay(runtime.IntervalSeconds, failures: 0);
        }

        var delivered = _requests.Where(r => r.Path == AgentHttpClient.PacketsPath)
            .SelectMany(r => r.Body!["payload"]!["records"]!.AsArray())
            .Select(record => record!["record_id"]!.GetValue<long>()).ToArray();
        Assert.Equal(Enumerable.Range(1, eventCount).Select(id => (long)id), delivered);
        Assert.Contains(_requests, r => r.Path == AgentHttpClient.PacketsPath
            && r.Body!["payload"]!["header"]!["channel"]!.GetValue<string>() == "System");

        // Charge the final partial minute as a full window for the policy-paced drain rate.
        var windows = _clock.Now - started + TimeSpan.FromMinutes(1);
        var perHour = delivered.Length / windows.TotalHours;
        _output.WriteLine("{0} events in {1} packets over {2} default-policy minute windows: {3:F0} events/hour",
            delivered.Length, packetsSent, windows.TotalMinutes, perHour);
        Assert.True(perHour >= 30000);
    }

    [Fact]
    public async Task WorkstationDeliveryFailureWaitsForBackoffAndRetriesTheSamePacket()
    {
        _assignment["collection_policy"] = new JsonObject { ["interval_seconds"] = 180 };
        UseWorkstationBacklog(900);
        var runtime = Runtime();
        Assert.Null((await runtime.RunCycleAsync(CancellationToken.None)).ErrorCode);
        Assert.True(runtime.ContinueImmediately);

        _receiptLost = true;
        var failure = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.True(failure.DeliveryFailed);
        Assert.False(runtime.ContinueImmediately);
        var attempt = Assert.Single(_requests, r => r.Path == AgentHttpClient.PacketsPath);

        _clock.Now += Backoff.Delay(runtime.IntervalSeconds, failures: 1, jitter: () => 0, errorCode: failure.ErrorCode);
        _receiptLost = false;
        var retried = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.False(retried.DeliveryFailed);
        Assert.Null(retried.ErrorCode);
        Assert.True(runtime.ContinueImmediately);
        var retry = _requests.Where(r => r.Path == AgentHttpClient.PacketsPath).Skip(1).First();
        Assert.Equal(CanonicalJson.Serialize(attempt.Body), CanonicalJson.Serialize(retry.Body));
    }

    [Fact]
    public async Task WorkstationResumesAfterTheRateWindowBeforeItsLongCollectionInterval()
    {
        _assignment["collection_policy"] = new JsonObject
        {
            ["interval_seconds"] = 180, ["batch_size"] = 2, ["rate_limit_per_minute"] = 2,
        };
        UseWorkstationBacklog(11);
        var runtime = Runtime();

        var first = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(first.ErrorCode);
        Assert.Equal(2, first.Captured);
        Assert.True(runtime.ContinueImmediately);
        var limited = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(limited.ErrorCode);
        Assert.Equal(2, limited.Captured);
        Assert.Equal(2, _requests.Count(r => r.Path == AgentHttpClient.PacketsPath));
        Assert.False(runtime.ContinueImmediately);

        Assert.Equal(180, runtime.IntervalSeconds);
        _clock.Now += Backoff.Delay(runtime.IntervalSeconds, failures: 0);
        Assert.Equal(Helpers.Now.AddMinutes(1), _clock.Now);
        var resumed = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(resumed.ErrorCode);
        Assert.Equal(2, resumed.Captured);
        Assert.Equal(4, _requests.Count(r => r.Path == AgentHttpClient.PacketsPath));
    }

    [Fact]
    public async Task IdleWorkstationKeepsTheCollectionIntervalWithAnEmptyObservationQueued()
    {
        var runtime = Runtime();
        var initial = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(initial.ErrorCode);
        Assert.Equal(1, initial.Pending);
        Assert.False(runtime.ContinueImmediately);
        Assert.Equal(1, _source.Reads);

        _clock.Now = _clock.Now.AddSeconds(runtime.IntervalSeconds - 1);
        var early = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(early.ErrorCode);
        Assert.False(runtime.ContinueImmediately);
        Assert.Equal(1, _source.Reads);

        _clock.Now = _clock.Now.AddSeconds(1);
        var scheduled = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(scheduled.ErrorCode);
        Assert.False(runtime.ContinueImmediately);
        Assert.Equal(2, _source.Reads);
    }

    [Fact]
    public async Task WorkstationSendsItsFinalEventPacketBeforeReturningToTheInterval()
    {
        UseWorkstationBacklog(1);
        var runtime = Runtime();
        var captured = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(captured.ErrorCode);
        Assert.Equal(1, captured.Pending);
        Assert.True(runtime.ContinueImmediately);

        var delivered = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(delivered.ErrorCode);
        Assert.Equal(0, delivered.Pending);
        Assert.False(runtime.ContinueImmediately);
        Assert.Equal(1, _source.Reads);
        var packet = Assert.Single(_requests, r => r.Path == AgentHttpClient.PacketsPath);
        Assert.Equal(1L, packet.Body!["payload"]!["records"]![0]!["record_id"]!.GetValue<long>());
    }

    [Fact]
    public async Task WorkstationDoesNotImmediatelyRetryEventsBlockedByDeferredSoftware()
    {
        _assignment["collection_policy"] = new JsonObject();
        _assignment[WorkstationSoftware.Capability] = true;
        _softwareReader = _ => Task.FromResult(new JsonArray(WorkstationSoftwareTests.Scope("machine", "complete",
            WorkstationSoftwareTests.Entry("example-key", "Example Tool"))));
        var runtime = Runtime();
        var inventory = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(inventory.ErrorCode);
        Assert.Equal(2, inventory.Pending);

        _assignment[WorkstationSoftware.Capability] = false;
        UseWorkstationBacklog(900);
        _clock.Now = _clock.Now.AddSeconds(runtime.IntervalSeconds);
        var blocked = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(blocked.ErrorCode);
        Assert.True(blocked.Pending > 1);
        Assert.False(runtime.ContinueImmediately);
        var delivered = Assert.Single(_requests, r => r.Path == AgentHttpClient.PacketsPath);
        Assert.Empty(delivered.Body!["payload"]!["records"]!.AsArray());
    }

    [Theory]
    [InlineData(32, 700, false)]
    [InlineData(1, 18000, true)]
    public async Task WorkstationYieldsTheFreedSpoolToInventoryAfterSpoolPressure(int batchSize, int eventDataLength, bool inventoryHitsLimit)
    {
        _assignment["collection_policy"] = new JsonObject { ["batch_size"] = batchSize, ["spool_max_bytes"] = 65536 };
        _assignment[WorkstationHardware.Capability] = true;
        var hardware = new TaskCompletionSource<JsonObject?>(TaskCreationOptions.RunContinuationsAsynchronously);
        _hardwareReader = _ => hardware.Task;
        UseWorkstationBacklog(900, eventDataLength);
        var runtime = Runtime();

        var full = await runtime.RunCycleAsync(CancellationToken.None);
        if (inventoryHitsLimit)
        {
            Assert.Null(full.ErrorCode);
            Assert.True(runtime.ContinueImmediately);
        }
        var field = new string('x', 128);
        hardware.SetResult(WorkstationHardware.Build(new JsonObject
        {
            ["memory_module"] = new JsonArray(Enumerable.Range(0, 64).Select(index => (JsonNode?)new JsonObject
            {
                ["id"] = $"memory-module-{index}", ["slot"] = field, ["manufacturer"] = field, ["serial"] = field,
            }).ToArray()),
        }));
        if (inventoryHitsLimit) full = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Equal("agent_spool_size_limit", full.ErrorCode);
        Assert.Equal(1, full.Pending);
        Assert.False(runtime.ContinueImmediately);
        Assert.Equal(inventoryHitsLimit ? 60 : 1, runtime.IntervalSeconds);

        _clock.Now += Backoff.Delay(runtime.IntervalSeconds, failures: 0);
        var inventory = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(inventory.ErrorCode);
        Assert.Equal(1, inventory.Captured);
        Assert.Null((await runtime.RunCycleAsync(CancellationToken.None)).ErrorCode);
        Assert.Contains(_requests, r => r.Path == AgentHttpClient.PacketsPath
            && r.Body!["payload"]!["header"]!["channel"]!.GetValue<string>() == WorkstationHardware.Channel);
    }

    [Fact]
    public async Task WorkstationReadErrorWaitsForTheIntervalWhileAnotherChannelHasBacklog()
    {
        _assignment["collection_policy"] = new JsonObject { ["interval_seconds"] = 180 };
        _assignment["assigned_modules"]![0]!["config"] = new JsonObject();
        _protectionReader = ProtectionSnapshot.Unavailable;
        UseWorkstationBacklog(900);
        var read = _source.ReadOverride!;
        _source.ReadOverride = (channel, progress, limit) => channel == "System" ? throw new EventLogReadException() : read(channel, progress, limit);
        var runtime = Runtime();

        Assert.Null((await runtime.RunCycleAsync(CancellationToken.None)).ErrorCode);
        Assert.True(runtime.ContinueImmediately);
        var gap = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(gap.ErrorCode);
        Assert.Equal(1, gap.Captured);
        Assert.False(runtime.ContinueImmediately);

        _clock.Now = _clock.Now.AddSeconds(1);
        var early = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(early.ErrorCode);
        Assert.Equal(0, early.Captured);
        Assert.Contains(_requests, r => r.Path == AgentHttpClient.PacketsPath
            && r.Body!["payload"]!["context"]!["workstations"]!["read_error"]?.GetValue<string>() == "agent_workstations_read_failed");
    }

    [Fact]
    public async Task HardwareCollectionStartsWithTheWorkstationPolicyAndSendsOnlyChangedContentDaily()
    {
        int reads = 0;
        string model = "Example PC";
        _hardwareReader = _ =>
        {
            reads++;
            return Task.FromResult(WorkstationHardware.Build(new JsonObject { ["computer"] = new JsonArray(new JsonObject { ["model"] = model }) }));
        };
        async Task Cycle(DateTimeOffset now)
        {
            _clock.Now = now;
            Assert.Null((await Runtime().RunCycleAsync(CancellationToken.None)).ErrorCode);
        }
        IEnumerable<SignedPacket> Sent() => _requests.Where(request => request.Path.EndsWith("/packets", StringComparison.Ordinal))
            .Select(request => SignedPacket.FromJson(request.Body)).Where(packet => WorkstationHardware.IsPacket(packet.Envelope, packet.Payload));

        await Cycle(Helpers.Now);
        Assert.Equal(0, reads);
        _assignment[WorkstationHardware.Capability] = true;
        var start = Helpers.Now.AddMinutes(2);
        await Cycle(start);
        Assert.Equal(1, reads);
        await Cycle(start.AddMinutes(2));
        Assert.Single(Sent());
        await Cycle(start.AddHours(23));
        Assert.Equal(1, reads);
        await Cycle(start.AddDays(1));
        Assert.Equal(2, reads);
        Assert.Single(Sent());
        model = "Replacement PC";
        await Cycle(start.AddDays(2));
        await Cycle(start.AddDays(2).AddMinutes(2));
        Assert.Equal(3, reads);
        Assert.Equal(new[] { "Example PC", "Replacement PC" }, Sent().Select(packet => packet.Payload["records"]![0]!["payload"]!["computer"]![0]!["model"]!.ToString()));
    }

    [Fact]
    public async Task SoftwareReadsHourlyAndSendsChangesOrTheFourHourRefreshOnlyWithPolicy()
    {
        int reads = 0;
        string name = "Example Tool";
        _softwareReader = _ =>
        {
            reads++;
            return Task.FromResult(new JsonArray(WorkstationSoftwareTests.Scope("machine", "complete",
                WorkstationSoftwareTests.Entry("example-key", name))));
        };
        async Task Cycle(DateTimeOffset now)
        {
            _clock.Now = now;
            Assert.Null((await Runtime().RunCycleAsync(CancellationToken.None)).ErrorCode);
        }
        IEnumerable<SignedPacket> Sent() => _requests.Where(request => request.Path.EndsWith("/packets", StringComparison.Ordinal))
            .Select(request => SignedPacket.FromJson(request.Body)).Where(packet => WorkstationSoftware.IsPacket(packet.Envelope, packet.Payload));

        _assignment["assigned_modules"] = new JsonArray();
        _assignment[WorkstationSoftware.Capability] = true;
        await Cycle(Helpers.Now);
        Assert.Equal(0, reads);
        Assert.Empty(Sent());
        _assignment = Assignment();
        var start = Helpers.Now.AddMinutes(2);
        await Cycle(start);
        Assert.Equal(0, reads);
        _assignment[WorkstationSoftware.Capability] = true;
        await Cycle(start);
        var sentAt = start.AddMinutes(2);
        await Cycle(sentAt);
        Assert.Single(Sent());
        await Cycle(start.AddMinutes(59));
        Assert.Equal(1, reads);
        for (var hour = 1; hour <= 4; hour++) await Cycle(start.AddHours(hour));
        Assert.Equal(5, reads);
        Assert.Single(Sent());
        await Cycle(sentAt.AddHours(4));
        await Cycle(sentAt.AddHours(4).AddMinutes(1));
        Assert.Equal(2, Sent().Count());
        name = "Replacement Tool";
        await Cycle(sentAt.AddHours(5));
        _assignment["assigned_modules"] = new JsonArray();
        await Cycle(sentAt.AddHours(5).AddMinutes(1));
        Assert.Equal(2, Sent().Count());
        _assignment = Assignment();
        _assignment[WorkstationSoftware.Capability] = true;
        await Cycle(sentAt.AddHours(5).AddMinutes(2));
        var packets = Sent().ToArray();
        Assert.Equal(3, packets.Length);
        Assert.Equal("Replacement Tool", packets[^1].Payload["records"]![0]!["payload"]!["scopes"]![0]!["entries"]![0]!["name"]!.ToString());
    }

    [Theory]
    [InlineData("broken-key")]
    [InlineData("different-host")]
    [InlineData("rejected-certificate")]
    public async Task FreshBootstrapReenrollsAnUnusableIdentityAndRetainsItsQueue(string failure)
    {
        var store = AgentRuntime.CreateIdentityStore(_options);
        var original = store.Prepare();
        using var previous = store.Accept(_ca.Issue(store), Helpers.Now);
        string packetPath;
        byte[] packetBytes;
        using (var queue = new FilePacketQueue(Path.Combine(_options.StateDir, "queue"), new PhysicalDurableFiles(),
                   _options.SpoolMaxBytes, _options.SpoolMaxAgeSeconds))
        {
            var packet = queue.Capture(previous.Signer, previous.AgentId, Helpers.Sample("", "42"), Helpers.Now);
            packetPath = packet.Envelope.PacketId + ".packet";
            packetBytes = File.ReadAllBytes(Path.Combine(_options.StateDir, "queue", packetPath));
        }
        if (failure == "broken-key")
            File.WriteAllText(Path.Combine(_options.StateDir, "identity-key.json"), "broken");
        else if (failure == "different-host")
            _options.HostId = Guid.NewGuid().ToString("D");
        else
            _identityRejection = previous.Certificate.Thumbprint;
        var oldFiles = new[] { "host.json", "identity-key.json", "identity.json" }
            .ToDictionary(name => name, name => File.ReadAllBytes(Path.Combine(_options.StateDir, name)));
        _assignment = Assignment("paused");

        Assert.Null((await Runtime().RunCycleAsync(CancellationToken.None)).ErrorCode);

        var enrollment = Assert.Single(_requests, r => r.Path == "/api/v1/agent/enroll");
        Assert.Equal(new string('t', 43), enrollment.Body!["token"]!.GetValue<string>());
        Assert.Contains(_requests, r => r.Path == "/api/v1/agent/policy-report");
        Assert.False(File.Exists(_options.TokenFile));
        using var current = store.Load();
        Assert.NotNull(current);
        Assert.NotEqual(previous.Certificate.Thumbprint, current.Certificate.Thumbprint);
        Assert.NotEqual(original, store.Prepare(_options.HostId));
        var archive = Assert.Single(Directory.EnumerateDirectories(_directory, "previous-*"));
        foreach (var (name, bytes) in oldFiles)
            Assert.Equal(bytes, File.ReadAllBytes(Path.Combine(archive, name)));
        Assert.Equal(packetBytes, File.ReadAllBytes(Path.Combine(archive, "queue", packetPath)));
        Assert.Empty(Directory.EnumerateFiles(Path.Combine(_options.StateDir, "queue"), "*.packet"));
    }

    [Fact]
    public async Task FreshBootstrapKeepsTheIdentityWhenTheSameServerAcceptsIt()
    {
        var store = AgentRuntime.CreateIdentityStore(_options);
        var original = store.Prepare();
        using var previous = store.Accept(_ca.Issue(store), Helpers.Now);
        _assignment = Assignment("paused");

        Assert.Null((await Runtime().RunCycleAsync(CancellationToken.None)).ErrorCode);

        Assert.Equal("/api/v1/agent/identity", _requests.First().Path);
        Assert.Contains(_requests, r => r.Path == "/api/v1/agent/policy-report");
        Assert.DoesNotContain(_requests, r => r.Path == "/api/v1/agent/enroll");
        Assert.False(File.Exists(_options.TokenFile));
        using var current = store.Load();
        Assert.NotNull(current);
        Assert.Equal(previous.Certificate.Thumbprint, current.Certificate.Thumbprint);
        Assert.Equal(original, store.Prepare());
        Assert.Empty(Directory.EnumerateDirectories(_directory, "previous-*"));
    }

    [Fact]
    public async Task CheckInTimeoutKeepsBothTheExistingIdentityAndTheFreshBootstrapForRetry()
    {
        var store = AgentRuntime.CreateIdentityStore(_options);
        var original = store.Prepare();
        using var previous = store.Accept(_ca.Issue(store), Helpers.Now);
        _timeoutPath = "/api/v1/agent/identity";

        Assert.Equal("agent_http_timeout", (await Runtime().RunCycleAsync(CancellationToken.None)).ErrorCode);

        Assert.DoesNotContain(_requests, r => r.Path == "/api/v1/agent/enroll");
        Assert.True(File.Exists(_options.TokenFile));
        Assert.Equal(original, store.Prepare());
        Assert.Empty(Directory.EnumerateDirectories(_directory, "previous-*"));
    }

    [WindowsFact]
    public async Task ReenrollmentResumesAnInterruptedIdentityArchiveAfterRestart()
    {
        var store = AgentRuntime.CreateIdentityStore(_options);
        store.Prepare();
        var keyPath = Path.Combine(_options.StateDir, "identity-key.json");
        var hostPath = Path.Combine(_options.StateDir, "host.json");
        var oldHost = File.ReadAllBytes(hostPath);
        File.WriteAllText(keyPath, "broken");
        _assignment = Assignment("paused");

        using (var locked = File.Open(hostPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            Assert.True((await Runtime().RunCycleAsync(CancellationToken.None)).DeliveryFailed);
            Assert.Single(_requests, r => r.Path == "/api/v1/agent/enroll");
            Assert.True(File.Exists(_options.TokenFile));
        }
        _runtime!.Dispose();
        _runtime = null;

        Assert.Null((await Runtime().RunCycleAsync(CancellationToken.None)).ErrorCode);
        var archive = Assert.Single(Directory.EnumerateDirectories(_directory, "previous-*"));
        Assert.Equal(oldHost, File.ReadAllBytes(Path.Combine(archive, "host.json")));
        Assert.Equal("broken", File.ReadAllText(Path.Combine(archive, "identity-key.json")));
        Assert.Single(_requests, r => r.Path == "/api/v1/agent/enroll");
    }

    private (AgentIdentity Identity, Dictionary<string, byte[]> Files, string PacketName, byte[] PacketBytes) SeedExistingAgent()
    {
        var store = AgentRuntime.CreateIdentityStore(_options);
        store.Prepare();
        var identity = store.Accept(_ca.Issue(store), Helpers.Now);
        string packetName;
        byte[] packetBytes;
        using (var queue = new FilePacketQueue(Path.Combine(_options.StateDir, "queue"), new PhysicalDurableFiles(),
                   _options.SpoolMaxBytes, _options.SpoolMaxAgeSeconds))
        {
            var packet = queue.Capture(identity.Signer, identity.AgentId, Helpers.Sample("", "42"), Helpers.Now);
            packetName = packet.Envelope.PacketId + ".packet";
            packetBytes = File.ReadAllBytes(Path.Combine(_options.StateDir, "queue", packetName));
        }
        var files = new[] { "host.json", "identity-key.json", "identity.json" }
            .ToDictionary(name => name, name => File.ReadAllBytes(Path.Combine(_options.StateDir, name)));
        return (identity, files, packetName, packetBytes);
    }

    private static byte[] PublicKeyFromEnrollment(JsonNode body)
    {
        var csrPem = body.AsObject()
            .Select(pair => pair.Value?.GetValueKind() == System.Text.Json.JsonValueKind.String ? pair.Value.GetValue<string>() : null)
            .Single(value => value is not null && value.Contains("-----BEGIN CERTIFICATE REQUEST-----", StringComparison.Ordinal))!;
        return CertificateRequest.LoadSigningRequestPem(csrPem, HashAlgorithmName.SHA256).PublicKey.ExportSubjectPublicKeyInfo();
    }

    [Fact]
    public async Task ReinstallOverAnAgentOfAnotherServerRegistersAgain()
    {
        var (previous, oldFiles, packetName, packetBytes) = SeedExistingAgent();
        using var _ = previous;
        var store = AgentRuntime.CreateIdentityStore(_options);
        var original = store.Prepare();
        _closedConnectionThumbprint = previous.Certificate.Thumbprint;
        _assignment = Assignment("paused");

        var runtime = Runtime();
        var status = await runtime.RunCycleAsync(CancellationToken.None);

        Assert.Null(status.ErrorCode);
        Assert.Single(_requests, r => r.Path == "/api/v1/agent/enroll");
        Assert.False(File.Exists(_options.TokenFile));
        Assert.Empty(Directory.EnumerateDirectories(_directory, "reenroll-*"));
        using var current = store.Load();
        Assert.NotNull(current);
        Assert.NotEqual(previous.Certificate.Thumbprint, current.Certificate.Thumbprint);
        Assert.NotEqual(original, store.Prepare());
        var archive = Assert.Single(Directory.EnumerateDirectories(_directory, "previous-*"));
        Assert.Equal(Path.GetFileName(archive), runtime.ReplacedRegistration);
        Assert.Equal(1, runtime.ReplacedRegistrationPackets);
        foreach (var (name, bytes) in oldFiles)
            Assert.Equal(bytes, File.ReadAllBytes(Path.Combine(archive, name)));
        Assert.Equal(packetBytes, File.ReadAllBytes(Path.Combine(archive, "queue", packetName)));
    }

    [Fact]
    public async Task ABrokenConnectionNeverReplacesTheIdentity()
    {
        var (previous, oldFiles, packetName, packetBytes) = SeedExistingAgent();
        using var _ = previous;
        _connectionBroken = true;

        var status = await Runtime().RunCycleAsync(CancellationToken.None);

        Assert.Equal("agent_transport_failed", status.ErrorCode);
        Assert.DoesNotContain(_requests, r => r.Path == "/api/v1/agent/enroll");
        Assert.True(File.Exists(_options.TokenFile));
        Assert.Empty(Directory.EnumerateDirectories(_directory, "previous-*"));
        Assert.Empty(Directory.EnumerateDirectories(_directory, "reenroll-*"));
        foreach (var (name, bytes) in oldFiles)
            Assert.Equal(bytes, File.ReadAllBytes(Path.Combine(_options.StateDir, name)));
        Assert.Equal(packetBytes, File.ReadAllBytes(Path.Combine(_options.StateDir, "queue", packetName)));
    }

    [Fact]
    public async Task ATemporaryFailureOnTheSameServerKeepsTheRegistration()
    {
        var (previous, _, _, _) = SeedExistingAgent();
        using var _ = previous;
        var store = AgentRuntime.CreateIdentityStore(_options);
        _closedConnectionThumbprint = previous.Certificate.Thumbprint;
        _closedConnectionFailures = 1;

        var status = await Runtime().RunCycleAsync(CancellationToken.None);

        Assert.Null(status.ErrorCode);
        Assert.True(status.CollectionActive);
        Assert.Equal(1, status.Captured);
        Assert.DoesNotContain(_requests, r => r.Path == "/api/v1/agent/enroll");
        Assert.False(File.Exists(_options.TokenFile));
        Assert.Empty(Directory.EnumerateDirectories(_directory, "previous-*"));
        Assert.Empty(Directory.EnumerateDirectories(_directory, "reenroll-*"));
        using var current = store.Load();
        Assert.NotNull(current);
        Assert.Equal(previous.Certificate.Thumbprint, current.Certificate.Thumbprint);
    }

    [Theory]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    [InlineData(HttpStatusCode.Unauthorized)]
    public async Task AFailedRegistrationLeavesTheOldAgentUntouched(HttpStatusCode enrollStatus)
    {
        var (previous, oldFiles, packetName, packetBytes) = SeedExistingAgent();
        using var _ = previous;
        var store = AgentRuntime.CreateIdentityStore(_options);
        _identityRejection = previous.Certificate.Thumbprint;
        _enrollStatus = enrollStatus;
        _assignment = Assignment("paused");

        var failed = await Runtime().RunCycleAsync(CancellationToken.None);

        Assert.True(failed.DeliveryFailed);
        Assert.NotNull(failed.ErrorCode);
        Assert.True(File.Exists(_options.TokenFile));
        Assert.Empty(Directory.EnumerateDirectories(_directory, "previous-*"));
        foreach (var (name, bytes) in oldFiles)
            Assert.Equal(bytes, File.ReadAllBytes(Path.Combine(_options.StateDir, name)));
        Assert.Equal(packetBytes, File.ReadAllBytes(Path.Combine(_options.StateDir, "queue", packetName)));

        _enrollStatus = null;
        var recovered = await Runtime().RunCycleAsync(CancellationToken.None);

        Assert.Null(recovered.ErrorCode);
        Assert.False(File.Exists(_options.TokenFile));
        Assert.Empty(Directory.EnumerateDirectories(_directory, "reenroll-*"));
        var enrollments = _requests.Where(r => r.Path == "/api/v1/agent/enroll").ToArray();
        Assert.Equal(2, enrollments.Length);
        Assert.Equal(PublicKeyFromEnrollment(enrollments[0].Body!), PublicKeyFromEnrollment(enrollments[1].Body!));
        using var current = store.Load();
        Assert.NotNull(current);
        Assert.NotEqual(previous.Certificate.Thumbprint, current.Certificate.Thumbprint);
        var archive = Assert.Single(Directory.EnumerateDirectories(_directory, "previous-*"));
        foreach (var (name, bytes) in oldFiles)
            Assert.Equal(bytes, File.ReadAllBytes(Path.Combine(archive, name)));
        Assert.Equal(packetBytes, File.ReadAllBytes(Path.Combine(archive, "queue", packetName)));
    }

    [Theory]
    [InlineData("after-certificate")]
    [InlineData("after-archive")]
    [InlineData("after-marker")]
    [InlineData("after-key")]
    [InlineData("after-host")]
    public async Task AnInterruptedReplacementFinishesAfterRestart(string stopPoint)
    {
        var (previous, oldFiles, packetName, packetBytes) = SeedExistingAgent();
        using var _ = previous;
        var reenrollDir = AgentRuntime.ReenrollmentDirectory(_options);
        var reenrollStore = AgentRuntime.CreateReenrollmentStore(_options);
        reenrollStore.Prepare();
        using var replacement = reenrollStore.Accept(_ca.Issue(reenrollStore), Helpers.Now);
        var expectedThumbprint = replacement.Certificate.Thumbprint;
        _assignment = Assignment("paused");

        if (stopPoint != "after-certificate")
        {
            var archive = Path.Combine(_directory, "previous-20261007T0000000000000Z-seed");
            Directory.CreateDirectory(archive);
            Directory.Move(Path.Combine(_options.StateDir, "queue"), Path.Combine(archive, "queue"));
            AgentRuntime.CreateIdentityStore(_options).ArchiveIdentity(archive);
        }
        if (stopPoint is "after-marker" or "after-key" or "after-host")
            File.WriteAllText(Path.Combine(reenrollDir, "archived"), "1");
        if (stopPoint is "after-key" or "after-host")
            File.Move(Path.Combine(reenrollDir, "identity-key.json"), Path.Combine(_options.StateDir, "identity-key.json"));
        if (stopPoint == "after-host")
            File.Move(Path.Combine(reenrollDir, "host.json"), Path.Combine(_options.StateDir, "host.json"));

        var status = await Runtime().RunCycleAsync(CancellationToken.None);

        Assert.Null(status.ErrorCode);
        Assert.DoesNotContain(_requests, r => r.Path == "/api/v1/agent/enroll");
        Assert.False(File.Exists(_options.TokenFile));
        Assert.Empty(Directory.EnumerateDirectories(_directory, "reenroll-*"));
        using var current = AgentRuntime.CreateIdentityStore(_options).Load();
        Assert.NotNull(current);
        Assert.Equal(expectedThumbprint, current.Certificate.Thumbprint);
        var archived = Assert.Single(Directory.EnumerateDirectories(_directory, "previous-*"));
        foreach (var (name, bytes) in oldFiles)
            Assert.Equal(bytes, File.ReadAllBytes(Path.Combine(archived, name)));
        Assert.Equal(packetBytes, File.ReadAllBytes(Path.Combine(archived, "queue", packetName)));
    }

    [Fact]
    public async Task AServerThatGoesDownDuringTheCheckKeepsTheRegistration()
    {
        var (previous, oldFiles, packetName, packetBytes) = SeedExistingAgent();
        using var _ = previous;
        _closedConnectionThumbprint = previous.Certificate.Thumbprint;
        _anonymousIdentityResponses = 1;

        var status = await Runtime().RunCycleAsync(CancellationToken.None);

        Assert.Equal("agent_transport_failed", status.ErrorCode);
        Assert.DoesNotContain(_requests, r => r.Path == "/api/v1/agent/enroll");
        Assert.True(File.Exists(_options.TokenFile));
        Assert.Empty(Directory.EnumerateDirectories(_directory, "previous-*"));
        Assert.Empty(Directory.EnumerateDirectories(_directory, "reenroll-*"));
        foreach (var (name, bytes) in oldFiles)
            Assert.Equal(bytes, File.ReadAllBytes(Path.Combine(_options.StateDir, name)));
        Assert.Equal(packetBytes, File.ReadAllBytes(Path.Combine(_options.StateDir, "queue", packetName)));
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("broken")]
    public async Task AnUnusableReplacementNeverDestroysTheWorkingIdentity(string keyState)
    {
        var (previous, _, _, _) = SeedExistingAgent();
        using var _ = previous;
        var reenrollDir = AgentRuntime.ReenrollmentDirectory(_options);
        var reenrollStore = AgentRuntime.CreateReenrollmentStore(_options);
        reenrollStore.Prepare();
        using (reenrollStore.Accept(_ca.Issue(reenrollStore), Helpers.Now)) { }
        var keyPath = Path.Combine(reenrollDir, "identity-key.json");
        if (keyState == "missing")
            File.Delete(keyPath);
        else
            File.WriteAllText(keyPath, "broken");
        _assignment = Assignment("paused");

        var status = await Runtime().RunCycleAsync(CancellationToken.None);

        Assert.Null(status.ErrorCode);
        Assert.DoesNotContain(_requests, r => r.Path == "/api/v1/agent/enroll");
        Assert.Empty(Directory.EnumerateDirectories(_directory, "previous-*"));
        Assert.Empty(Directory.EnumerateDirectories(_directory, "reenroll-*"));
        using var current = AgentRuntime.CreateIdentityStore(_options).Load();
        Assert.NotNull(current);
        Assert.Equal(previous.Certificate.Thumbprint, current.Certificate.Thumbprint);
    }

    [Fact]
    public async Task WindowsAuditReadbackErrorStaysLocalAndClearsAfterRecovery()
    {
        const string error = "Windows audit read-back failed for extensionIds.";
        _audit.ReadbackError = error;
        await Runtime().RunCycleAsync(CancellationToken.None);
        string? ReadError() => JsonNode.Parse(File.ReadAllText(Path.Combine(_options.StateDir, "status.json")))!
            ["windows_audit_readback_error"]?.GetValue<string>();
        Assert.Equal(error, ReadError());
        var report = Assert.Single(_requests, r => r.Path == "/api/v1/agent/windows-audit-report");
        Assert.DoesNotContain(error, report.Body!.ToJsonString());
        _audit.ReadbackError = null;
        await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.Null(ReadError());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DcAuditResultReachesConsoleBeforeEventDeliveryTimeout(bool supportsDcAudit)
    {
        await Runtime().RunCycleAsync(CancellationToken.None);
        _assignment["policy_revision"] = 2;
        _assignment["assigned_modules"] = new JsonArray(new JsonObject { ["module_id"] = AdDcModule.ModuleId, ["enabled"] = true,
            ["config"] = new JsonObject { ["source_name"] = "dc.example.test", ["connect_address"] = "localhost" } });
        _assignment["collection_policy"]!["manage_windows_audit"] = true;
        if (supportsDcAudit) _assignment["dc_audit_report_v1"] = true;
        _timeoutPath = "/api/v1/agent/packets";
        _requests.Clear();
        await Runtime().RunCycleAsync(CancellationToken.None);
        var audit = _requests.FindIndex(r => r.Path == "/api/v1/agent/windows-audit-report");
        var delivery = _requests.FindIndex(r => r.Path == _timeoutPath);
        Assert.True(audit >= 0 && delivery > audit);
        var sent = _requests[audit].Item2!["windows_audit"]!.AsObject();
        Assert.Equal(supportsDcAudit, sent.ContainsKey("dc_audit_support"));
        Assert.Equal(supportsDcAudit, sent.ContainsKey("dc_settings"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CatalogDelayAndRejectionDoNotBlockSignedAdCaptureAndDelivery(bool nativeUnavailable)
    {
        using var test = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var first = new TaskCompletionSource<JsonNode>(TaskCreationOptions.RunContinuationsAsynchronously);
        var second = new TaskCompletionSource<JsonNode>(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var attempts = 0;
        var reads = 0;
        _catalogReader = _ =>
        {
            Interlocked.Increment(ref reads);
            return nativeUnavailable
                ? new(LocalSmbCatalogState.Unavailable, [], 5)
                : new(LocalSmbCatalogState.Ready, [new("Pilot$", @"C:\Pilot")]);
        };
        _catalogReport = async (body, cancellationToken) =>
        {
            if (Interlocked.Increment(ref attempts) == 1)
            {
                first.SetResult(body);
                await release.Task.WaitAsync(cancellationToken);
                return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            }
            second.SetResult(body);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""{"status":"accepted"}""") };
        };

        ConfigureSingleRecordAdCapture();
        var offer = new JsonObject
        {
            ["request_id"] = Guid.NewGuid().ToString("D"),
            ["expires_at"] = Iso8601.Format(_clock.Now.AddMinutes(5))
        };
        _assignment["file_audit_catalog_request"] = offer;
        _assignment[FileAuditReadError.Capability] = true;

        Task<CycleStatus> Cycle() => Runtime().RunCycleAsync(test.Token).WaitAsync(test.Token);
        var initial = await Cycle();
        Assert.Equal(1, initial.Captured);
        var firstBody = await first.Task.WaitAsync(test.Token);
        Assert.True(_catalogAdvertised);
        Assert.Equal(offer["request_id"]?.ToString(), firstBody["request_id"]?.ToString());
        Assert.Equal(nativeUnavailable ? "unavailable" : "ready", firstBody["status"]?.ToString());
        Assert.Equal(nativeUnavailable ? 0 : 1, firstBody["shares"]!.AsArray().Count);
        Assert.Equal(nativeUnavailable ? (uint?)5 : null, firstBody["native_status"]?.GetValue<uint>());

        _clock.Now = _clock.Now.AddSeconds(120);
        var delayed = await Cycle();
        Assert.False(release.Task.IsCompleted);
        Assert.Equal(1, delayed.Captured);
        Assert.True(delayed.CollectionActive);
        Assert.False(delayed.DeliveryFailed);
        Assert.Null(delayed.ErrorCode);
        Assert.Equal(2, _requests.Count(x => x.Path == "/api/v1/agent/policy-report"));
        var sent = Assert.Single(_requests, x => x.Path == AgentHttpClient.PacketsPath);
        Assert.Equal(1L, sent.Body!["payload"]!["records"]![0]!["record_id"]!.GetValue<long>());

        release.SetResult(true);
        CycleStatus rejected;
        do
        {
            rejected = await Cycle();
            if (rejected.FileAuditCatalog?.HttpStatus != 503)
                await Task.Delay(10, test.Token);
        } while (rejected.FileAuditCatalog?.HttpStatus != 503);
        Assert.False(rejected.DeliveryFailed);
        Assert.Null(rejected.ErrorCode);
        var diagnostic = Assert.IsType<FileAuditCatalogDiagnostic>(rejected.FileAuditCatalog);
        Assert.Equal("agent_server_rejected_503", diagnostic.ReportError);
        Assert.Equal(nativeUnavailable ? "file_audit_catalog_enumeration_failed" : null, diagnostic.EnumerationError);
        Assert.Equal(nativeUnavailable ? (uint?)5 : null, diagnostic.NativeStatus);
        Assert.Equal(0, rejected.Pending);

        using var identity = AgentRuntime.CreateIdentityStore(_options).Load()!;
        using var key = identity.Certificate.GetECDsaPublicKey()!;
        var delivered = _requests.Where(x => x.Path == AgentHttpClient.PacketsPath).Select(x => x.Body!).ToArray();
        Assert.Equal(new long[] { 1, 2 }, delivered.Select(packet => packet["payload"]!["records"]![0]!["record_id"]!.GetValue<long>()));
        var previous = PacketVerifier.Verify(delivered[0], key);
        var next = PacketVerifier.Verify(delivered[1], key);
        Assert.Equal(AdDcModule.ModuleId, next.ModuleId);
        Assert.Equal(previous.CursorAfter, next.CursorBefore);

        _clock.Now = _clock.Now.AddSeconds(120);
        Assert.Null((await Cycle()).ErrorCode);
        var retried = await second.Task.WaitAsync(test.Token);
        Assert.Equal(CanonicalJson.Serialize(firstBody), CanonicalJson.Serialize(retried));
        Assert.Equal(1, Volatile.Read(ref reads));
    }

    [Fact]
    public async Task ReplacementCheckInUsesRetainedHostAndCursorWithOwnCertificateAndSequence()
    {
        var scenario = Vectors.Load("workstations-scenarios.json").AsArray().First(x => x!["steps"]!.AsArray().Count >= 2)!;
        var host = scenario["host_id"]!.GetValue<string>();
        var cursor = scenario["steps"]![0]!["cursor_after"]!.DeepClone();
        _assignment["runtime_handoff"] = new JsonObject { ["source_host_id"] = host,
            ["cursors"] = new JsonObject { [WorkstationsModule.ModuleId] = new JsonObject {
                ["generation"] = host, ["cursor_after"] = cursor.DeepClone() } } };
        _assignment["assigned_modules"]![0]!["config"] = scenario["config"]!.DeepClone();
        var status = await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.Null(status.ErrorCode);
        Assert.True(status.Captured > 0);
        _assignment["collection_policy"]!["state"] = "drain";
        await Runtime().RunCycleAsync(CancellationToken.None);
        var packet = SignedPacket.FromJson(_requests.First(r => r.Path.EndsWith("/packets", StringComparison.Ordinal)).Body);
        Assert.Equal(Helpers.AgentId, packet.Envelope.AgentId);
        Assert.Equal(host, packet.Envelope.SourceInstanceId);
        Assert.Equal(host, packet.Envelope.Generation);
        Assert.Equal(1, packet.Envelope.Sequence);
        Assert.Equal(CanonicalJson.Serialize(cursor), CanonicalJson.Serialize(packet.Envelope.CursorBefore.ToJson()));
        Assert.Contains(_requests, r => r.Path.EndsWith("/policy-report", StringComparison.Ordinal)
            && r.Body!["runtime_handoff_supported"]!.GetValue<bool>());
    }

    [Fact]
    public async Task DefenderSnapshotUsesExistingSignedQueueAndStopsWhenPaused()
    {
        var reads = 0;
        _protectionReader = () =>
        {
            reads++;
            return ProtectionSnapshot.FromDefenderOutput(0,
                "{\"antivirus_enabled\":true,\"real_time_protection_enabled\":false,\"behavior_monitor_enabled\":true,"
                + "\"ioav_protection_enabled\":null,\"nis_enabled\":true,\"tamper_protected\":false}");
        };
        var config = _assignment["assigned_modules"]![0]!["config"]!;
        config["families"]!["logons"] = false;
        config["families"]!["protection"] = true;
        _assignment["collection_policy"]!["rate_limit_per_minute"] = 100;
        for (var i = 0; i < 3; i++)
        {
            var status = await Runtime().RunCycleAsync(CancellationToken.None);
            Assert.Null(status.ErrorCode);
            Assert.Equal(1, status.Captured);
            _clock.Now = _clock.Now.AddSeconds(120);
        }
        _assignment["collection_policy"]!["state"] = "drain";
        var drained = await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.Equal(0, drained.Captured);
        Assert.Equal(0, drained.Pending);
        var sent = Assert.Single(_requests, r => r.Path.EndsWith("/packets", StringComparison.Ordinal)
            && r.Body?["payload"]?["header"]?["channel"]?.GetValue<string>() == WorkstationPolicy.Channels[2]);
        var packet = SignedPacket.FromJson(sent.Body);
        Assert.Equal(WorkstationsModule.ModuleId, packet.Envelope.ModuleId);
        Assert.Equal(WorkstationPolicy.Channels[2], packet.Payload["header"]!["channel"]!.GetValue<string>());
        var snapshot = packet.Payload["context"]!["workstations"]!["protection_state"]!;
        Assert.Equal("available", snapshot["state"]!.GetValue<string>());
        Assert.False(snapshot["components"]!["real_time_protection_enabled"]!.GetValue<bool>());
        Assert.Null(snapshot["components"]!["ioav_protection_enabled"]);
        Assert.Equal(1, reads);
        _assignment["collection_policy"]!["state"] = "paused";
        var paused = await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.False(paused.CollectionActive);
        Assert.Equal(0, paused.Captured);
        Assert.Equal(1, reads);
    }

    private sealed class AccountingSource(IRadiusTailSource inner) : IRadiusTailSource
    {
        public int Reads { get; private set; }
        public RadiusTailBatch Read(string directory, RadiusCursor cursor, int maximumRecords, bool allowExactBoundaryRecovery)
        { Reads++; return inner.Read(directory, cursor, maximumRecords, allowExactBoundaryRecovery); }
    }

    [Fact]
    public async Task NpsAndAccountingUseExistingDeliveryAndKeepEvidenceThroughLostReceiptRestartPauseDrain()
    {
        var npsStep = NpsTests.Scenario("nps-continuity-restart")["steps"]![0]!.AsObject();
        var radiusStep = NpsTests.Scenario("radius-blank-progress")["steps"]![0]!.AsObject();
        var events = new NpsTests.Events(npsStep) { OnRead = () => _clock.Now = _clock.Now.AddSeconds(1) }; _npsSource = events;
        var accounting = new AccountingSource(new RadiusTailSource(new RadiusMemoryFiles(radiusStep["files"]!.AsArray()))); _radiusSource = accounting;
        _assignment["assigned_modules"] = new JsonArray(new JsonObject { ["module_id"] = NpsPolicy.Nps, ["enabled"] = true, ["config"] = npsStep["config"]!.DeepClone() },
            new JsonObject { ["module_id"] = NpsPolicy.Accounting, ["enabled"] = true, ["config"] = radiusStep["config"]!.DeepClone() });
        _assignment["collection_policy"]!["rate_limit_per_minute"] = 100;
        var first = await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.Null(first.ErrorCode); Assert.True(first.CollectionActive); Assert.Equal(4, first.Captured); Assert.Equal(4, first.Pending); Assert.Equal(0, _source.Reads);
        _receiptLost = true; _assignment["collection_policy"]!["state"] = "drain"; _requests.Clear();
        var lost = await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.Equal(4, lost.Pending); Assert.Equal(0, lost.Captured); Assert.True(lost.DeliveryFailed);
        var sent = _requests.Where(r => r.Path.EndsWith("/packets", StringComparison.Ordinal)).Select(r => CanonicalJson.Serialize(r.Body)).ToArray();
        Assert.Equal(2, sent.Length); // Failed head of each module blocks its own followers.
        var eventReads = events.Reads; var accountingReads = accounting.Reads;
        _runtime!.Dispose(); _runtime = null; _assignment["collection_policy"]!["state"] = "paused"; _requests.Clear();
        var paused = await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.Equal(4, paused.Pending); Assert.False(paused.CollectionActive);
        Assert.DoesNotContain(_requests, r => r.Path.EndsWith("/packets", StringComparison.Ordinal));
        _assignment["collection_policy"]!["state"] = "drain"; _receiptLost = false; _requests.Clear();
        var drained = await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.Null(drained.ErrorCode); Assert.Equal(0, drained.Pending); Assert.Equal(0, drained.Captured);
        Assert.Equal(eventReads, events.Reads); Assert.Equal(accountingReads, accounting.Reads);
        var resent = _requests.Where(r => r.Path.EndsWith("/packets", StringComparison.Ordinal)).Select(r => CanonicalJson.Serialize(r.Body)).ToArray();
        Assert.All(sent, packet => Assert.Contains(packet, resent));
        Assert.Contains(_requests, r => r.Path.EndsWith("/policy-report", StringComparison.Ordinal) && r.Body!["collection_state"]!.ToString() == "paused");
    }

    private sealed class FileSource(Action? onRead = null) : IFileAuditEventSource
    {
        public int Reads { get; private set; }
        public SourceBatch Read(JsonObject progress,int limit)
        {
            Reads++;
            onRead?.Invoke();
            if (progress["record_id"] is not null) return new([]);
            var rows=Vectors.Load("file-audit-scenarios.json")[0]!["steps"]![0]!["rows"]!.AsArray();
            return new(rows.Select(x => new EventRow(x!["xml"]!.ToString(),x["bookmark"]!.ToString())).Take(limit).ToArray());
        }
    }

    [Fact]
    public async Task FileAuditSignsTheCollectionTimeEvenWhenTheReadTakesTime()
    {
        _fileSource = new FileSource(() => _clock.Now = _clock.Now.AddMilliseconds(30));
        _assignment["assigned_modules"] = new JsonArray(new JsonObject
        {
            ["module_id"] = FileAuditModule.ModuleId, ["enabled"] = true, ["config"] = FileAuditManagerTests.Config()
        });
        _assignment["collection_policy"]!["rate_limit_per_minute"] = 10;
        Assert.Null((await Runtime().RunCycleAsync(CancellationToken.None)).ErrorCode);
        Assert.Null((await Runtime().RunCycleAsync(CancellationToken.None)).ErrorCode);
        var sent = _requests.Where(r => r.Path == AgentHttpClient.PacketsPath).Select(r => r.Body!).ToArray();
        Assert.NotEmpty(sent);
        using var identity = AgentRuntime.CreateIdentityStore(_options).Load()!;
        using var key = identity.Certificate.GetECDsaPublicKey()!;
        foreach (var packet in sent)
        {
            var envelope = PacketVerifier.Verify(packet, key);
            Assert.Equal(FileAuditModule.ModuleId, envelope.ModuleId);
            Assert.Equal(packet["payload"]!["header"]!["observed_at_utc"]!.GetValue<string>(), envelope.ObservedAtUtc);
        }
    }

    [Fact]
    public async Task FileAuditUsesExistingQueueAndLostAckRestartPauseDrainKeepEvidence()
    {
        var source=new FileSource(); _fileSource=source;
        _assignment["collection_policy"]!["rate_limit_per_minute"]=10;
        _assignment["assigned_modules"]=new JsonArray(new JsonObject { ["module_id"]=FileAuditModule.ModuleId,["enabled"]=true,["config"]=FileAuditManagerTests.Config() });
        var first=await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.Null(first.ErrorCode); Assert.Equal(2,first.Captured); Assert.Equal(2,first.Pending); Assert.Equal(0,_source.Reads);
        _runtime!.Dispose(); _runtime=null; _receiptLost=true; _requests.Clear();
        var retry=await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.Equal(3,retry.Pending); // A new service cycle also persists its empty tail observation.
        Assert.All(_requests.Where(r => r.Path.EndsWith("/packets",StringComparison.Ordinal)),r => Assert.Equal(FileAuditModule.ModuleId,r.Body!["envelope"]!["module_id"]!.ToString()));
        _assignment["collection_policy"]!["state"]="paused"; var reads=source.Reads; _requests.Clear();
        var paused=await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.False(paused.CollectionActive); Assert.Equal(reads,source.Reads); Assert.Equal(3,paused.Pending);
        Assert.DoesNotContain(_requests,r => r.Path.EndsWith("/packets",StringComparison.Ordinal));
        _clock.Now=_clock.Now.AddMinutes(1); _receiptLost=false; _assignment["collection_policy"]!["state"]="drain";
        var drained=await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.Null(drained.ErrorCode); Assert.Equal(0,drained.Pending); Assert.Equal(reads,source.Reads);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(null)]
    [InlineData(false)]
    public async Task FileAuditModuleRefusalPreservesSignedQueueAcrossRestart(bool? enabled)
    {
        var assignment = new JsonObject
        {
            ["module_id"] = FileAuditModule.ModuleId, ["enabled"] = enabled ?? true,
            ["config"] = FileAuditManagerTests.Config()
        };
        _assignment["assigned_modules"] = enabled is null ? new JsonArray() : new JsonArray(assignment);
        _assignment["collection_policy"]!["rate_limit_per_minute"] = 10;
        _assignment["collection_policy"]!["state"] = enabled == false ? "active" : "drain";
        _moduleDisabled = true;
        using var key = Helpers.NewKey();
        var signer = Helpers.Signer(key);
        var path = Path.Combine(_options.StateDir, "queue");
        Directory.CreateDirectory(path);
        // Start with the durable checkpoint for the packet already acknowledged by the server.
        var prior = Packets.Make(signer, Helpers.AgentId, 5400,
            Helpers.Sample("5399", "5400", FileAuditModule.ModuleId), Helpers.Now);
        File.WriteAllText(Path.Combine(path, "checkpoints.json"), new JsonObject
        {
            [FileAuditModule.ModuleId] = new JsonObject { ["committed"] = 5400, ["captured"] = prior.Envelope.ToJson() }
        }.ToJsonString());
        var queued = new List<SignedPacket>();
        using (var queue = Helpers.Queue(path))
        {
            for (int sequence = 5401; sequence <= 5408; sequence++)
                queued.Add(queue.Capture(signer, Helpers.AgentId,
                    Helpers.Sample((sequence - 1).ToString(), sequence.ToString(), FileAuditModule.ModuleId), Helpers.Now));
        }
        IEnumerable<SignedPacket> Posted() => _requests.Where(r => r.Path == AgentHttpClient.PacketsPath)
            .Select(r => SignedPacket.FromJson(r.Body));

        var refused = await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.Equal(5401L, Assert.Single(Posted()).Envelope.Sequence);
        if (enabled == false)
        {
            Assert.False(refused.CollectionActive);
            Assert.Equal(0, refused.Captured);
            Assert.False(refused.DeliveryFailed);
        }
        else Assert.True(refused.DeliveryFailed);
        Assert.Equal(8, refused.Pending);
        _runtime!.Dispose(); _runtime = null;
        _requests.Clear();
        _moduleDisabled = false;
        assignment["enabled"] = true;
        _assignment["collection_policy"]!["state"] = "drain";
        _assignment["assigned_modules"] = new JsonArray(assignment.DeepClone());
        var recovered = await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.False(recovered.DeliveryFailed);
        Assert.Equal(0, recovered.Pending);
        Assert.Equal(queued.Select(p => p.ToCanonical()), Posted().Select(p => p.ToCanonical()));
    }

    private void ConfigureSingleRecordAdCapture()
    {
        _assignment["assigned_modules"] = new JsonArray(new JsonObject
        {
            ["module_id"] = AdDcModule.ModuleId, ["enabled"] = true,
            ["config"] = new JsonObject
            {
                ["source_name"] = "dc.example.test", ["connect_address"] = "localhost",
                ["channels"] = new JsonObject(DcCursor.Channels.Select(c => KeyValuePair.Create<string, JsonNode?>(c, JsonValue.Create(c == "Security"))))
            }
        });
        _assignment["collection_policy"]!["rate_limit_per_minute"] = 100;
        _source.ReadOverride = (_, progress, _) =>
        {
            var record = (progress.RecordId ?? 0) + 1;
            return new SourceBatch([new EventRow($"""
                <Event xmlns="{EventXml.Namespace}"><System><Provider Name="Microsoft-Windows-Eventlog"/><EventID>1104</EventID>
                <TimeCreated SystemTime="{Iso8601.Format(_clock.Now)}"/><EventRecordID>{record}</EventRecordID>
                <Channel>Security</Channel><Computer>dc.example.test</Computer></System>
                <UserData><FileIsFull xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog"/></UserData></Event>
                """, $"bookmark-{record}")]);
        };
    }

    [Theory]
    [InlineData("accepted")]
    [InlineData("refused")]
    [InlineData("budget")]
    [InlineData("cancel")]
    public async Task FileAuditPagesShareOneCycleAndStopAtTheFirstBarrier(string mode)
    {
        using var stop = new CancellationTokenSource();
        var config = FileAuditManagerTests.Config();
        config["inventory_objects"] = 1;
        config["wall_seconds"] = 5;
        _assignment["assigned_modules"] = new JsonArray();
        _assignment["file_audit"] = FileAuditManagerTests.Request("check",config:config);
        _fileApi = new FileAuditManagerTests.FakeFileApi(Path.Combine(_options.StateDir,"file-audit"))
            { ChildNames = ["a","b"] };
        var sent = new List<JsonNode>();
        _fileAuditReport = (body,_) =>
        {
            sent.Add(body);
            if (sent.Count == 2)
            {
                if (mode == "refused") return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
                if (mode == "budget") _clock.Now = _clock.Now.AddSeconds(5);
                if (mode == "cancel") stop.Cancel();
            }
            return Task.FromResult(AcceptedFileAuditReport());
        };
        if (mode == "cancel")
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Runtime().RunCycleAsync(stop.Token));
        else Assert.Null((await Runtime().RunCycleAsync(stop.Token)).ErrorCode);
        int[] Pages() => sent.Select(body => body["snapshots"]![0]!["page_number"]!.GetValue<int>()).ToArray();
        Assert.Equal(mode == "accepted" ? new[] {0,1,2} : [0,1],Pages());
        if (mode != "refused") return;
        Assert.True(JsonNode.DeepEquals(sent[1],PendingFileAuditReport()));
        _clock.Now = _clock.Now.AddMinutes(1);
        Assert.Null((await Runtime().RunCycleAsync(stop.Token)).ErrorCode);
        Assert.Equal(new[] {0,1,1,2},Pages());
        Assert.True(JsonNode.DeepEquals(sent[1],sent[2]));
    }

    private JsonNode? PendingFileAuditReport()
    {
        var path = Path.Combine(_options.StateDir, "file-audit", "state.json");
        return JsonNode.Parse(File.ReadAllText(path))!["pending_report"];
    }

    private string? FileAuditReportError() =>
        JsonNode.Parse(File.ReadAllText(Path.Combine(_options.StateDir, "status.json")))!["file_audit_report_error"]?.GetValue<string>();

    private static HttpResponseMessage AcceptedFileAuditReport() =>
        new(HttpStatusCode.OK) { Content = new StringContent("""{"status":"accepted"}""") };

    [Fact]
    public async Task FileAuditReportsAbsentGlobalSaclLocallyAndVerifiesTheFolderForCapture()
    {
        _fileSource = new FileSource();
        _assignment["file_audit"] = FileAuditManagerTests.Request();
        _assignment["collection_policy"]!["manage_windows_audit"] = true;
        _assignment["assigned_modules"] = new JsonArray(new JsonObject
        {
            ["module_id"] = FileAuditModule.ModuleId, ["enabled"] = false, ["config"] = FileAuditManagerTests.Config()
        });
        _fileApi = new FileAuditManagerTests.FakeFileApi(Path.Combine(_options.StateDir, "file-audit"))
            { GlobalQuery = (false, 0, 2) };
        var receipt = new TaskCompletionSource<JsonNode>(TaskCreationOptions.RunContinuationsAsynchronously);
        _fileAuditReport = (body, _) =>
        {
            receipt.TrySetResult(body);
            return Task.FromResult(AcceptedFileAuditReport());
        };
        using var test = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        Assert.Null((await Runtime().RunCycleAsync(test.Token)).ErrorCode);
        var status = JsonNode.Parse(File.ReadAllText(Path.Combine(_options.StateDir, "status.json")))!;
        Assert.Equal("absent", status["file_audit_global_sacl"]!.ToString());
        var report = await receipt.Task.WaitAsync(test.Token);
        Assert.Equal("verified", report["scopes"]![0]!["state"]!.ToString());
        Assert.Equal("ok", report["scopes"]![0]!["reason_code"]!.ToString());

        _assignment["policy_revision"] = 2;
        _assignment["assigned_modules"]![0]!["enabled"] = true;
        Assert.True((await Runtime().RunCycleAsync(test.Token)).Captured > 0);
    }

    [Fact]
    public async Task FileAuditReportDelayAndRejectionDoNotBlockSignedAdCaptureAndDelivery()
    {
        using var test = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var started = new TaskCompletionSource<JsonNode>(TaskCreationOptions.RunContinuationsAsynchronously);
        var retried = new TaskCompletionSource<JsonNode>(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var attempts = 0;
        ConfigureSingleRecordAdCapture();
        _assignment["file_audit"] = FileAuditManagerTests.Request("check");
        _fileApi = new FileAuditManagerTests.FakeFileApi(Path.Combine(_options.StateDir, "file-audit"));
        _fileAuditReport = async (body, ct) =>
        {
            if (Interlocked.Increment(ref attempts) == 1)
            {
                started.SetResult(body);
                await release.Task.WaitAsync(ct);
                return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            }
            retried.SetResult(body);
            return AcceptedFileAuditReport();
        };
        Task<CycleStatus> Cycle() => Runtime().RunCycleAsync(test.Token).WaitAsync(test.Token);

        var initial = await Cycle();
        Assert.Equal(1, initial.Captured);
        var pending = await started.Task.WaitAsync(test.Token);
        Assert.Equal(CanonicalJson.Serialize(pending), CanonicalJson.Serialize(PendingFileAuditReport()));

        _clock.Now = _clock.Now.AddSeconds(120);
        var delayed = await Cycle();
        Assert.False(release.Task.IsCompleted);
        Assert.True(delayed.CollectionActive);
        Assert.Null(delayed.ErrorCode);
        Assert.False(delayed.DeliveryFailed);
        Assert.Equal(1, delayed.Captured);
        Assert.Equal(1, Volatile.Read(ref attempts));
        Assert.Single(_requests, r => r.Path == AgentHttpClient.PacketsPath);

        release.SetResult(true);
        CycleStatus rejected;
        do
        {
            rejected = await Cycle();
            if (FileAuditReportError() is null) await Task.Delay(10, test.Token);
        } while (FileAuditReportError() is null);
        Assert.Equal("agent_server_rejected_503", FileAuditReportError());
        Assert.Null(rejected.ErrorCode);
        Assert.False(rejected.DeliveryFailed);
        Assert.Equal(0, rejected.Pending);
        Assert.Equal(CanonicalJson.Serialize(pending), CanonicalJson.Serialize(PendingFileAuditReport()));

        using var identity = AgentRuntime.CreateIdentityStore(_options).Load()!;
        using var key = identity.Certificate.GetECDsaPublicKey()!;
        var delivered = _requests.Where(r => r.Path == AgentHttpClient.PacketsPath).Select(r => r.Body!).ToArray();
        Assert.Equal(new long[] { 1, 2 }, delivered.Select(p => p["payload"]!["records"]![0]!["record_id"]!.GetValue<long>()));
        var envelopes = delivered.Select(packet => PacketVerifier.Verify(packet, key)).ToArray();
        Assert.All(envelopes, e => Assert.Equal(AdDcModule.ModuleId, e.ModuleId));
        Assert.Equal(envelopes[0].CursorAfter, envelopes[1].CursorBefore);

        _clock.Now = _clock.Now.AddSeconds(120);
        Assert.Null((await Cycle()).ErrorCode);
        Assert.Equal(CanonicalJson.Serialize(pending), CanonicalJson.Serialize(await retried.Task.WaitAsync(test.Token)));
        Assert.NotNull(PendingFileAuditReport());
        do
        {
            Assert.Null((await Cycle()).ErrorCode);
            if (PendingFileAuditReport() is not null) await Task.Delay(10, test.Token);
        } while (PendingFileAuditReport() is not null);
        Assert.Null(FileAuditReportError());
        Assert.Equal(2, Volatile.Read(ref attempts));
    }

    [Fact]
    public async Task FileAuditReportIsRetriedExactlyBeforeNewInventoryAfterLostResponse()
    {
        using var test = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var started = new TaskCompletionSource<JsonNode>(TaskCreationOptions.RunContinuationsAsynchronously);
        _assignment["assigned_modules"] = new JsonArray();
        _assignment["file_audit"] = FileAuditManagerTests.Request("check");
        _fileApi = new FileAuditManagerTests.FakeFileApi(Path.Combine(_options.StateDir, "file-audit"));
        _fileAuditReport = (body, _) =>
        {
            started.SetResult(body);
            throw new TaskCanceledException("synthetic lost response");
        };
        Task<CycleStatus> Cycle() => Runtime().RunCycleAsync(test.Token).WaitAsync(test.Token);

        Assert.Null((await Cycle()).ErrorCode);
        var original = await started.Task.WaitAsync(test.Token);
        Assert.Equal(CanonicalJson.Serialize(original), CanonicalJson.Serialize(PendingFileAuditReport()));
        _runtime!.Dispose();
        _runtime = null;

        var retried = new TaskCompletionSource<JsonNode>(TaskCreationOptions.RunContinuationsAsynchronously);
        var attempts = 0;
        _fileAuditReport = (body, _) =>
        {
            Interlocked.Increment(ref attempts);
            retried.SetResult(body);
            return Task.FromResult(AcceptedFileAuditReport());
        };
        Assert.Null((await Cycle()).ErrorCode);
        Assert.Equal(CanonicalJson.Serialize(original), CanonicalJson.Serialize(await retried.Task.WaitAsync(test.Token)));
        do
        {
            Assert.Null((await Cycle()).ErrorCode);
            if (PendingFileAuditReport() is not null) await Task.Delay(10, test.Token);
        } while (PendingFileAuditReport() is not null);
        Assert.Equal(1, Volatile.Read(ref attempts));
    }

    [Theory]
    [InlineData("paused")]
    [InlineData("drain")]
    [InlineData("disabled")]
    public async Task SnapshotOnlyPolicyKeepsCheckInResponsiveAndPolicyCancelsTheSource(string action)
    {
        var reader = new SnapshotCaptureTests.BlockingReader(); _snapshotReader = reader;
        _assignment["assigned_modules"] = new JsonArray(new JsonObject { ["module_id"] = SnapshotPolicy.Ad, ["enabled"] = true, ["config"] = SnapshotModuleTests.Policy().Config });
        _assignment["rights_probe_request"] = new JsonObject { ["request_id"] = Guid.NewGuid().ToString() };
        var started = await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.Null(started.ErrorCode); Assert.True(started.CollectionActive);
        Assert.Equal("unavailable", _requests.Single(r => r.Path.EndsWith("/policy-report", StringComparison.Ordinal)).Body!["rights_probe"]!["status"]!.GetValue<string>());
        await reader.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        _requests.Clear();
        var reading = await Runtime().RunCycleAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Null(reading.ErrorCode); Assert.Contains(_requests, r => r.Path.EndsWith("/identity", StringComparison.Ordinal));
        if (action == "disabled") _assignment["assigned_modules"]![0]!["enabled"] = false;
        else _assignment["collection_policy"]!["state"] = action;
        var paused = await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.False(paused.CollectionActive); await reader.Cancelled.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(0, _source.Reads);
    }

    private sealed class FailedSnapshotReader : IDirectorySnapshotReader
    {
        private readonly TaskCompletionSource _secondAttempt = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public int Attempts;
        public Task SecondAttempt => _secondAttempt.Task;

        public Task<JsonObject> ReadAsync(SnapshotPolicy policy, CancellationToken cancellationToken)
        {
            if (Interlocked.Increment(ref Attempts) == 2)
                _secondAttempt.TrySetResult();
            return Task.FromException<JsonObject>(SnapshotCaptureException.Describe(policy.ModuleId, "ldap_root_dse",
                new System.ComponentModel.Win32Exception(5, "fixture private details")));
        }
    }

    [Fact]
    public async Task SnapshotReasonReachesWarningAndStaysInStatusBetweenIdenticalFailures()
    {
        var reader = new FailedSnapshotReader();
        _snapshotReader = reader;
        _assignment["assigned_modules"] = new JsonArray(new JsonObject
        {
            ["module_id"] = SnapshotPolicy.Ad, ["enabled"] = true, ["config"] = SnapshotModuleTests.Policy().Config
        });
        _assignment["collection_policy"]!["interval_seconds"] = 1;
        var runtime = Runtime();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        const string code = "agent_ad_ldap_root_dse_failed";
        CycleStatus cycle;
        do
        {
            cycle = await runtime.RunCycleAsync(deadline.Token);
            if (cycle.ErrorCode is null) await Task.Delay(10, deadline.Token);
        } while (cycle.ErrorCode is null);
        Assert.Equal(code, cycle.ErrorCode);
        var detail = cycle.ErrorDetail;
        Assert.NotNull(detail);
        var betweenAttempts = await runtime.RunCycleAsync(deadline.Token);
        Assert.Null(betweenAttempts.ErrorCode);

        _clock.Now = _clock.Now.AddMinutes(2);
        var logger = new RecordingLogger();
        using var worker = new AgentWorker(runtime, logger);
        await worker.StartAsync(deadline.Token);
        var warning = await logger.Entry.Task.WaitAsync(deadline.Token);
        var next = await logger.SecondEntry.Task.WaitAsync(deadline.Token);
        await reader.SecondAttempt.WaitAsync(deadline.Token);
        await worker.StopAsync(deadline.Token);
        Assert.Equal(2, Volatile.Read(ref reader.Attempts));
        Assert.Equal(LogLevel.Warning, warning.Level);
        Assert.Null(warning.Exception);
        Assert.Contains(detail, warning.Message, StringComparison.Ordinal);
        Assert.Equal(LogLevel.Information, next.Level);
        var status = File.ReadAllText(Path.Combine(_options.StateDir, "status.json"));
        var failure = JsonNode.Parse(status)!["snapshot_errors"]![SnapshotPolicy.Ad]!;
        Assert.Equal(code, failure["error_code"]!.GetValue<string>());
        Assert.Equal(detail, failure["error_detail"]!.GetValue<string>());
        Assert.DoesNotContain("fixture private details", warning.Message);
        Assert.DoesNotContain("fixture private details", status);
    }

    [Fact]
    public async Task DisabledAssignmentStopsCaptureAndTerminalRefusalStopsTheCurrentCycle()
    {
        var first=await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.Equal(1,first.Captured); Assert.Equal(1,first.Pending);
        _clock.Now=_clock.Now.AddSeconds(121); _moduleDisabled=true;
        var refused=await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.Null(refused.ErrorCode); Assert.Equal(0,refused.Captured); Assert.Equal(0,refused.Pending);
        Assert.False(refused.CollectionActive); Assert.Equal(1,_source.Reads);
        _assignment["policy_revision"]=2;
        _assignment["assigned_modules"]![0]!["enabled"]=false;
        _runtime!.Dispose(); _runtime=null; _requests.Clear();
        var disabled=await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.Null(disabled.ErrorCode); Assert.Equal(0,disabled.Captured); Assert.Equal(0,disabled.Pending);
        Assert.Equal(1,_source.Reads);
        Assert.DoesNotContain(_requests,r=>r.Path.EndsWith("/packets",StringComparison.Ordinal));
    }

    [Fact]
    public async Task FirstStartEnrollsThenCheckInAuthorizesCaptureAndRestartKeepsRegistration()
    {
        var first = await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.Null(first.ErrorCode);
        Assert.Equal(1, first.Captured);
        Assert.Equal(1, first.Pending);
        Assert.False(File.Exists(_options.TokenFile));
        Assert.Equal(new[] { "/api/v1/agent/enroll", "/api/v1/agent/identity", "/api/v1/agent/policy-report", "/api/v1/agent/windows-audit-report" }, _requests.Select(r => r.Path));
        var diagnostic = JsonNode.Parse(File.ReadAllText(Path.Combine(_options.StateDir, "last-cycle.json")))!;
        Assert.Null(diagnostic["error_code"]);
        Assert.True(diagnostic["collection_active"]!.GetValue<bool>());
        Assert.Equal(1, diagnostic["pending_packets"]!.GetValue<int>());
        var prepared = AgentRuntime.CreateIdentityStore(_options).Prepare();
        _runtime!.Dispose(); _runtime = null; _requests.Clear();
        var next = await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.Null(next.ErrorCode);
        Assert.DoesNotContain(_requests, item => item.Path.EndsWith("/enroll", StringComparison.Ordinal));
        Assert.Equal(prepared, AgentRuntime.CreateIdentityStore(_options).Prepare());
        Assert.Contains(_requests, item => item.Path.EndsWith("/packets", StringComparison.Ordinal));
    }

    [Fact]
    public async Task PauseHoldsDeliveryDrainWaitsForTheExactReceiptAndScheduleUsesServerInterval()
    {
        await Runtime().RunCycleAsync(CancellationToken.None);
        _requests.Clear();
        _assignment = Assignment("paused");
        var paused = await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.False(paused.CollectionActive);
        Assert.Equal(1, paused.Pending);
        Assert.Equal(1, _source.Reads);
        Assert.DoesNotContain(_requests, item => item.Path.EndsWith("/packets", StringComparison.Ordinal));
        _assignment = Assignment("drain"); _receiptLost = true; _requests.Clear();
        var held = await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.Equal(1, held.Pending);
        Assert.DoesNotContain(_requests, item => item.Path.EndsWith("/policy-report", StringComparison.Ordinal));
        _receiptLost = false; _requests.Clear();
        var drained = await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.Equal(0, drained.Pending);
        Assert.Equal("paused", _requests.Single(r => r.Path.EndsWith("/policy-report", StringComparison.Ordinal)).Body!["collection_state"]!.GetValue<string>());
        _assignment = Assignment();
        var early = await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.Equal(0, early.Captured);
        _clock.Now = _clock.Now.AddSeconds(121);
        Assert.Equal(1, (await Runtime().RunCycleAsync(CancellationToken.None)).Captured);
    }

    [Fact]
    public async Task InvalidOrWrongAgentPolicyStopsCaptureAndDelivery()
    {
        await Runtime().RunCycleAsync(CancellationToken.None);
        _requests.Clear();
        _assignment["agent_id"] = Helpers.HostId;
        var denied = await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.Equal("agent_module_identity_mismatch", denied.ErrorCode);
        Assert.Equal(1, denied.Pending);
        Assert.Single(_requests);
        Assert.Equal(1, _source.Reads);
    }

    [Theory]
    [InlineData(true, true, "sli.future-collector")]
    [InlineData(false, true, "sli.future-collector")]
    [InlineData(false, false, "sli.future-collector")]
    public async Task UnsupportedModuleDoesNotStopCollectionOrQueuedDelivery(bool live, bool reportModules, string moduleId)
    {
        var runtime = Runtime();
        Assert.Equal(1, (await runtime.RunCycleAsync(CancellationToken.None)).Pending);
        _requests.Clear();
        _assignment["policy_revision"] = 2;
        if (reportModules) _assignment[AgentPolicy.ModuleReportingSupported] = true;
        if (live) ConfigureSingleRecordAdCapture();
        else _assignment["assigned_modules"] = new JsonArray();
        var config = live ? new JsonObject
        {
            ["source_name"] = "dc.example.test", ["connect_address"] = "localhost", ["history_before_utc"] = "2026-10-07T00:00:00+00:00",
        } : new JsonObject();
        _assignment["assigned_modules"]!.AsArray().Add(new JsonObject
        {
            ["module_id"] = moduleId, ["enabled"] = true, ["config"] = config,
        });

        var cycle = await runtime.RunCycleAsync(CancellationToken.None);

        Assert.Null(cycle.ErrorCode);
        Assert.False(cycle.DeliveryFailed);
        Assert.Equal(live, cycle.CollectionActive);
        if (live) Assert.True(cycle.Captured > 0);
        else Assert.Equal(0, cycle.Pending);
        var delivered = Assert.Single(_requests, request => request.Path.EndsWith("/packets", StringComparison.Ordinal));
        Assert.Equal(WorkstationsModule.ModuleId, delivered.Body!["envelope"]!["module_id"]!.GetValue<string>());
        var status = JsonNode.Parse(File.ReadAllText(Path.Combine(_options.StateDir, "status.json")))!;
        Assert.Equal(AgentPolicy.UnsupportedModuleCode, status["module_errors"]?[moduleId]?.GetValue<string>());
        var report = Assert.Single(_requests, request => request.Path.EndsWith("/policy-report", StringComparison.Ordinal)).Body!;
        if (reportModules)
        {
            Assert.Equal(AgentPolicy.UnsupportedModuleCode, report["module_errors"]?[moduleId]?.GetValue<string>());
            Assert.Contains(report["supported_modules"]!.AsArray(), item => item?.ToString() == AdDcModule.ModuleId);
            Assert.DoesNotContain(report["supported_modules"]!.AsArray(), item => item?.ToString() == moduleId);
        }
        else Assert.Null(report["module_errors"]);
    }

    [Theory]
    [InlineData(false, "agent_module_config_invalid")]
    [InlineData(true, "agent_transport_failed")]
    public async Task MalformedPolicyStillStopsCaptureAndDelivery(bool malformedJson, string expectedError)
    {
        var runtime = Runtime();
        Assert.Equal(1, (await runtime.RunCycleAsync(CancellationToken.None)).Pending);
        _requests.Clear();
        _assignment["assigned_modules"]!.AsArray().Add(new JsonObject
        {
            ["module_id"] = "sli.future-collector", ["enabled"] = true, ["config"] = new JsonArray(),
        });
        if (malformedJson) _identityJson = "{\"assigned_modules\":[";

        var cycle = await runtime.RunCycleAsync(CancellationToken.None);

        Assert.Equal(expectedError, cycle.ErrorCode);
        Assert.Equal(1, cycle.Pending);
        Assert.Equal("/api/v1/agent/identity", Assert.Single(_requests).Path);
        Assert.Equal(1, _source.Reads);
    }

    [Fact]
    public async Task TransportSetupFailureCanRecoverWithoutEnrollingAgain()
    {
        _failNextSession = true;
        Assert.Equal("agent_config_invalid", (await Runtime().RunCycleAsync(CancellationToken.None)).ErrorCode);
        Assert.False(File.Exists(_options.TokenFile));
        var recovered = await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.Null(recovered.ErrorCode);
        Assert.Equal(1, recovered.Captured);
        Assert.Single(_requests, item => item.Path.EndsWith("/enroll", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ReinstallWithAnExpiredBootstrapKeepsThePersistedIdentityAndKey()
    {
        Assert.Null((await Runtime().RunCycleAsync(CancellationToken.None)).ErrorCode);
        var prepared = AgentRuntime.CreateIdentityStore(_options).Prepare();
        using var enrolled = AgentRuntime.CreateIdentityStore(_options).Load()!;
        var thumbprint = enrolled.Certificate.Thumbprint;
        _runtime!.Dispose(); _runtime = null; _requests.Clear();
        // Replacing binaries/configuration must not replace ProgramData identity or depend on bootstrap freshness.
        File.WriteAllText(_options.TokenFile!, new string('t', 43));
        File.SetLastWriteTimeUtc(_options.TokenFile!, Helpers.Now.AddHours(-2).UtcDateTime);
        Assert.Null((await Runtime().RunCycleAsync(CancellationToken.None)).ErrorCode);
        Assert.DoesNotContain(_requests, r => r.Path == "/api/v1/agent/enroll");
        Assert.Equal(prepared, AgentRuntime.CreateIdentityStore(_options).Prepare());
        using var reloaded = AgentRuntime.CreateIdentityStore(_options).Load()!;
        Assert.Equal(thumbprint, reloaded.Certificate.Thumbprint);
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.Conflict)]
    public async Task AServerConsumedTokenWithoutALocalIdentityRequiresReenrollment(HttpStatusCode status)
    {
        _enrollStatus = status;
        Assert.Equal("agent_identity_missing_reenroll_required", (await Runtime().RunCycleAsync(CancellationToken.None)).ErrorCode);
        Assert.False(File.Exists(Path.Combine(_options.StateDir, "identity.json")));
        Assert.True(File.Exists(_options.TokenFile));
    }

    [Fact]
    public async Task TheFirstSuccessfulCycleIsLoggedAtInformation()
    {
        var logger = new RecordingLogger();
        using var worker = new AgentWorker(Runtime(), logger);
        await worker.StartAsync(CancellationToken.None);
        var logged = await logger.Entry.Task.WaitAsync(TimeSpan.FromSeconds(5));
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await worker.StopAsync(stop.Token);
        Assert.Equal(LogLevel.Information, logged.Level);
        Assert.Contains("ok", logged.Message, StringComparison.Ordinal);
        Assert.Null(logged.Exception);
        Assert.DoesNotContain(new string('t', 43), logged.Message, StringComparison.Ordinal);
    }

    [WindowsFact]
    public async Task ALockedTokenFileDoesNotBlockCheckInAndIsRemovedOnTheNextCycle()
    {
        using (var locked = new FileStream(_options.TokenFile!, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            var first = await Runtime().RunCycleAsync(CancellationToken.None);
            Assert.Equal("agent_bootstrap_cleanup_failed", first.ErrorCode);
            Assert.Contains(_requests, r => r.Path == "/api/v1/agent/identity");
            Assert.True(File.Exists(_options.TokenFile));
        }
        Assert.Null((await Runtime().RunCycleAsync(CancellationToken.None)).ErrorCode);
        Assert.False(File.Exists(_options.TokenFile));
        Assert.Single(_requests, r => r.Path == "/api/v1/agent/enroll");
    }

    [WindowsFact]
    public async Task AFailedDiagnosticWriteIsReportedAndRetriedWithoutLeavingAPartialFile()
    {
        await Runtime().RunCycleAsync(CancellationToken.None);
        var path = Path.Combine(_options.StateDir, "last-cycle.json");
        var original = File.ReadAllText(path);
        using (var locked = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            var status = await Runtime().RunCycleAsync(CancellationToken.None);
            Assert.Equal("agent_cycle_status_write_failed", status.ErrorCode);
            Assert.Equal(original, File.ReadAllText(path));
            Assert.Equal("agent_cycle_status_write_failed", JsonNode.Parse(File.ReadAllText(Path.Combine(_options.StateDir, "status.json")))!["error_code"]!.GetValue<string>());
            Assert.Empty(Directory.GetFiles(_options.StateDir, "*.tmp"));
        }
        _clock.Now = _clock.Now.AddSeconds(1);
        Assert.Null((await Runtime().RunCycleAsync(CancellationToken.None)).ErrorCode);
        Assert.NotEqual(original, File.ReadAllText(path));
    }

    [Theory]
    [InlineData("/api/v1/agent/enroll")]
    [InlineData("/api/v1/agent/renew")]
    [InlineData("/api/v1/agent/identity")]
    [InlineData("/api/v1/agent/policy-report")]
    [InlineData("/api/v1/agent/packets")]
    [InlineData("/api/v1/agent/windows-audit-report")]
    public async Task HttpTimeoutIsReportedInTheCycleAndItsDurableDiagnostic(string path)
    {
        if (path is "/api/v1/agent/packets" or "/api/v1/agent/renew") await Runtime().RunCycleAsync(CancellationToken.None);
        if (path == "/api/v1/agent/renew") _clock.Now = _clock.Now.AddDays(28);
        _timeoutPath = path;
        var status = await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.Equal("agent_http_timeout", status.ErrorCode);
        var diagnostic = JsonNode.Parse(File.ReadAllText(Path.Combine(_options.StateDir, "last-cycle.json")))!;
        Assert.Equal("agent_http_timeout", diagnostic["error_code"]!.GetValue<string>());
        if (path == "/api/v1/agent/enroll") Assert.True(File.Exists(_options.TokenFile));
        else Assert.False(File.Exists(_options.TokenFile));
        if (path == "/api/v1/agent/packets") Assert.Equal(1, status.Pending);
    }

    [Fact]
    public async Task RejectedRenewalKeepsTheIdentityAndReportsTheCertificateCodeInWarningAndLastCycle()
    {
        await Runtime().RunCycleAsync(CancellationToken.None);
        var path = Path.Combine(_options.StateDir, "identity.json");
        var saved = File.ReadAllBytes(path);
        _clock.Now = _clock.Now.AddDays(28);
        _renewalResponse = _ca.Issue(AgentRuntime.CreateIdentityStore(_options), extraSan: true);
        var logger = new RecordingLogger();
        using var worker = new AgentWorker(Runtime(), logger);
        await worker.StartAsync(CancellationToken.None);
        var logged = await logger.Entry.Task.WaitAsync(TimeSpan.FromSeconds(5));
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await worker.StopAsync(stop.Token);
        Assert.Equal(LogLevel.Warning, logged.Level);
        Assert.Contains("agent_certificate_invalid_san", logged.Message, StringComparison.Ordinal);
        Assert.Null(logged.Exception);
        var raw = File.ReadAllText(Path.Combine(_options.StateDir, "last-cycle.json"));
        Assert.Equal("agent_certificate_invalid_san", JsonNode.Parse(raw)!["error_code"]!.GetValue<string>());
        Assert.DoesNotContain("CERTIFICATE", raw, StringComparison.Ordinal);
        Assert.Equal(saved, File.ReadAllBytes(path));
    }

    [Fact]
    public async Task ZipOfferIsRejectedWithTheRunningMsiVersion()
    {
        _assignment["agent_update"] = new JsonObject { ["sha256"] = new string('a', 64), ["version"] = "9.0.0" };
        Assert.Null((await Runtime().RunCycleAsync(CancellationToken.None)).ErrorCode);
        var report = _requests.Single(item => item.Path.EndsWith("/update-result", StringComparison.Ordinal)).Body!;
        Assert.Equal("rejected", report["status"]!.GetValue<string>());
        Assert.Equal("agent_update_msi_required", report["reason"]!.GetValue<string>());
        Assert.Equal(typeof(AgentRuntime).Assembly.GetName().Version!.ToString(3), report["version"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("{\"batch_size\":true}")]
    [InlineData("{\"interval_seconds\":0}")]
    [InlineData("{\"state\":\"unknown\"}")]
    [InlineData("{\"unexpected\":1}")]
    public void CollectionPolicyRejectsInvalidTypesAndUnknownKeys(string json) => Assert.Throws<AgentException>(() => CollectionControl.Parse(JsonNode.Parse(json)));

    private sealed class TimeWindowEventLog
    {
        private readonly List<(long Id, string Channel, DateTimeOffset Time, string Xml)> _events = [];

        public void Add(long id, string channel, DateTimeOffset time, int fillerLength = 0)
        {
            var filler = fillerLength > 0 ? new string('x', fillerLength) : "v";
            var xml = $"<Event xmlns='{EventXml.Namespace}'><System><Provider Name='Microsoft-Windows-Security-Auditing'/>"
                + $"<EventID>4624</EventID><EventRecordID>{id}</EventRecordID><Channel>{channel}</Channel>"
                + $"<Computer>dc.example.test</Computer><TimeCreated SystemTime='{Iso8601.Format(time)}'/></System>"
                + $"<EventData><Data Name='A'>{filler}</Data></EventData></Event>";
            _events.Add((id, channel, time, xml));
        }

        public SourceBatch Read(string channel, ChannelProgress progress, int limit)
        {
            var hasBookmark = progress.Bookmark.Length > 0;
            DateTimeOffset? since = !hasBookmark && progress.SinceUtc is not null ? Iso8601.ParseUtc(progress.SinceUtc) : null;
            DateTimeOffset? before = progress.BeforeUtc is not null ? Iso8601.ParseUtc(progress.BeforeUtc) : null;
            var rows = _events
                .Where(ev => ev.Channel == channel
                    && (progress.RecordId is not { } after || ev.Id > after)
                    && (since is not { } from || ev.Time >= from)
                    && (before is not { } to || ev.Time < to))
                .OrderBy(ev => ev.Id)
                .Take(limit)
                .Select(ev => new EventRow(ev.Xml, $"bookmark-{ev.Id}", ev.Id))
                .ToList();
            return new SourceBatch(rows);
        }
    }

    private void ConfigureDcWithHistory(string beforeUtc, object? initialHistoryHours = null, int liveHours = 1,
        int intervalSeconds = 120, int batchSize = 32, int rateLimit = 100, long spoolMaxBytes = 67108864, bool twoChannels = false)
    {
        var channels = new JsonObject
        {
            ["Security"] = true,
            ["System"] = twoChannels,
            ["Directory Service"] = false,
        };
        var liveConfig = new JsonObject
        {
            ["source_name"] = "dc.example.test",
            ["connect_address"] = "localhost",
            ["batch_size"] = batchSize,
            ["initial_read_hours"] = liveHours,
            ["channels"] = channels.DeepClone(),
        };
        var historyConfig = new JsonObject
        {
            ["source_name"] = "dc.example.test",
            ["connect_address"] = "localhost",
            ["batch_size"] = batchSize,
            ["history_before_utc"] = beforeUtc,
            ["initial_read_hours"] = initialHistoryHours is int hours ? JsonValue.Create(hours) : JsonValue.Create("all"),
            ["channels"] = channels.DeepClone(),
        };
        _assignment["collection_policy"] = new JsonObject
        {
            ["state"] = "active",
            ["interval_seconds"] = intervalSeconds,
            ["batch_size"] = batchSize,
            ["rate_limit_per_minute"] = rateLimit,
            ["spool_max_bytes"] = spoolMaxBytes,
        };
        _assignment["assigned_modules"] = new JsonArray(
            new JsonObject { ["module_id"] = AdDcModule.ModuleId, ["enabled"] = true, ["config"] = liveConfig },
            new JsonObject { ["module_id"] = FilePacketQueue.HistoryModuleId, ["enabled"] = true, ["config"] = historyConfig });
    }

    [Fact]
    public async Task DcLiveAndHistoryCaptureNewEventsFirstThenOldEventsOnceEachUntilComplete()
    {
        var cutoff = Helpers.Now.AddHours(-1);
        var log = new TimeWindowEventLog();
        for (long i = 1; i <= 1000; i++)
            log.Add(i, "Security", cutoff.AddHours(-2).AddSeconds(i));
        for (long i = 1001; i <= 1005; i++)
            log.Add(i, "Security", cutoff.AddMinutes(10).AddSeconds(i - 1000));
        _source.ReadOverride = log.Read;
        ConfigureDcWithHistory(Iso8601.Format(cutoff), initialHistoryHours: "all", liveHours: 1, rateLimit: 100, twoChannels: true);

        var runtime = Runtime();
        for (var cycle = 0; cycle < 400; cycle++)
        {
            var status = await runtime.RunCycleAsync(CancellationToken.None);
            Assert.Null(status.ErrorCode);
            Assert.False(status.DeliveryFailed);
            if (!runtime.ContinueImmediately)
            {
                if (status.Pending == 0 && _requests.Any(r => r.Path == AgentHttpClient.PacketsPath
                    && r.Body!["envelope"]!["module_id"]!.GetValue<string>() == FilePacketQueue.HistoryModuleId))
                    break;
                _clock.Now = _clock.Now.AddMinutes(1);
            }
        }

        var packets = _requests.Where(r => r.Path == AgentHttpClient.PacketsPath).Select(r => SignedPacket.FromJson(r.Body)).ToList();
        var livePackets = packets.Where(p => p.Envelope.ModuleId == AdDcModule.ModuleId).ToList();
        var historyPackets = packets.Where(p => p.Envelope.ModuleId == FilePacketQueue.HistoryModuleId).ToList();

        Assert.NotEmpty(livePackets);
        Assert.NotEmpty(historyPackets);
        // The 5 new events are in the very first delivered packet before any history packet.
        Assert.Equal(AdDcModule.ModuleId, packets[0].Envelope.ModuleId);
        var firstRecords = packets[0].Payload["records"]!.AsArray().Select(r => r!["record_id"]!.GetValue<long>()).ToArray();
        Assert.Equal([1001L, 1002L, 1003L, 1004L, 1005L], firstRecords);

        // Every event 1..1005 is captured exactly once across live and history.
        var liveIds = livePackets.SelectMany(p => p.Payload["records"]!.AsArray()).Select(r => r!["record_id"]!.GetValue<long>()).ToArray();
        var historyIds = historyPackets.SelectMany(p => p.Payload["records"]!.AsArray()).Select(r => r!["record_id"]!.GetValue<long>()).ToArray();
        Assert.Equal(Enumerable.Range(1001, 5).Select(i => (long)i), liveIds);
        Assert.Equal(Enumerable.Range(1, 1000).Select(i => (long)i), historyIds);

        // Sequences are contiguous and independent per module.
        Assert.Equal(Enumerable.Range(1, livePackets.Count).Select(i => (long)i), livePackets.Select(p => p.Envelope.Sequence));
        Assert.Equal(Enumerable.Range(1, historyPackets.Count).Select(i => (long)i), historyPackets.Select(p => p.Envelope.Sequence));

        // Final history cursor marks every enabled channel complete, and another cycle produces no more history packets.
        var finalCursor = DcCursor.Parse(historyPackets[^1].Envelope.CursorAfter);
        Assert.True(finalCursor.Progress["Security"].Complete);
        Assert.True(finalCursor.Progress["System"].Complete);
        Assert.False(runtime.ContinueImmediately);

        var historyBefore = historyPackets.Count;
        _clock.Now = _clock.Now.AddSeconds(runtime.IntervalSeconds);
        var afterComplete = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(afterComplete.ErrorCode);
        await runtime.RunCycleAsync(CancellationToken.None);
        var historyAfter = _requests.Count(r => r.Path == AgentHttpClient.PacketsPath
            && r.Body!["envelope"]!["module_id"]!.GetValue<string>() == FilePacketQueue.HistoryModuleId);
        Assert.Equal(historyBefore, historyAfter);
    }

    [Fact]
    public async Task DcLiveBurstDuringHistoryPausesHistoryUntilLiveIsDrainedThenResumes()
    {
        var cutoff = Helpers.Now.AddHours(-1);
        var log = new TimeWindowEventLog();
        for (long i = 1; i <= 40; i++)
            log.Add(i, "Security", cutoff.AddHours(-2).AddSeconds(i));
        log.Add(41, "Security", cutoff.AddMinutes(5));
        _source.ReadOverride = log.Read;
        ConfigureDcWithHistory(Iso8601.Format(cutoff), initialHistoryHours: "all", liveHours: 1, intervalSeconds: 60, batchSize: 4, rateLimit: 200);

        var runtime = Runtime();
        // Cycle 1: live captures event 41 (not saturated), history captures 4 packets (events 1..16).
        Assert.Null((await runtime.RunCycleAsync(CancellationToken.None)).ErrorCode);
        // Cycle 2: delivers live(41) + history(1..16), captures history(17..32).
        Assert.Null((await runtime.RunCycleAsync(CancellationToken.None)).ErrorCode);

        // Inject a live burst of 40 new events (batch_size=4 => multiple live cycles to drain).
        for (long i = 42; i <= 81; i++)
            log.Add(i, "Security", cutoff.AddMinutes(10).AddSeconds(i));
        _clock.Now = _clock.Now.AddSeconds(runtime.IntervalSeconds);

        // First burst cycle: delivers previous history packets, then live captures 4 packets (42..57) with DcCatchUpPending=true.
        // History must capture nothing while live is draining.
        var burstCycle1 = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(burstCycle1.ErrorCode);
        Assert.True(runtime.ContinueImmediately);
        var historyDeliveredBeforeBurstDrain = _requests.Count(r => r.Path == AgentHttpClient.PacketsPath
            && r.Body!["envelope"]!["module_id"]!.GetValue<string>() == FilePacketQueue.HistoryModuleId);
        Assert.Equal(8, historyDeliveredBeforeBurstDrain); // 1..32 delivered before live burst took over

        // Next cycle: delivers live burst packets (42..57), live still draining (58..73), still zero new history packets.
        var burstCycle2 = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(burstCycle2.ErrorCode);
        Assert.True(runtime.ContinueImmediately);
        Assert.Equal(8, _requests.Count(r => r.Path == AgentHttpClient.PacketsPath
            && r.Body!["envelope"]!["module_id"]!.GetValue<string>() == FilePacketQueue.HistoryModuleId));

        // Finish draining live and the remaining history (33..40 + completion).
        for (var i = 0; i < 20; i++)
        {
            var status = await runtime.RunCycleAsync(CancellationToken.None);
            Assert.Null(status.ErrorCode);
            if (!runtime.ContinueImmediately && status.Pending == 0) break;
        }

        var packets = _requests.Where(r => r.Path == AgentHttpClient.PacketsPath).Select(r => SignedPacket.FromJson(r.Body)).ToList();
        var liveIds = packets.Where(p => p.Envelope.ModuleId == AdDcModule.ModuleId)
            .SelectMany(p => p.Payload["records"]!.AsArray()).Select(r => r!["record_id"]!.GetValue<long>()).ToArray();
        var historyIds = packets.Where(p => p.Envelope.ModuleId == FilePacketQueue.HistoryModuleId)
            .SelectMany(p => p.Payload["records"]!.AsArray()).Select(r => r!["record_id"]!.GetValue<long>()).ToArray();

        Assert.Equal(Enumerable.Range(41, 41).Select(i => (long)i), liveIds);
        Assert.Equal(Enumerable.Range(1, 40).Select(i => (long)i), historyIds);

        // Verify no history packet was delivered between the start of the live burst and its end.
        var burstStart = packets.FindIndex(p => p.Envelope.ModuleId == AdDcModule.ModuleId
            && p.Payload["records"]!.AsArray().Any(r => r!["record_id"]!.GetValue<long>() == 42));
        var burstEnd = packets.FindIndex(p => p.Envelope.ModuleId == AdDcModule.ModuleId
            && p.Payload["records"]!.AsArray().Any(r => r!["record_id"]!.GetValue<long>() == 81));
        Assert.True(burstStart >= 0 && burstEnd > burstStart);
        Assert.All(packets.Skip(burstStart).Take(burstEnd - burstStart + 1),
            p => Assert.Equal(AdDcModule.ModuleId, p.Envelope.ModuleId));
    }

    [Fact]
    public async Task DcHistoryRestartInTheMiddleContinuesWithoutLossOrRepeats()
    {
        var cutoff = Helpers.Now.AddHours(-1);
        var log = new TimeWindowEventLog();
        for (long i = 1; i <= 40; i++)
            log.Add(i, "Security", cutoff.AddHours(-2).AddSeconds(i));
        log.Add(41, "Security", cutoff.AddMinutes(5));
        _source.ReadOverride = log.Read;
        ConfigureDcWithHistory(Iso8601.Format(cutoff), initialHistoryHours: "all", liveHours: 1, rateLimit: 200);

        // Run two cycles so half of history is captured/delivered.
        Assert.Null((await Runtime().RunCycleAsync(CancellationToken.None)).ErrorCode);
        Assert.Null((await Runtime().RunCycleAsync(CancellationToken.None)).ErrorCode);

        // Simulate process restart in the middle of history.
        _runtime!.Dispose();
        _runtime = null;

        var restarted = Runtime();
        for (var i = 0; i < 30; i++)
        {
            var status = await restarted.RunCycleAsync(CancellationToken.None);
            Assert.Null(status.ErrorCode);
            if (!restarted.ContinueImmediately && status.Pending == 0) break;
        }

        var packets = _requests.Where(r => r.Path == AgentHttpClient.PacketsPath).Select(r => SignedPacket.FromJson(r.Body)).ToList();
        var livePackets = packets.Where(p => p.Envelope.ModuleId == AdDcModule.ModuleId).ToList();
        var historyPackets = packets.Where(p => p.Envelope.ModuleId == FilePacketQueue.HistoryModuleId).ToList();
        var historyIds = historyPackets.SelectMany(p => p.Payload["records"]!.AsArray()).Select(r => r!["record_id"]!.GetValue<long>()).ToArray();
        var liveIds = livePackets.SelectMany(p => p.Payload["records"]!.AsArray()).Select(r => r!["record_id"]!.GetValue<long>()).ToArray();

        Assert.Equal([41L], liveIds);
        Assert.Equal(Enumerable.Range(1, 40).Select(i => (long)i), historyIds);
        Assert.Equal(Enumerable.Range(1, livePackets.Count).Select(i => (long)i), livePackets.Select(p => p.Envelope.Sequence));
        Assert.Equal(Enumerable.Range(1, historyPackets.Count).Select(i => (long)i), historyPackets.Select(p => p.Envelope.Sequence));
    }

    [Fact]
    public async Task DcHistoryYieldsWhenDiskQueueIsFullAndLiveIsNotLost()
    {
        var cutoff = Helpers.Now.AddHours(-1);
        var log = new TimeWindowEventLog();
        for (long i = 1; i <= 12; i++)
            log.Add(i, "Security", cutoff.AddHours(-2).AddSeconds(i), fillerLength: 8000);
        log.Add(13, "Security", cutoff.AddMinutes(5), fillerLength: 8000);
        _source.ReadOverride = log.Read;
        // Minimum spool (64 KiB) holds the live packet (~18 KiB) and at most 1-2 large history packets.
        ConfigureDcWithHistory(Iso8601.Format(cutoff), initialHistoryHours: "all", liveHours: 1, rateLimit: 200, spoolMaxBytes: 65536);

        var runtime = Runtime();
        var first = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(first.ErrorCode);
        Assert.False(first.DeliveryFailed);
        Assert.True(first.Captured >= 1);
        Assert.True(runtime.ContinueImmediately);

        for (var i = 0; i < 30; i++)
        {
            var status = await runtime.RunCycleAsync(CancellationToken.None);
            Assert.Null(status.ErrorCode);
            if (!runtime.ContinueImmediately && status.Pending == 0) break;
        }

        var packets = _requests.Where(r => r.Path == AgentHttpClient.PacketsPath).Select(r => SignedPacket.FromJson(r.Body)).ToList();
        Assert.Equal(AdDcModule.ModuleId, packets[0].Envelope.ModuleId);
        var liveIds = packets.Where(p => p.Envelope.ModuleId == AdDcModule.ModuleId)
            .SelectMany(p => p.Payload["records"]!.AsArray()).Select(r => r!["record_id"]!.GetValue<long>()).ToArray();
        var historyIds = packets.Where(p => p.Envelope.ModuleId == FilePacketQueue.HistoryModuleId)
            .SelectMany(p => p.Payload["records"]!.AsArray()).Select(r => r!["record_id"]!.GetValue<long>()).ToArray();
        Assert.Equal([13L], liveIds);
        Assert.Equal(Enumerable.Range(1, 12).Select(i => (long)i), historyIds);
    }

    [Fact]
    public async Task InvalidDcHistoryConfigAllowsLiveCollectionAndReportsHistoryModuleError()
    {
        ConfigureSingleRecordAdCapture();
        _assignment[AgentPolicy.ModuleReportingSupported] = true;
        _assignment["assigned_modules"]!.AsArray().Add(new JsonObject
        {
            ["module_id"] = FilePacketQueue.HistoryModuleId,
            ["enabled"] = true,
            ["config"] = new JsonObject
            {
                ["source_name"] = "dc.example.test",
                ["connect_address"] = "localhost",
                ["history_before_utc"] = "not-utc",
            },
        });

        var cycle = await Runtime().RunCycleAsync(CancellationToken.None);
        Assert.Null(cycle.ErrorCode);
        Assert.False(cycle.DeliveryFailed);
        Assert.True(cycle.CollectionActive);
        Assert.Equal(1, cycle.Captured);

        var status = JsonNode.Parse(File.ReadAllText(Path.Combine(_options.StateDir, "status.json")))!;
        Assert.Equal("agent_ad_dc_config_invalid", status["module_errors"]?[FilePacketQueue.HistoryModuleId]?.GetValue<string>());
        var report = Assert.Single(_requests, r => r.Path == "/api/v1/agent/policy-report").Body!;
        Assert.Equal("agent_ad_dc_config_invalid", report["module_errors"]?[FilePacketQueue.HistoryModuleId]?.GetValue<string>());
        Assert.Contains(report["supported_modules"]!.AsArray(), item => item?.ToString() == FilePacketQueue.HistoryModuleId);
    }
}
