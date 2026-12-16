using System.Net;
using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Agent.Service;
using Sli.Agent.Tests.Support;
using Xunit;
using Xunit.Abstractions;

namespace Sli.Agent.Tests;

public sealed class DcThroughputTests : IDisposable
{
    private readonly string _directory = Helpers.TempDirectory();
    private readonly TestAuthority _ca = new();
    private readonly RotationClock _clock = new();
    private readonly AgentOptions _options;
    private readonly List<SignedPacket> _sent = [];
    private readonly ITestOutputHelper _output;
    private readonly JsonObject _assignment = new()
    {
        ["agent_id"] = Helpers.AgentId, ["policy_revision"] = 1,
        ["assigned_modules"] = new JsonArray(new JsonObject
        {
            ["module_id"] = AdDcModule.ModuleId, ["enabled"] = true,
            ["config"] = new JsonObject
            {
                ["source_name"] = "dc.example.test", ["connect_address"] = "dc.example.test",
                ["channels"] = new JsonObject(DcCursor.Channels.Select(channel =>
                    KeyValuePair.Create<string, JsonNode?>(channel, JsonValue.Create(channel == "Security")))),
            },
        }),
        ["collection_policy"] = new JsonObject
        {
            ["state"] = "active", ["interval_seconds"] = 120, ["batch_size"] = 32,
            ["rate_limit_per_minute"] = 10000,
        },
    };
    private bool _loseReceipt;
    private bool _fileAuditSequenceGap;
    private TimeSpan _checkInTime;
    private TimeSpan _deliveryTime;
    private AgentRuntime? _runtime;

    public DcThroughputTests(ITestOutputHelper output)
    {
        _output = output;
        _options = new AgentOptions { ServerUrl = "https://core.example.test/", StateDir = Path.Combine(_directory, "state"), TokenFile = Path.Combine(_directory, "token") };
        File.WriteAllText(_options.TokenFile, new string('t', 43));
        File.SetLastWriteTimeUtc(_options.TokenFile, Helpers.Now.UtcDateTime);
    }

    public void Dispose()
    {
        _runtime?.Dispose();
        _ca.Dispose();
        Directory.Delete(_directory, recursive: true);
    }

    private sealed class Backlog(int count, int filler) : IEventLogSource
    {
        public int Reads { get; private set; }
        public SourceBatch Read(string channel, ChannelProgress progress, int limit)
        {
            Reads++;
            var start = (int)(progress.RecordId ?? 0);
            return new SourceBatch(Enumerable.Range(start + 1, Math.Min(limit, count - start))
                .Select(id => new EventRow(AdDcModuleTests.Xml(id, channel, new string('x', filler)), "bm-" + id)).ToList());
        }
    }

    private sealed class Handler(Func<HttpRequestMessage, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => send(request);
    }

    private sealed class Audit : IWindowsAudit
    {
        public JsonObject Reconcile(AgentPolicy policy, DateTimeOffset now) => new() { ["windows_audit"] = new JsonObject() };
    }

    private AgentRuntime Runtime(IEventLogSource source) => _runtime ??= new(Options.Create(_options), _clock, identity =>
        new AgentHttpClient(new HttpClient(new Handler(async request =>
        {
            var path = request.RequestUri!.AbsolutePath;
            JsonObject result;
            if (path.EndsWith("/enroll", StringComparison.Ordinal)) result = _ca.Issue(AgentRuntime.CreateIdentityStore(_options));
            else if (path.EndsWith("/identity", StringComparison.Ordinal))
            {
                _clock.Advance(_checkInTime);
                result = _assignment;
            }
            else if (path.EndsWith("/packets", StringComparison.Ordinal))
            {
                _clock.Advance(_deliveryTime);
                var packet = SignedPacket.FromJson(JsonNode.Parse(await request.Content!.ReadAsStringAsync()));
                Assert.NotNull(identity);
                using var publicKey = identity.Certificate.GetECDsaPublicKey()!;
                PacketVerifier.Verify(packet.ToJson(), publicKey);
                _sent.Add(packet);
                if (_loseReceipt) throw new HttpRequestException("synthetic lost receipt");
                if (_fileAuditSequenceGap && packet.Envelope.ModuleId == FileAuditPolicy.ModuleId)
                {
                    result = Helpers.ExpiredReceipt(packet);
                    result["status"] = "retry_later";
                    result["error_code"] = "agent_sequence_gap";
                }
                else result = Helpers.Receipt(packet);
            }
            else result = new JsonObject();
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(result.ToJsonString(), Encoding.UTF8, "application/json") };
        })) { BaseAddress = new Uri(_options.ServerUrl) }), source, new Audit());

    [Theory]
    [InlineData(0)]
    [InlineData(1000)]
    public async Task TenThousandEventsContinueWithoutPollingPausesAndKeepSignedOrder(int filler)
    {
        var source = new Backlog(10000, filler);
        var runtime = Runtime(source);
        var elapsed = Stopwatch.StartNew();
        for (var cycle = 0; cycle < 1000; cycle++)
        {
            var status = await runtime.RunCycleAsync(CancellationToken.None);
            Assert.Null(status.ErrorCode);
            Assert.False(status.DeliveryFailed);
            if (!runtime.ContinueImmediately) break;
        }
        Assert.False(runtime.ContinueImmediately);
        _output.WriteLine("10000 events, filler {0}: {1} packets in {2:F2} s ({3:F0} events/s); synthetic HTTP, durable disk queue",
            filler, _sent.Count, elapsed.Elapsed.TotalSeconds, 10000 / elapsed.Elapsed.TotalSeconds);
        // Fixed policy time: no interval can elapse between these cycles. The first permitted
        // idle pause must occur only after every event is acknowledged and the queue is empty.
        Assert.Equal(Helpers.Now, _clock.Now);
        Assert.Equal(Enumerable.Range(1, 10000).Select(id => (long)id),
            _sent.SelectMany(packet => packet.Payload["records"]!.AsArray()).Select(row => row!["record_id"]!.GetValue<long>()));
        Assert.Equal(Enumerable.Range(1, _sent.Count).Select(sequence => (long)sequence), _sent.Select(packet => packet.Envelope.Sequence));
        Assert.InRange(_sent.Count, 313, 1250);
        Assert.All(_sent.SkipLast(1), packet => Assert.InRange(packet.Envelope.RecordCount, 8, 32));
        Assert.All(_sent, packet => Assert.True(CanonicalJson.Length(packet.Payload) <= AdDcConfig.MaxPayloadBytes));
        for (var i = 1; i < _sent.Count; i++)
        {
            Assert.Equal(_sent[i - 1].Envelope.CursorAfter, _sent[i].Envelope.CursorBefore);
            var previous = _sent[i - 1].Payload["records"]!.AsArray();
            if (previous.Count < 32 && _sent[i].Payload["records"]!.AsArray().FirstOrDefault() is { } next)
                Assert.True(CanonicalJson.Length(previous) + 1 + CanonicalJson.Length(next) > AdDcConfig.MaxPayloadBytes - 4096);
        }
        var reads = source.Reads;
        var idle = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Equal(0, idle.Pending);
        Assert.False(runtime.ContinueImmediately);
        Assert.Equal(reads, source.Reads);
    }

    [Theory]
    [InlineData(8, 8, 8)]
    [InlineData(32, 16, 24)]
    public async Task CatchupCapturesMorePerCheckInAndHonorsThePolicyCap(int policyBatch, int initialBatch, int catchupBatch)
    {
        _assignment["collection_policy"]!["batch_size"] = policyBatch;
        var runtime = Runtime(new Backlog(2048, 0));

        var initial = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(initial.ErrorCode);
        Assert.Equal(initialBatch, initial.Captured);
        Assert.True(runtime.ContinueImmediately);

        var catchup = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(catchup.ErrorCode);
        Assert.Equal(catchupBatch, catchup.Captured);
        Assert.True(runtime.ContinueImmediately);

        var delivery = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(delivery.ErrorCode);
        Assert.Equal(initialBatch + catchupBatch, _sent.Count);
        Assert.Equal(Enumerable.Range(1, _sent.Count).Select(sequence => (long)sequence),
            _sent.Select(packet => packet.Envelope.Sequence));
        for (var i = 1; i < _sent.Count; i++)
            Assert.Equal(_sent[i - 1].Envelope.CursorAfter, _sent[i].Envelope.CursorBefore);
    }

    [Theory]
    [InlineData(1, false)]
    [InlineData(32, false)]
    [InlineData(1, true)]
    [InlineData(32, true)]
    public async Task FullSystemBacklogDoesNotStarveOtherEnabledChannels(int policyBatch, bool readDirectoryService)
    {
        _assignment["assigned_modules"]![0]!["config"]!["channels"]!["System"] = true;
        _assignment["assigned_modules"]![0]!["config"]!["channels"]!["Directory Service"] = readDirectoryService;
        _assignment["collection_policy"]!["batch_size"] = policyBatch;
        var source = new MultiChannelBacklog();
        var runtime = Runtime(source);

        for (var cycle = 0; cycle < 3; cycle++)
            Assert.Null((await runtime.RunCycleAsync(CancellationToken.None)).ErrorCode);
        _clock.Now = _clock.Now.AddSeconds(121);
        for (var cycle = 0; cycle < 2; cycle++)
            Assert.Null((await runtime.RunCycleAsync(CancellationToken.None)).ErrorCode);
        var observationTime = _clock.Now;
        var readsBefore = source.SystemReads;
        Assert.True(readsBefore > 0);
        source.SecurityEnd = 2;

        for (var cycle = 0; cycle < 6; cycle++)
            Assert.Null((await runtime.RunCycleAsync(CancellationToken.None)).ErrorCode);

        Assert.Equal(observationTime, _clock.Now);
        Assert.True(source.SystemReads > readsBefore);
        Assert.Equal(new long[] { 1, 2 }, _sent
            .Where(packet => packet.Payload["header"]!["channel"]!.GetValue<string>() == "Security")
            .SelectMany(packet => packet.Payload["records"]!.AsArray())
            .Select(record => record!["record_id"]!.GetValue<long>()));
        Assert.Equal(readDirectoryService, _sent.Any(packet => packet.Envelope.RecordCount > 0
            && packet.Payload["header"]!["channel"]!.GetValue<string>() == "Directory Service"));
        var systemRecords = _sent
            .Where(packet => packet.Payload["header"]!["channel"]!.GetValue<string>() == "System")
            .SelectMany(packet => packet.Payload["records"]!.AsArray()).Select(record => record!["record_id"]!.GetValue<long>()).ToArray();
        Assert.NotEmpty(systemRecords);
        Assert.Equal(Enumerable.Range(1, systemRecords.Length).Select(id => (long)id), systemRecords);
        Assert.Equal(Enumerable.Range(1, _sent.Count).Select(id => (long)id), _sent.Select(packet => packet.Envelope.Sequence));
        var enabled = _assignment["assigned_modules"]![0]!["config"]!["channels"]!.AsObject();
        foreach (var packet in _sent)
        {
            var before = DcCursor.Parse(packet.Envelope.CursorBefore);
            var count = DcCursor.Channels.Count;
            var next = Enumerable.Range(0, count).Select(offset => DcCursor.Channels[(before.Next + offset) % count])
                .First(channel => enabled[channel]!.GetValue<bool>());
            var repeat = DcCursor.Channels[(before.Next + count - 1) % count];
            var actual = packet.Payload["header"]!["channel"]!.GetValue<string>();
            Assert.True(actual == next || actual == repeat && before.Progress.ContainsKey(repeat),
                $"Channel {actual} must follow the signed cursor ({next} or {repeat}).");
        }
        for (var i = 1; i < _sent.Count; i++)
            Assert.Equal(_sent[i - 1].Envelope.CursorAfter, _sent[i].Envelope.CursorBefore);
    }

    private sealed class MultiChannelBacklog : IEventLogSource
    {
        public int SecurityEnd { get; set; } = 1;
        public int SystemReads { get; private set; }

        public SourceBatch Read(string channel, ChannelProgress progress, int limit)
        {
            var start = (int)(progress.RecordId ?? 0);
            if (channel == "System") SystemReads++;
            var count = channel == "System" ? limit : Math.Min(limit, (channel == "Security" ? SecurityEnd : 1) - start);
            return new SourceBatch(Enumerable.Range(start + 1, count).Select(id =>
            {
                var xml = AdDcModuleTests.Xml(id, channel);
                if (channel == "System")
                    xml = xml.Replace("Microsoft-Windows-Security-Auditing", "Service Control Manager")
                        .Replace("<EventID>4624</EventID>", "<EventID>7036</EventID>");
                else if (channel == "Directory Service")
                    xml = xml.Replace("Microsoft-Windows-Security-Auditing", "Microsoft-Windows-ActiveDirectory_DomainService")
                        .Replace("<EventID>4624</EventID>", "<EventID>2887</EventID>");
                return new EventRow(xml, channel + "-bm-" + id);
            }).ToList());
        }
    }

    private const string PowerShell = "Microsoft-Windows-PowerShell/Operational";

    [Theory]
    [InlineData(1, 64, 48, false)]
    [InlineData(8, 760, 650, false)]
    [InlineData(32, 760, 650, false)]
    [InlineData(32, 760, 35, false)]
    [InlineData(32, 430, 40, true)]
    public async Task Full_security_and_powershell_drain_without_skipping_any_signed_position(
        int packetBudget, int securityEnd, int powershellEnd, bool extended)
    {
        IReadOnlyList<string> channels = extended
            ? [.. DcCursor.SupportedChannels, DcCursor.Ntlm, DcCursor.AuthenticationPolicy, DcCursor.SmbAudit]
            : DcCursor.DfsChannels;
        EnableChannels(packetBudget, channels);
        if (extended)
        {
            _assignment["dc_audit_report_v1"] = true;
            _assignment["dc_optional_logs"] = true;
            _assignment["dc_ntlm_v1"] = true;
            _assignment[DcAuditPlan.AuthSmbCapability] = true;
        }
        var source = new RotationSource(_clock, securityEnd, powershellEnd, simulateWait: false);
        var runtime = Runtime(source);
        for (int cycle = 0; cycle < 500; cycle++)
        {
            var status = await runtime.RunCycleAsync(CancellationToken.None);
            Assert.Null(status.ErrorCode);
            if (!runtime.ContinueImmediately) break;
        }

        Assert.False(runtime.ContinueImmediately,
            $"Security={SentRecords("Security").Count()}, PowerShell={SentRecords(PowerShell).Count()}, reads={source.Reads.Count}.");
        Assert.Equal(Enumerable.Range(1, securityEnd).Select(id => (long)id), SentRecords("Security"));
        Assert.Equal(Enumerable.Range(1, powershellEnd).Select(id => (long)id), SentRecords(PowerShell));
        Assert.All(channels, channel => Assert.Contains(channel, source.Reads));
        Assert.Equal(Helpers.Now, _clock.Now);
        Assert.Equal(Enumerable.Range(1, _sent.Count).Select(sequence => (long)sequence), _sent.Select(packet => packet.Envelope.Sequence));
        Assert.Single(_sent, packet => packet.Payload["context"]?["ad_dc"]?["read_error"] is not null);
        for (int index = 1; index < _sent.Count; index++)
        {
            var current = _sent[index];
            Assert.Equal(_sent[index - 1].Envelope.CursorAfter, current.Envelope.CursorBefore);
            var previous = DcCursor.Parse(current.Envelope.CursorBefore);
            var next = channels[previous.Next];
            var repeat = channels[(previous.Next + channels.Count - 1) % channels.Count];
            Assert.Contains(PacketChannel(current), new[] { next, repeat });
        }
        int startingSecurityRun = _sent.TakeWhile(packet => PacketChannel(packet) == "Security").Count();
        Assert.InRange(startingSecurityRun, packetBudget == 1 ? 2 : 10, packetBudget == 1 ? 4 : 48);
    }

    [Fact]
    public async Task Stale_security_gets_more_service_than_near_tail_powershell_with_realistic_waits()
    {
        EnableChannels(32, DcCursor.DfsChannels);
        _assignment["collection_policy"]!["rate_limit_per_minute"] = AdDcConfig.DefaultRateLimitPerMinute;
        _checkInTime = TimeSpan.FromMilliseconds(300);
        _deliveryTime = TimeSpan.FromMilliseconds(55);
        var source = new RotationSource(_clock, securityEnd: 100_000, powershellEnd: 100_000, simulateWait: true);
        var runtime = Runtime(source);
        int passes = 0;
        var from = _clock.Now;
        while (_clock.Now - from < TimeSpan.FromSeconds(75) && passes < 150)
        {
            int emptyBefore = source.EmptyOrFailedReads;
            var status = await runtime.RunCycleAsync(CancellationToken.None);
            Assert.Null(status.ErrorCode);
            Assert.False(status.DeliveryFailed);
            Assert.True(runtime.ContinueImmediately);
            if (source.EmptyOrFailedReads - emptyBefore > 2) source.PassesWithMoreThanTwoEmptyReads++;
            passes++;
        }
        var seconds = (_clock.Now - from).TotalSeconds;
        long security = SentRecords("Security").LongCount();
        long powershell = SentRecords(PowerShell).LongCount();
        var maxGap = DcCursor.DfsChannels.Max(channel => source.MaximumAbsence(channel, from, _clock.Now));
        _output.WriteLine("7 channels, {0} actual signed packets, {1:F1} virtual seconds, {2} check-ins; Security {3:F0} events/min, PowerShell {4:F0} events/min; {5} empty/failed polls, longest channel wait {6:F1}s",
            _sent.Count, seconds, passes, security * 60 / seconds, powershell * 60 / seconds, source.EmptyOrFailedReads, maxGap.TotalSeconds);
        Assert.All(DcCursor.DfsChannels, channel => Assert.Contains(channel, source.Reads));
        Assert.True(security > powershell * 3 / 2);
        Assert.True(security * 60 / seconds >= 600);
        Assert.True(powershell * 60 / seconds >= 150);
        Assert.InRange(maxGap, TimeSpan.Zero, TimeSpan.FromSeconds(60));
        Assert.Equal(0, source.PassesWithMoreThanTwoEmptyReads);
    }

    [Fact]
    public async Task Steady_seven_channel_capture_exceeds_the_measured_historical_security_ingress()
    {
        EnableChannels(32, DcCursor.DfsChannels);
        _assignment["collection_policy"]!["rate_limit_per_minute"] = AdDcConfig.DefaultRateLimitPerMinute;
        _checkInTime = TimeSpan.FromMilliseconds(1800);
        _deliveryTime = TimeSpan.FromMilliseconds(55);
        var source = new RotationSource(_clock, securityEnd: 100_000, powershellEnd: 100_000, simulateWait: true)
        {
            MixedPowerShellTail = true,
        };
        var runtime = Runtime(source);
        int idlePolls = 0;
        var measurements = new Dictionary<string, (int Packets, long Records)>();
        int before = 0;
        var started = _clock.Now;
        for (int phase = 0; phase < 2; phase++)
        {
            var end = _clock.Now.AddSeconds(phase == 0 ? 45 : 150);
            while (_clock.Now < end)
            {
                var status = await runtime.RunCycleAsync(CancellationToken.None);
                Assert.Null(status.ErrorCode);
                Assert.False(status.DeliveryFailed);
                if (!runtime.ContinueImmediately)
                {
                    if (phase != 0) idlePolls++;
                    _clock.Advance(Backoff.Delay(runtime.IntervalSeconds, 0));
                }
            }
            if (phase != 0) continue;
            before = _sent.Count;
            started = _clock.Now;
        }
        foreach (var bucket in _sent.Skip(before).GroupBy(PacketChannel))
            measurements[bucket.Key] = (bucket.Count(), bucket.Sum(packet => packet.Envelope.RecordCount));
        var elapsed = (_clock.Now - started).TotalMinutes;
        var (securityPackets, securityRecords) = measurements.GetValueOrDefault("Security");
        var (psPackets, psRecords) = measurements.GetValueOrDefault(PowerShell);
        double SecAverage(long count, int packets) => packets == 0 ? 0 : (double)count / packets;
        var maxGap = DcCursor.DfsChannels.Max(channel => source.MaximumAbsence(channel, started, _clock.Now));
        _output.WriteLine("7 channels in steady state, {0:F2} virtual min; Security {1:F0} events/min ({2:F1}/packet); PowerShell {3:F0} events/min ({4:F1}/packet); {5} normal-paced idle polls; longest channel wait {6:F1}s",
            elapsed, securityRecords / elapsed, SecAverage(securityRecords, securityPackets), psRecords / elapsed,
            SecAverage(psRecords, psPackets), idlePolls, maxGap.TotalSeconds);
        Assert.InRange(SecAverage(securityRecords, securityPackets), 18, 25);
        Assert.InRange(SecAverage(psRecords, psPackets), 5, 8);
        Assert.True(securityRecords / elapsed >= 1225);
        Assert.True(psRecords / elapsed >= 20);
        Assert.InRange(maxGap, TimeSpan.Zero, TimeSpan.FromSeconds(60));
        Assert.Equal(0, idlePolls);
    }

    private void EnableChannels(int packetBudget, IReadOnlyList<string> channels)
    {
        _assignment["assigned_modules"]![0]!["config"]!["channels"] = new JsonObject(channels.Select(channel =>
            KeyValuePair.Create(channel, (JsonNode?)JsonValue.Create(true))));
        _assignment["collection_policy"]!["batch_size"] = packetBudget;
    }

    private static string PacketChannel(SignedPacket packet) => packet.Payload["header"]!["channel"]!.GetValue<string>();

    private IEnumerable<long> SentRecords(string channel) => _sent.Where(packet => PacketChannel(packet) == channel)
        .SelectMany(packet => packet.Payload["records"]!.AsArray()).Select(row => row!["record_id"]!.GetValue<long>());

    private sealed class RotationClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = Helpers.Now;
        private long _timestamp;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override DateTimeOffset GetUtcNow() => Now;
        public override long GetTimestamp() => _timestamp;

        public void Advance(TimeSpan duration)
        {
            _timestamp += duration.Ticks;
            Now += duration;
        }
    }

    private sealed class RotationSource(RotationClock clock, int securityEnd, int powershellEnd, bool simulateWait) : IEventLogSource
    {
        public List<string> Reads { get; } = [];
        public int EmptyOrFailedReads { get; private set; }
        public int PassesWithMoreThanTwoEmptyReads { get; set; }
        public bool MixedPowerShellTail { get; init; }
        private readonly Dictionary<string, DateTimeOffset> _firstRead = new(StringComparer.Ordinal);
        private readonly Dictionary<string, DateTimeOffset> _lastRead = new(StringComparer.Ordinal);
        private readonly Dictionary<string, TimeSpan> _maxGap = new(StringComparer.Ordinal);
        private bool _failedDirectoryOnce;
        private int _powerShellReads;

        public TimeSpan MaximumReadGap(string channel) => _maxGap.GetValueOrDefault(channel);
        public TimeSpan MaximumAbsence(string channel, DateTimeOffset start, DateTimeOffset end) =>
            _firstRead.TryGetValue(channel, out var first)
                ? new[] { MaximumReadGap(channel), first - start, end - _lastRead[channel] }.Max()
                : end - start;

        public SourceBatch Read(string channel, ChannelProgress progress, int limit)
        {
            Reads.Add(channel);
            _firstRead.TryAdd(channel, clock.Now);
            if (_lastRead.TryGetValue(channel, out var previous))
            {
                var gap = clock.Now - previous;
                if (gap > MaximumReadGap(channel)) _maxGap[channel] = gap;
            }
            _lastRead[channel] = clock.Now;
            var firstRecord = (int)(progress.RecordId ?? 0);
            int remaining = Math.Max(0, (channel == "Security" ? securityEnd : channel == PowerShell ? powershellEnd : 0) - firstRecord);
            int count = Math.Min(limit, remaining);
            if (channel == PowerShell && MixedPowerShellTail && ++_powerShellReads % 5 == 0)
                count = Math.Min(count, 4);
            if (count == 0) EmptyOrFailedReads++;
            if (simulateWait)
                clock.Advance(count > 0 ? TimeSpan.FromMilliseconds(160) : TimeSpan.FromSeconds(progress.SinceUtc is null ? 1 : 5));
            if (channel == "Directory Service" && !_failedDirectoryOnce)
            {
                _failedDirectoryOnce = true;
                throw new EventLogReadException(new("Synthetic", null, null, channel, progress.RecordId, false, "read"));
            }
            var eventTime = Iso8601.Format(clock.Now - (channel == "Security" ? TimeSpan.FromHours(3) : TimeSpan.FromMinutes(2)));
            return new SourceBatch(Enumerable.Range(firstRecord + 1, count).Select(id =>
            {
                int filler = !MixedPowerShellTail ? 1050 : channel == "Security" ? 430 : 2600;
                var xml = AdDcModuleTests.Xml(id, channel, new string('x', filler)).Replace("2026-10-07T00:00:00Z", eventTime);
                if (channel == PowerShell)
                    xml = xml.Replace("Microsoft-Windows-Security-Auditing", "Microsoft-Windows-PowerShell")
                        .Replace("<EventID>4624</EventID>", "<EventID>4104</EventID>");
                return new EventRow(xml, channel + "-bm-" + id);
            }).ToArray());
        }
    }

    [Fact]
    public async Task AFullSpoolAfterTheOrdinaryBurstDoesNotDelayDurableDelivery()
    {
        var runtime = Runtime(new Backlog(2048, 500));
        var initial = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(initial.ErrorCode);
        Assert.Equal(16, initial.Captured);
        var queueDirectory = Path.Combine(_options.StateDir, "queue");
        long initialBytes = Directory.EnumerateFiles(queueDirectory, "*.packet").Sum(path => new FileInfo(path).Length);
        _assignment["collection_policy"]!["spool_max_bytes"] = initialBytes * 9 / 8;

        var limited = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.InRange(limited.Captured, 17, 23);
        Assert.Null(limited.ErrorCode);
        Assert.True(runtime.ContinueImmediately);

        var next = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(next.ErrorCode);
        Assert.Equal(16 + limited.Captured, _sent.Count);
        Assert.Equal(Enumerable.Range(1, _sent.Count).Select(sequence => (long)sequence),
            _sent.Select(packet => packet.Envelope.Sequence));
    }

    [Fact]
    public async Task WorkerStartsTheNextBacklogCycleWithoutTheHealthyPollDelay()
    {
        // One full packet per cycle keeps the backlog active without timing a whole disk burst.
        _assignment["collection_policy"]!["batch_size"] = 1;
        var runtime = Runtime(new Backlog(10000, 0));
        var logger = new RecordingLogger();
        var poll = new TaskCompletionSource<TimeSpan>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var worker = new AgentWorker(runtime, logger)
        {
            DelayAsync = (delay, token) =>
            {
                poll.TrySetResult(delay);
                return Task.Delay(delay, token);
            }
        };
        var elapsed = Stopwatch.StartNew();
        await worker.StartAsync(CancellationToken.None);
        try
        {
            var first = await logger.Entry.Task.WaitAsync(TimeSpan.FromSeconds(10));
            var firstElapsed = elapsed.Elapsed;
            var next = await Task.WhenAny(logger.SecondEntry.Task, poll.Task).WaitAsync(TimeSpan.FromSeconds(10));
            _output.WriteLine("First cycle {0:F3} s, next cycle {1:F3} s",
                firstElapsed.TotalSeconds, (elapsed.Elapsed - firstElapsed).TotalSeconds);
            if (next == poll.Task)
                Assert.Fail($"Worker scheduled a {await poll.Task} poll before the second backlog cycle completed.");
            var second = await logger.SecondEntry.Task;
            Assert.Null(first.Exception);
            Assert.Null(second.Exception);
            Assert.Equal(LogLevel.Information, first.Level);
            Assert.Equal(LogLevel.Information, second.Level);
        }
        finally { await worker.StopAsync(CancellationToken.None); }
        Assert.NotEmpty(_sent);
    }

    [Fact]
    public async Task AnExactFileAuditSequenceGapKeepsItsPacketAndLetsDcCatchUp()
    {
        var source = new Backlog(10000, 0);
        await Runtime(source).RunCycleAsync(CancellationToken.None);
        _runtime!.Dispose();
        _runtime = null;
        SignedPacket fileAudit;
        using (var identity = AgentRuntime.CreateIdentityStore(_options).Load()!)
        using (var queue = Helpers.Queue(Path.Combine(_options.StateDir, "queue"), AgentRuntime.CreateFiles()))
            fileAudit = queue.Capture(identity.Signer, identity.AgentId,
                Helpers.Sample("", "1", FileAuditPolicy.ModuleId), _clock.Now);

        _fileAuditSequenceGap = true;
        var runtime = Runtime(source);
        var deferred = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Equal("agent_delivery_pending", deferred.ErrorCode);
        Assert.True(runtime.ContinueImmediately);
        Assert.False(deferred.DeliveryFailed);
        Assert.Equal(fileAudit.ToCanonical(), Assert.Single(_sent, p => p.Envelope.ModuleId == FileAuditPolicy.ModuleId).ToCanonical());

        await runtime.RunCycleAsync(CancellationToken.None);
        Assert.True(runtime.ContinueImmediately);
        Assert.Single(_sent, p => p.Envelope.ModuleId == FileAuditPolicy.ModuleId);

        _clock.Now = _clock.Now.AddMinutes(1);
        await runtime.RunCycleAsync(CancellationToken.None);
        var attempts = _sent.Where(p => p.Envelope.ModuleId == FileAuditPolicy.ModuleId).ToArray();
        Assert.Equal(2, attempts.Length);
        Assert.All(attempts, packet => Assert.Equal(fileAudit.ToCanonical(), packet.ToCanonical()));
    }

    [Fact]
    public async Task LostReceiptStopsFastRetryAndRestartResendsTheSamePacketBeforeContinuing()
    {
        var source = new Backlog(10000, 0);
        var runtime = Runtime(source);
        Assert.Null((await runtime.RunCycleAsync(CancellationToken.None)).ErrorCode);
        Assert.True(runtime.ContinueImmediately);
        _loseReceipt = true;
        var failed = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.True(failed.DeliveryFailed);
        Assert.Equal(0, failed.Captured);
        Assert.False(runtime.ContinueImmediately);
        var unacknowledged = Assert.Single(_sent).ToCanonical();
        runtime.Dispose(); _runtime = null; _loseReceipt = false;
        runtime = Runtime(source);
        Assert.Null((await runtime.RunCycleAsync(CancellationToken.None)).ErrorCode);
        Assert.Equal(unacknowledged, _sent[1].ToCanonical());
        Assert.True(runtime.ContinueImmediately);
    }

    [Theory]
    [InlineData("paused")]
    [InlineData("drain")]
    [InlineData("disabled")]
    public async Task ChangedPolicyStopsCatchUpBeforeReadingAgain(string state)
    {
        var source = new Backlog(10000, 0);
        var runtime = Runtime(source);
        await runtime.RunCycleAsync(CancellationToken.None);
        Assert.True(runtime.ContinueImmediately);
        var reads = source.Reads;
        if (state == "disabled")
            foreach (var channel in DcCursor.Channels)
                _assignment["assigned_modules"]![0]!["config"]!["channels"]![channel] = false;
        else _assignment["collection_policy"]!["state"] = state;
        var status = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(status.ErrorCode);
        Assert.Equal(0, status.Captured);
        Assert.False(runtime.ContinueImmediately);
        Assert.Equal(reads, source.Reads);
        if (state == "disabled") return;

        _assignment["collection_policy"]!["state"] = "active";
        var resumed = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Null(resumed.ErrorCode);
        Assert.Equal(16, resumed.Captured);
    }

    [Theory]
    [InlineData(24, 720, 684)]
    [InlineData(8, 1200, 1124)]
    public async Task DcDefaultQuotaAllowsMeasuredServerCapacityWithoutPausingCatchUp(int batchSize, int packets, int serverPacketsPerMinute)
    {
        // Both the usual packet and a smaller packet must exceed measured server capacity.
        int events = batchSize * packets;
        _assignment["assigned_modules"]![0]!["config"]!["batch_size"] = batchSize;
        _assignment["collection_policy"]!["rate_limit_per_minute"] = AdDcConfig.DefaultRateLimitPerMinute;
        var runtime = Runtime(new Backlog(events, 0));
        for (int cycle = 0; cycle < 100 && _sent.Sum(p => p.Envelope.RecordCount) < events; cycle++) {
            var status = await runtime.RunCycleAsync(CancellationToken.None);
            Assert.Null(status.ErrorCode); Assert.False(status.DeliveryFailed);
            if (_sent.Sum(p => p.Envelope.RecordCount) < events) Assert.True(runtime.ContinueImmediately);
        }
        Assert.Equal(Helpers.Now, _clock.Now);
        Assert.True(_sent.Count > serverPacketsPerMinute);
        Assert.Equal(Enumerable.Range(1, events).Select(id => (long)id),
            _sent.SelectMany(p => p.Payload["records"]!.AsArray()).Select(r => r!["record_id"]!.GetValue<long>()));
        Assert.Equal(Enumerable.Range(1, _sent.Count).Select(n => (long)n), _sent.Select(p => p.Envelope.Sequence));
    }

    [Fact]
    public async Task ExplicitDeliveryRateLimitStillAppliesDuringCatchUp()
    {
        var source = new Backlog(10000, 0);
        _assignment["collection_policy"]!["rate_limit_per_minute"] = 2;
        var runtime = Runtime(source);
        await runtime.RunCycleAsync(CancellationToken.None);
        var limited = await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Equal(2, limited.Captured);
        Assert.Equal(16, limited.Pending);
        Assert.Equal(2, _sent.Count);
        Assert.False(runtime.ContinueImmediately);
        await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Equal(2, _sent.Count);
        _clock.Now = _clock.Now.AddMinutes(1);
        await runtime.RunCycleAsync(CancellationToken.None);
        Assert.Equal(4, _sent.Count);
    }
}
