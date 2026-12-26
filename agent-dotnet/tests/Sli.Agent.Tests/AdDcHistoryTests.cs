using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Agent.Service;
using Sli.Agent.Tests.Support;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class AdDcHistoryTests : IDisposable
{
    private static readonly EventCatalog Catalog = EventCatalog.Load();
    private readonly string _directory = Helpers.TempDirectory();
    private readonly System.Security.Cryptography.ECDsa _key = Helpers.NewKey();

    public void Dispose()
    {
        _key.Dispose();
        Directory.Delete(_directory, recursive: true);
    }

    private static JsonObject LiveConfig(JsonObject? extra = null)
    {
        var config = new JsonObject
        {
            ["source_name"] = "fixture-dc",
            ["connect_address"] = "fixture-endpoint",
            ["channels"] = new JsonObject
            {
                ["Security"] = true,
                ["System"] = false,
                ["Directory Service"] = false,
            },
        };
        foreach (var (key, value) in extra ?? []) config[key] = value?.DeepClone();
        return config;
    }

    private static JsonObject HistoryConfig(string beforeUtc = "2026-10-08T00:00:00Z", JsonObject? extra = null)
    {
        var config = LiveConfig(extra);
        config["history_before_utc"] = beforeUtc;
        return config;
    }

    private static JsonObject PolicyBody(JsonArray modules, int controlBatchSize = 32) => new()
    {
        ["agent_id"] = Helpers.AgentId,
        ["policy_revision"] = 1,
        ["collection_policy"] = new JsonObject
        {
            ["state"] = "active",
            ["interval_seconds"] = 60,
            ["batch_size"] = controlBatchSize,
            ["rate_limit_per_minute"] = 120,
        },
        ["assigned_modules"] = modules,
    };

    private static string EventXmlRow(long recordId, string channel = "Security", DateTimeOffset? timeCreated = null, int eventId = 4624, string provider = "Microsoft-Windows-Security-Auditing")
    {
        var stamp = Iso8601.Format(timeCreated ?? new DateTimeOffset(2026, 10, 7, 0, 0, 0, TimeSpan.Zero));
        return $"<Event xmlns='{EventXml.Namespace}'><System><Provider Name='{provider}'/><EventID>{eventId}</EventID>"
            + $"<EventRecordID>{recordId}</EventRecordID><Channel>{channel}</Channel><Computer>dc1.example.test</Computer>"
            + $"<TimeCreated SystemTime='{stamp}'/></System><EventData><Data Name='A'>v</Data></EventData></Event>";
    }

    [Fact]
    public void PolicyParsesHistoryConfigCapsBatchSizeAndReportsSupportedModule()
    {
        var modules = new JsonArray(
            new JsonObject { ["module_id"] = AdDcModule.ModuleId, ["enabled"] = true, ["config"] = LiveConfig() },
            new JsonObject
            {
                ["module_id"] = FilePacketQueue.HistoryModuleId,
                ["enabled"] = true,
                ["config"] = HistoryConfig(extra: new JsonObject { ["batch_size"] = 32, ["initial_read_hours"] = 24 }),
            });

        var capped4 = AgentPolicy.Parse(PolicyBody(modules, controlBatchSize: 32), Helpers.AgentId, Catalog);
        Assert.NotNull(capped4.AdDc);
        Assert.NotNull(capped4.AdDcHistory);
        Assert.Equal(4, capped4.AdDcHistory!["batch_size"]!.GetValue<int>());
        Assert.Empty(capped4.ModuleErrors());
        var report = capped4.Report("active", reportModules: true);
        Assert.Contains(report["supported_modules"]!.AsArray(), item => item?.ToString() == FilePacketQueue.HistoryModuleId);

        var cappedControl = AgentPolicy.Parse(PolicyBody((JsonArray)modules.DeepClone(), controlBatchSize: 2), Helpers.AgentId, Catalog);
        Assert.Equal(2, cappedControl.AdDcHistory!["batch_size"]!.GetValue<int>());

        var configSmall = (JsonArray)modules.DeepClone();
        configSmall[1]!["config"]!["batch_size"] = 3;
        var cappedConfig = AgentPolicy.Parse(PolicyBody(configSmall, controlBatchSize: 32), Helpers.AgentId, Catalog);
        Assert.Equal(3, cappedConfig.AdDcHistory!["batch_size"]!.GetValue<int>());
    }

    [Fact]
    public void PolicyIgnoresHistoryWithoutAnEnabledLiveModule()
    {
        var onlyHistory = new JsonArray(
            new JsonObject { ["module_id"] = FilePacketQueue.HistoryModuleId, ["enabled"] = true, ["config"] = HistoryConfig() });
        var policy = AgentPolicy.Parse(PolicyBody(onlyHistory), Helpers.AgentId, Catalog);
        Assert.Null(policy.AdDc);
        Assert.Null(policy.AdDcHistory);
        Assert.Empty(policy.ModuleErrors());

        var disabledLive = new JsonArray(
            new JsonObject { ["module_id"] = AdDcModule.ModuleId, ["enabled"] = false, ["config"] = LiveConfig() },
            new JsonObject { ["module_id"] = FilePacketQueue.HistoryModuleId, ["enabled"] = true, ["config"] = HistoryConfig() });
        var policyDisabledLive = AgentPolicy.Parse(PolicyBody(disabledLive), Helpers.AgentId, Catalog);
        Assert.Null(policyDisabledLive.AdDc);
        Assert.Null(policyDisabledLive.AdDcHistory);
        Assert.Empty(policyDisabledLive.ModuleErrors());
    }

    [Theory]
    [InlineData("missing_before")]
    [InlineData("bad_before")]
    [InlineData("non_utc_before")]
    [InlineData("bad_hours")]
    [InlineData("unknown_field")]
    public void InvalidHistoryConfigDoesNotStopLiveCollectionAndReportsModuleError(string kind)
    {
        var history = HistoryConfig();
        switch (kind)
        {
            case "missing_before": history.Remove("history_before_utc"); break;
            case "bad_before": history["history_before_utc"] = "not-a-timestamp"; break;
            case "non_utc_before": history["history_before_utc"] = "2026-10-08T00:00:00+02:00"; break;
            case "bad_hours": history["initial_read_hours"] = "yesterday"; break;
            case "unknown_field": history["unexpected"] = 1; break;
        }
        var modules = new JsonArray(
            new JsonObject { ["module_id"] = FilePacketQueue.HistoryModuleId, ["enabled"] = true, ["config"] = history },
            new JsonObject { ["module_id"] = AdDcModule.ModuleId, ["enabled"] = true, ["config"] = LiveConfig() });

        var policy = AgentPolicy.Parse(PolicyBody(modules), Helpers.AgentId, Catalog);
        Assert.NotNull(policy.AdDc);
        Assert.Null(policy.AdDcHistory);
        Assert.Equal("agent_ad_dc_config_invalid", policy.ModuleErrors()[FilePacketQueue.HistoryModuleId]?.GetValue<string>());
    }

    [Fact]
    public void BoundsUseHistoryBeforeUtcAndInitialReadHoursAndNeverNow()
    {
        const string before = "2026-10-08T00:00:00Z";
        var farFutureNow = new DateTimeOffset(2030, 1, 1, 12, 0, 0, TimeSpan.Zero);

        var source24 = new ScriptedSource { Script = new JsonObject { ["mode"] = "rows", ["rows"] = new JsonArray(new JsonObject { ["xml"] = EventXmlRow(1), ["bookmark"] = "b1" }) } };
        var module24 = new AdDcModule(Helpers.HostId, AdDcConfig.ParseHistory(HistoryConfig(before, new JsonObject { ["initial_read_hours"] = 24 }), Catalog), source24, Catalog, history: true);
        var sample24 = module24.Collect(null, farFutureNow).Sample!;
        var progress24 = DcCursor.Parse(sample24.CursorAfter).Progress["Security"];
        Assert.Equal(before, progress24.BeforeUtc);
        Assert.Equal("2026-10-07T00:00:00+00:00", progress24.SinceUtc);
        Assert.Contains("\"before_utc\":\"2026-10-08T00:00:00Z\"", source24.Calls[0].Cursor);
        Assert.Contains("\"since_utc\":\"2026-10-07T00:00:00+00:00\"", source24.Calls[0].Cursor);

        var sourceAll = new ScriptedSource { Script = new JsonObject { ["mode"] = "rows", ["rows"] = new JsonArray(new JsonObject { ["xml"] = EventXmlRow(1), ["bookmark"] = "b1" }) } };
        var moduleAll = new AdDcModule(Helpers.HostId, AdDcConfig.ParseHistory(HistoryConfig(before, new JsonObject { ["initial_read_hours"] = "all" }), Catalog), sourceAll, Catalog, history: true);
        var sampleAll = moduleAll.Collect(null, farFutureNow).Sample!;
        var progressAll = DcCursor.Parse(sampleAll.CursorAfter).Progress["Security"];
        Assert.Equal(before, progressAll.BeforeUtc);
        Assert.Null(progressAll.SinceUtc);
        Assert.DoesNotContain("since_utc", sourceAll.Calls[0].Cursor);
    }

    [Fact]
    public void CompletionSkipsFinishedChannelsStopsWhenAllCompleteAndReadErrorIsNotCompletion()
    {
        var channels = new JsonObject
        {
            ["Security"] = true,
            ["System"] = true,
            ["Directory Service"] = false,
        };
        var source = new ScriptedSource();
        var module = new AdDcModule(Helpers.HostId, AdDcConfig.ParseHistory(HistoryConfig(extra: new JsonObject { ["channels"] = channels }), Catalog), source, Catalog, history: true);

        // Read error on Security is NOT completion.
        source.Script = new JsonObject { ["mode"] = "error" };
        var errResult = module.Collect(null, Helpers.Now);
        Assert.Null(errResult.CatchUpChannel);
        var errSample = errResult.Sample!;
        Assert.Equal(FilePacketQueue.HistoryModuleId, errSample.ModuleId);
        Assert.Equal("gap", errSample.ContinuityState);
        Assert.Equal("agent_ad_dc_read_failed", errSample.Payload["context"]!["ad_dc"]!["read_error"]!.GetValue<string>());
        var errProgress = DcCursor.Parse(errSample.CursorAfter).Progress["Security"];
        Assert.Null(errProgress.Complete);
        Assert.Equal("2026-10-08T00:00:00Z", errProgress.BeforeUtc);

        // System has 0 rows -> marked complete.
        source.Script = new JsonObject { ["mode"] = "rows", ["rows"] = new JsonArray() };
        var pos = new CapturedPosition(errSample.Generation, errSample.CursorAfter);
        var sysDone = module.Collect(pos, Helpers.Now).Sample!;
        Assert.Equal("System", sysDone.Payload["header"]!["channel"]!.GetValue<string>());
        Assert.Empty(sysDone.Payload["records"]!.AsArray());
        Assert.True(DcCursor.Parse(sysDone.CursorAfter).Progress["System"].Complete);

        // Security still active, returns 1 row then 0 rows; System is skipped.
        pos = new CapturedPosition(sysDone.Generation, sysDone.CursorAfter);
        source.Script = new JsonObject { ["mode"] = "rows", ["rows"] = new JsonArray(new JsonObject { ["xml"] = EventXmlRow(10), ["bookmark"] = "b10" }) };
        var secRow = module.Collect(pos, Helpers.Now);
        Assert.Null(secRow.CatchUpChannel);
        Assert.Equal("Security", secRow.Sample!.Payload["header"]!["channel"]!.GetValue<string>());
        Assert.Null(DcCursor.Parse(secRow.Sample.CursorAfter).Progress["Security"].Complete);

        pos = new CapturedPosition(secRow.Sample.Generation, secRow.Sample.CursorAfter);
        source.Script = new JsonObject { ["mode"] = "rows", ["rows"] = new JsonArray() };
        var secDone = module.Collect(pos, Helpers.Now).Sample!;
        Assert.Equal("Security", secDone.Payload["header"]!["channel"]!.GetValue<string>());
        Assert.True(DcCursor.Parse(secDone.CursorAfter).Progress["Security"].Complete);
        Assert.True(DcCursor.Parse(secDone.CursorAfter).Progress["System"].Complete);

        // All channels complete: Collect returns no sample and does not call source.Read.
        var readsBefore = source.Calls.Count;
        pos = new CapturedPosition(secDone.Generation, secDone.CursorAfter);
        Assert.Null(module.Collect(pos, Helpers.Now).Sample);
        Assert.Equal(readsBefore, source.Calls.Count);

        // Repeat/channel override is rejected in history mode.
        Assert.Equal("agent_ad_dc_channel_invalid", Assert.Throws<AgentException>(() => module.Collect(null, Helpers.Now, "Security")).Code);
    }

    [Fact]
    public void BookmarkRecoveryKeepsBeforeUtcAndDoesNotTouchLiveSessionsOrLocalController()
    {
        var controllerCalled = false;
        var sessions = new DcLogonSessions();
        var source = new ScriptedSource
        {
            Script = new JsonObject
            {
                ["mode"] = "rows",
                ["rows"] = new JsonArray(new JsonObject { ["xml"] = EventXmlRow(1), ["bookmark"] = "b1" }),
            },
        };
        var module = new AdDcModule(Helpers.HostId, AdDcConfig.ParseHistory(HistoryConfig(), Catalog), source, Catalog,
            localController: () => { controllerCalled = true; return new LocalController("S-1-5-21-100000001-200000002-300000003-1000", "dc1.example.test", "EXAMPLE"); },
            sessions: sessions, history: true);

        var first = module.Collect(null, Helpers.Now).Sample!;
        source.Script = new JsonObject
        {
            ["mode"] = "recovered",
            ["rows"] = new JsonArray(new JsonObject { ["xml"] = EventXmlRow(2), ["bookmark"] = "b2" }),
        };
        var recovered = module.Collect(new CapturedPosition(first.Generation, first.CursorAfter), Helpers.Now).Sample!;
        Assert.True(recovered.Payload["context"]!["ad_dc"]!["bookmark_recovered"]!.GetValue<bool>());
        Assert.Equal("2026-10-08T00:00:00Z", DcCursor.Parse(recovered.CursorAfter).Progress["Security"].BeforeUtc);
        Assert.False(controllerCalled);
    }

    [Fact]
    public void HistorySkipsOptionalChannels()
    {
        var channels = new JsonObject();
        foreach (var ch in DcCursor.SupportedChannels) channels[ch] = ch is "Security" or DcCursor.Laps or DcCursor.DnsAudit;
        var source = new ScriptedSource { Script = new JsonObject { ["mode"] = "rows", ["rows"] = new JsonArray() } };
        var module = new AdDcModule(Helpers.HostId, AdDcConfig.ParseHistory(HistoryConfig(extra: new JsonObject { ["channels"] = channels }), Catalog), source, Catalog, history: true);

        var first = module.Collect(null, Helpers.Now).Sample!;
        Assert.Equal("Security", first.Payload["header"]!["channel"]!.GetValue<string>());
        Assert.Null(module.Collect(new CapturedPosition(first.Generation, first.CursorAfter), Helpers.Now).Sample);
        Assert.Single(source.Calls);
        Assert.Equal("Security", source.Calls[0].Channel);
    }

    [Fact]
    public void RuntimeHandoffAcceptsHistoryCursor()
    {
        var cursor = new Cursor("bookmark", "{\"channels\":{\"Security\":{\"before_utc\":\"2026-10-08T00:00:00Z\",\"bookmark\":\"b1\",\"generation\":\"" + Helpers.HostId + "\",\"record_id\":1}},\"next\":1}");
        var handoff = RuntimeHandoff.Parse(new JsonObject
        {
            ["source_host_id"] = Helpers.HostId,
            ["cursors"] = new JsonObject
            {
                [FilePacketQueue.HistoryModuleId] = new JsonObject
                {
                    ["generation"] = Helpers.HostId,
                    ["cursor_after"] = cursor.ToJson(),
                },
            },
        })!;
        Assert.Equal(new CapturedPosition(Helpers.HostId, cursor), handoff.Position(FilePacketQueue.HistoryModuleId));
    }

    [Fact]
    public void HistoryWithAllMatchesServerValidatorVectorsByteForByte()
    {
        var vectorsPath = FindServerHistoryVectors();
        var vectors = JsonNode.Parse(File.ReadAllText(vectorsPath))!.AsArray();
        Assert.True(vectors.Count >= 2);

        foreach (var entry in vectors)
        {
            var vector = entry!.AsObject();
            var policyJson = vector["policy"]!.AsObject();
            var expectedSample = vector["sample"]!.AsObject();
            var expectedRecords = expectedSample["payload"]!["records"]!.AsArray();

            var config = AdDcConfig.ParseHistory(policyJson, Catalog);
            Assert.Equal(CanonicalJson.Serialize(policyJson), CanonicalJson.Serialize(config.ToJson()));

            var rows = new JsonArray();
            foreach (var rec in expectedRecords)
            {
                rows.Add(new JsonObject
                {
                    ["xml"] = rec!["payload"]!["xml"]!.GetValue<string>(),
                    ["bookmark"] = "bookmark",
                });
            }
            var source = new ScriptedSource { Script = new JsonObject { ["mode"] = "rows", ["rows"] = rows } };
            var hostId = expectedSample["source_instance_id"]!.GetValue<string>();
            var module = new AdDcModule(hostId, config, source, Catalog, history: true);
            var observedAt = Iso8601.ParseUtc(expectedSample["payload"]!["header"]!["observed_at_utc"]!.GetValue<string>());

            var result = module.Collect(null, observedAt);
            Assert.Null(result.CatchUpChannel);
            var sample = result.Sample!;
            Assert.Equal(expectedSample["module_id"]!.GetValue<string>(), sample.ModuleId);
            Assert.Equal(expectedSample["source_instance_id"]!.GetValue<string>(), sample.SourceInstanceId);
            Assert.Equal(expectedSample["channel"]!.GetValue<string>(), sample.Channel);
            Assert.Equal(expectedSample["generation"]!.GetValue<string>(), sample.Generation);
            Assert.Equal(CanonicalJson.Serialize(expectedSample["cursor_before"]), CanonicalJson.Serialize(sample.CursorBefore.ToJson()));
            Assert.Equal(CanonicalJson.Serialize(expectedSample["cursor_after"]), CanonicalJson.Serialize(sample.CursorAfter.ToJson()));
            Assert.Equal(CanonicalJson.Serialize(expectedSample["payload"]), CanonicalJson.Serialize(sample.Payload));
            Assert.Equal(expectedSample["module_version"]!.GetValue<string>(), sample.ModuleVersion);
            Assert.Equal(expectedSample["policy_revision"]!.GetValue<string>(), sample.PolicyRevision);
            Assert.Equal(expectedSample["continuity_state"]!.GetValue<string>(), sample.ContinuityState);
            Assert.Equal(expectedSample["filtered_count"]!.GetValue<long>(), sample.FilteredCount);
            Assert.Equal(expectedSample["lost_count"]?.GetValue<long>(), sample.LostCount);
        }
    }

    private static string FindServerHistoryVectors()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "server-dotnet", "tests", "Sli.Server.Tests", "Agents", "ad-dc-history-vectors.json");
            if (File.Exists(candidate)) return candidate;
            dir = dir.Parent;
        }
        throw new FileNotFoundException("Could not locate ad-dc-history-vectors.json");
    }
}

// Run only the scheduling code used after check-in. No service, native event source, physical spool or HTTP client.
public sealed class DcHistoryScheduleTests
{
    private const string History = FilePacketQueue.HistoryModuleId;
    private const string Live = AdDcModule.ModuleId;
    private static readonly EventCatalog Catalog = EventCatalog.Load();

    private sealed class ManualClock : TimeProvider
    {
        private DateTimeOffset _now = Helpers.Now;
        private Alarm? _alarm;
        internal bool TimerActive => _alarm is not null;
        internal DateTimeOffset Now
        {
            get => _now;
            set
            {
                _now = value;
                _alarm?.FireIfDue();
            }
        }
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            Assert.Null(_alarm);
            _alarm = new Alarm(this, callback, state);
            _alarm.Change(dueTime, period);
            return _alarm;
        }

        private sealed class Alarm(ManualClock clock, TimerCallback callback, object? state) : ITimer
        {
            private DateTimeOffset? _due;
            public bool Change(TimeSpan dueTime, TimeSpan period)
            {
                Assert.Equal(Timeout.InfiniteTimeSpan, period);
                _due = dueTime == Timeout.InfiniteTimeSpan ? null : clock.Now + dueTime;
                return true;
            }
            public void FireIfDue()
            {
                if (_due is null || clock.Now < _due) return;
                _due = null;
                callback(state);
            }
            public void Dispose() => clock._alarm = null;
            public ValueTask DisposeAsync() { Dispose(); return ValueTask.CompletedTask; }
        }
        public override DateTimeOffset GetUtcNow() => Now;
        public override long GetTimestamp() => Now.UtcTicks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
    }

    private sealed class Source : IEventLogSource
    {
        internal int Old = 100;
        internal int Fresh;
        internal int HistoryReads;
        internal Action? OnHistoryRead;
        internal DateTimeOffset FreshAt = Helpers.Now;

        public SourceBatch Read(string channel, ChannelProgress progress, int limit)
        {
            bool history = progress.BeforeUtc is not null;
            if (history)
            {
                HistoryReads++;
                OnHistoryRead?.Invoke();
            }
            long last = progress.RecordId ?? 0;
            int count = (int)Math.Clamp((history ? Old : Fresh) - last, 0, limit);
            string stamp = Iso8601.Format(history ? Helpers.Now.AddHours(-2) : FreshAt);
            return new SourceBatch(Enumerable.Range(1, count).Select(index =>
            {
                long id = last + index;
                string xml = $"<Event xmlns='{EventXml.Namespace}'><System><Provider Name='Microsoft-Windows-Security-Auditing'/>"
                    + $"<EventID>4624</EventID><EventRecordID>{id}</EventRecordID><Channel>{channel}</Channel>"
                    + $"<Computer>dc.example.test</Computer><TimeCreated SystemTime='{stamp}'/></System>"
                    + "<EventData><Data Name='A'>test</Data></EventData></Event>";
                return new EventRow(xml, "bookmark-" + id, id);
            }).ToArray());
        }
    }

    private sealed class MemoryQueue : IPacketQueue, IPacketSigner
    {
        private readonly List<SignedPacket> _pending = [];
        private readonly Dictionary<string, Envelope> _last = [];
        private int _id;
        public long MaxBytes { get; set; } = long.MaxValue;

        public byte[] Sign(ReadOnlySpan<byte> message) => [1];
        public CapturedPosition? Captured(string moduleId) => _last.TryGetValue(moduleId, out var value)
            ? new CapturedPosition(value.Generation, value.CursorAfter) : null;
        public SignedPacket Capture(IPacketSigner signer, string agentId, Sample sample, DateTimeOffset now)
        {
            OnCapture?.Invoke();
            long sequence = (_last.GetValueOrDefault(sample.ModuleId)?.Sequence ?? 0) + 1;
            var packet = Packets.Make(signer, agentId, sequence, sample, now,
                () => new Guid(++_id, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1));
            _last[sample.ModuleId] = packet.Envelope;
            _pending.Add(packet);
            return packet;
        }
        internal Action? OnCapture;
        internal Action? OnPending;
        internal Action? OnPrepare;
        internal Action? OnAcknowledge;
        public IReadOnlyList<SignedPacket> Pending()
        {
            OnPending?.Invoke();
            return _pending.ToArray();
        }
        public SignedPacket PrepareDelivery(SignedPacket packet, IPacketSigner? signer)
        {
            OnPrepare?.Invoke();
            return packet;
        }
        public SignedPacket? RestampFileAudit(SignedPacket packet, JsonNode? receipt, IPacketSigner signer) =>
            throw new InvalidOperationException();
        public void RetryWorkstation(SignedPacket packet, JsonNode? receipt, string? revision, IPacketSigner signer) =>
            throw new InvalidOperationException();
        public bool Acknowledge(SignedPacket packet, JsonNode? receipt)
        {
            OnAcknowledge?.Invoke();
            Assert.Same(_pending.First(p => p.Envelope.ModuleId == packet.Envelope.ModuleId), packet);
            return Receipt.IsDeliveryProof(packet.Envelope, receipt) && _pending.Remove(packet);
        }
    }

    private readonly ManualClock _clock = new();
    private readonly Source _reader = new();
    private readonly MemoryQueue _queue = new();
    private readonly Queue<DateTimeOffset> _attempts = new();
    private readonly FakeServer _transport = new();
    private readonly PacketDelivery _delivery;

    public DcHistoryScheduleTests() => _delivery = new PacketDelivery(_queue, _transport);

    private static AgentPolicy Policy(int batch = 32, int moduleBatch = 32, int rate = 120, bool history = true,
        int interval = 120)
    {
        static JsonObject Config(int size) => new()
        {
            ["source_name"] = "dc.example.test", ["connect_address"] = "test",
            ["batch_size"] = size, ["initial_read_hours"] = 1,
            ["channels"] = new JsonObject { ["Security"] = true, ["System"] = false, ["Directory Service"] = false }
        };
        var old = Config(moduleBatch);
        old["history_before_utc"] = Iso8601.Format(Helpers.Now.AddHours(-1));
        old["initial_read_hours"] = "all";
        return AgentPolicy.Parse(new JsonObject
        {
            ["agent_id"] = Helpers.AgentId, ["policy_revision"] = 1,
            ["collection_policy"] = new JsonObject
            {
                ["state"] = "active", ["interval_seconds"] = interval, ["batch_size"] = batch, ["rate_limit_per_minute"] = rate
            },
            ["assigned_modules"] = new JsonArray(
                new JsonObject { ["module_id"] = Live, ["enabled"] = true, ["config"] = Config(batch) },
                new JsonObject { ["module_id"] = History, ["enabled"] = history, ["config"] = old })
        }, Helpers.AgentId, Catalog);
    }

    private (int Count, bool Immediate) Capture(AgentPolicy policy)
    {
        int captured = 0;
        var history = new AdDcModule(Helpers.HostId, AdDcConfig.ParseHistory(policy.AdDcHistory, Catalog),
            _reader, Catalog, history: true);
        var (complete, wait) = DcHistorySchedule.Capture(DcHistorySchedule.Budget(policy, _queue), history, _queue,
            _queue, Helpers.AgentId, _queue.Captured, _clock, _clock.GetTimestamp(), CancellationToken.None, ref captured);
        return (captured, DcHistorySchedule.ContinueImmediately(policy, true, _attempts.Count, wait, false, complete, false, _queue.Pending()));
    }

    private SignedPacket ObserveLive(AgentPolicy policy)
    {
        var live = new AdDcModule(Helpers.HostId, AdDcConfig.Parse(policy.AdDc, Catalog), _reader, Catalog);
        var sample = live.Collect(_queue.Captured(Live), _clock.Now).Sample!;
        return _queue.Capture(_queue, Helpers.AgentId, sample, _clock.Now);
    }

    private DcHistorySchedule.LastObservation _last;

    private Task<DeliveryResult> Deliver(AgentPolicy policy, PacketDelivery? delivery = null,
        TimeSpan fileAuditTime = default, CancellationToken token = default, TimeSpan lateBy = default) =>
        DcHistorySchedule.DeliverAsync(delivery ?? _delivery, policy, _attempts, _clock.Now, _clock, token,
            last: _last, fileAuditTime: fileAuditTime, lateBy: lateBy);

    [Fact]
    public Task LiveDeadlineWithoutHistory() => CheckLiveDeadline(history: false);

    [Fact]
    public Task LiveDeadlineWithHeldHistory() => CheckLiveDeadline(history: true);

    private (int Count, bool Immediate, bool Complete, bool Wait) Turn(DcHistorySchedule.HistoryRead reader,
        AgentPolicy policy, IEventLogSource source, CancellationToken token = default, long? started = null, Action? beforeSchedule = null)
    {
        reader.Reconcile(policy, _queue, Helpers.AgentId, Helpers.HostId);
        int captured = 0;
        var module = new AdDcModule(Helpers.HostId, AdDcConfig.ParseHistory(policy.AdDcHistory, Catalog),
            source, Catalog, history: true);
        var (complete, wait) = DcHistorySchedule.Capture(DcHistorySchedule.Budget(policy, _queue), module,
            _queue, _queue, Helpers.AgentId, _queue.Captured, _clock, started ?? _clock.GetTimestamp(), token,
            ref captured, reader);
        beforeSchedule?.Invoke();
        var immediate = DcHistorySchedule.ContinueImmediately(policy, true, _attempts.Count, wait, false,
            complete, false, _queue.Pending(), reader);
        return (captured, immediate, complete, wait);
    }

    private sealed class Barrier
    {
        internal readonly TaskCompletionSource Entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal void Hold()
        {
            Entered.TrySetResult();
            Release.Task.GetAwaiter().GetResult();
        }
    }

    private async Task CheckLiveDeadline(bool history)
    {
        var policy = Policy(history: history, interval: 60);
        var interval = TimeSpan.FromSeconds(policy.Control.IntervalSeconds);
        var due = Helpers.Now + interval;
        _reader.FreshAt = due.AddSeconds(-1);
        var barrier = new Barrier();
        var source = new Source { Old = 0, OnHistoryRead = barrier.Hold };
        using var reader = new DcHistorySchedule.HistoryRead();
        TimeSpan? observed = null, delivered = null;
        try
        {
            // The real delivery, collection and delay decisions. History stays held past the second delivery.
            for (int turn = 0; turn < 8; turn++)
            {
                await Deliver(policy);
                if (_transport.Posted.Contains((Live, 2L)))
                {
                    delivered = _clock.Now - Helpers.Now;
                    break;
                }
                if (_last.At is null || _clock.Now - _last.At.Value >= interval)
                {
                    if (_clock.Now >= _reader.FreshAt) _reader.Fresh = 1;
                    var packet = ObserveLive(policy);
                    if (packet.Envelope.RecordCount == 1) observed = _clock.Now - Helpers.Now;
                    _last = new(_clock.Now, policy.Revision, DcHistorySchedule.CapturePolicy(policy), false);
                }
                bool immediate = policy.AdDcHistory is null
                    ? DcHistorySchedule.ContinueImmediately(policy, true, _attempts.Count, false, false, false, false, _queue.Pending())
                    : Turn(reader, policy, source).Immediate;
                if (history && turn == 0)
                {
                    Assert.NotNull(reader.Completion);
                    await Task.WhenAny(reader.Completion, barrier.Entered.Task);
                    Assert.True(barrier.Entered.Task.IsCompleted);
                }
                if (!immediate)
                    _clock.Now += WorkerDelay.Calculate(policy.Control.IntervalSeconds, 0, null, TimeSpan.Zero, TimeSpan.Zero);
            }
            Assert.Equal(history ? 1 : 0, source.HistoryReads);
            Assert.Equal(history, reader.Completion is { IsCompleted: false });
            Assert.Equal([1L, 2L], _transport.Posted.Where(p => p.Module == Live).Select(p => p.Sequence));
            Assert.Equal(interval, observed);
            Assert.Equal(interval, delivered);
            Assert.Null(_queue.Captured(History));
        }
        finally
        {
            _clock.Now = due.AddSeconds(30);
            barrier.Release.TrySetResult();
        }
        if (history)
        {
            await reader.Completion!;
            Assert.Null(_queue.Captured(History));
            Assert.Equal(1, Turn(reader, policy, source).Count);
        }
    }

    [Fact]
    public async Task CancelDuringHeldHistoryMustNotCommitLateSample()
    {
        using var stop = new CancellationTokenSource();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _reader.OnHistoryRead = () =>
        {
            entered.TrySetResult();
            release.Task.GetAwaiter().GetResult();
        };
        var policy = Policy();
        var module = new AdDcModule(Helpers.HostId, AdDcConfig.ParseHistory(policy.AdDcHistory, Catalog),
            _reader, Catalog, history: true);
        int captured = 0;
        var capture = Task.Run(() => DcHistorySchedule.Capture(DcHistorySchedule.Budget(policy, _queue), module,
            _queue, _queue, Helpers.AgentId, _queue.Captured, _clock, _clock.GetTimestamp(), stop.Token, ref captured));
        bool runningAfterStop;
        try
        {
            await Task.WhenAny(capture, entered.Task);
            stop.Cancel();
            runningAfterStop = !capture.IsCompleted;
        }
        finally
        {
            release.TrySetResult();
            try { await capture; }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        }
        Assert.True(entered.Task.IsCompleted);
        Assert.True(captured == 0 && _queue.Captured(History) is null && _queue.Pending().Count == 0,
            $"Running after stop {runningAfterStop}, captures {captured}, pending {_queue.Pending().Count}");
    }

    [Fact]
    public async Task RetiredReadCannotCommitAfterReplacementOrRemoval()
    {
        using var reader = new DcHistorySchedule.HistoryRead();
        Assert.Equal(1, Capture(Policy(batch: 1)).Count);
        var packet = Assert.Single(_queue.Pending());
        var position = _queue.Captured(History);
        var policy = Policy(batch: 2);
        var barrier = new Barrier();
        var source = new Source { OnHistoryRead = barrier.Hold };
        Assert.Equal(0, Turn(reader, policy, source).Count);
        var old = reader.Completion!;
        try
        {
            await Task.WhenAny(old, barrier.Entered.Task);
            Assert.True(barrier.Entered.Task.IsCompleted);
            var replacement = policy with { Revision = policy.Revision + 1 };
            Assert.Equal(0, Turn(reader, replacement, source).Count);
            reader.Reconcile(Policy(history: false), _queue, Helpers.AgentId, Helpers.HostId);
            // Reapplying the previous assignment cannot revive its old operation.
            Assert.Equal(0, Turn(reader, policy, source).Count);
            Assert.Same(old, reader.Completion);
            Assert.Equal(1, source.HistoryReads);
        }
        finally { barrier.Release.TrySetResult(); }
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => old);
        Assert.Equal(0, Turn(reader, policy, source).Count);
        Assert.NotSame(old, reader.Completion);
        await reader.Completion!;
        Assert.Equal(position, _queue.Captured(History));
        Assert.Same(packet, Assert.Single(_queue.Pending()));
        Assert.Equal(1, Turn(reader, policy, source).Count);
        Assert.Equal([1L, 2L], _queue.Pending().Select(p => p.Envelope.Sequence));
        Assert.Equal(position!.CursorAfter, _queue.Pending()[1].Envelope.CursorBefore);
    }

    [Fact]
    public async Task StopWaitsForRetiringSourceAndPreservesQueuedProgress()
    {
        using var stop = new CancellationTokenSource();
        var barrier = new Barrier();
        var source = new Source { OnHistoryRead = barrier.Hold };
        using var reader = new DcHistorySchedule.HistoryRead();
        var live = ObserveLive(Policy());
        Assert.Equal(0, Turn(reader, Policy(), source, stop.Token).Count);
        var operation = reader.Completion!;
        Task? shutdown = null;
        try
        {
            await Task.WhenAny(operation, barrier.Entered.Task);
            Assert.True(barrier.Entered.Task.IsCompleted);
            stop.Cancel();
            Assert.False(operation.IsCompleted);
            Assert.ThrowsAny<OperationCanceledException>(() => Turn(reader, Policy(), source, stop.Token));
            var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            shutdown = Task.Run(() => { started.SetResult(); reader.Dispose(); });
            await started.Task;
            Assert.False(shutdown.IsCompleted);
        }
        finally
        {
            barrier.Release.TrySetResult();
            if (shutdown is not null) await shutdown;
        }
        Assert.True(operation.IsCanceled);
        Assert.Null(reader.Completion);
        Assert.Null(_queue.Captured(History));
        Assert.Same(live, Assert.Single(_queue.Pending()));
    }

    [Fact]
    public async Task CompletedReadRechecksCursorAndTurnBudgetBeforeCommit()
    {
        using var reader = new DcHistorySchedule.HistoryRead();
        var policy = Policy(batch: 1);
        var source = new Source();
        Assert.Equal(0, Turn(reader, policy, source).Count);
        await reader.Completion!;
        // Simulate a recovered queue checkpoint in the foreground.
        Assert.Equal(1, Capture(policy).Count);
        Assert.Equal(0, Turn(reader, policy, source).Count);
        Assert.Equal(1, (await Deliver(policy)).Attempted);
        var position = _queue.Captured(History);
        Assert.Equal(0, Turn(reader, policy, source).Count);
        await reader.Completion!;
        Assert.Equal(2, source.HistoryReads);
        long start = _clock.GetTimestamp();
        _clock.Now += CaptureRunner.WallBudget;
        Assert.Equal(0, Turn(reader, policy, source, started: start).Count);
        Assert.Empty(_queue.Pending());
        Assert.Equal(1, Turn(reader, policy, source).Count);
        var next = Assert.Single(_queue.Pending());
        Assert.Equal(position!.CursorAfter, next.Envelope.CursorBefore);
        Assert.Equal(2L, next.Envelope.Sequence);
        Assert.Equal(2L, next.Payload["records"]![0]!["record_id"]!.GetValue<long>());
    }

    private sealed class DamagedHistory(int valid) : IEventLogSource
    {
        internal readonly List<string> Attempts = [];
        public SourceBatch Read(string channel, ChannelProgress progress, int limit)
        {
            Attempts.Add($"{progress.Bookmark ?? "start"}/{limit}");
            var good = new Source { Old = valid }.Read(channel, progress with { RecordId = null }, valid);
            EventRow[] rows = [new("<", "opaque-A"), new("<", "opaque-B"), .. good.Rows];
            int offset = progress.Bookmark is null ? 0 : Array.FindIndex(rows, row => row.Bookmark == progress.Bookmark) + 1;
            return new SourceBatch(rows.Skip(offset).Take(limit).ToArray());
        }
    }

    [Fact]
    public async Task RejectedHistoryCaptureDiscardsTheUnsavedBookmark()
    {
        var policy = Policy(batch: 2);
        var rows = new DamagedHistory(2);
        using var reader = new DcHistorySchedule.HistoryRead();
        Assert.Equal(0, Turn(reader, policy, rows).Count);
        await reader.Completion!;
        _queue.OnCapture = () => throw new InvalidOperationException("synthetic rejection");
        Assert.Throws<InvalidOperationException>(() => Turn(reader, policy, rows));
        Assert.Null(reader.Completion);
        Assert.Null(_queue.Captured(History));
        Assert.Empty(_queue.Pending());
        _queue.OnCapture = null;
        Assert.Equal(0, Turn(reader, policy, rows).Count);
        await reader.Completion!;
        Assert.Equal(2, rows.Attempts.Count);
        Assert.Equal(rows.Attempts[0], rows.Attempts[1]);
        Assert.Equal(1, Turn(reader, policy, rows).Count);
        await reader.Completion!;
        Assert.Equal("opaque-B/1", rows.Attempts[2]);
        Assert.Equal(1L, Assert.Single(_queue.Pending()).Envelope.Sequence);
    }

    [Fact]
    public Task DamagedHistoryThenOneValidRecord() => CheckDamagedHistory(1);

    [Fact]
    public Task DamagedHistoryThenTwoValidRecords() => CheckDamagedHistory(2);

    private async Task CheckDamagedHistory(int valid)
    {
        var policy = Policy(batch: 2);
        var referenceRows = new DamagedHistory(valid);
        var module = new AdDcModule(Helpers.HostId, AdDcConfig.ParseHistory(policy.AdDcHistory, Catalog),
            referenceRows, Catalog, history: true);
        var reference = new List<string>();
        CapturedPosition? previous = null;
        static string Describe(JsonObject payload, Cursor after)
        {
            var records = string.Join(",", payload["records"]!.AsArray().Select(row => row!["record_id"]!.ToString()));
            int markers = payload["context"]!["ad_dc"]!["malformed_records"]?.AsArray().Count ?? 0;
            return $"[{records}] +{markers}" + (DcCursor.Parse(after).Progress["Security"].Complete == true ? " end" : "");
        }

        for (int i = 0; i < 6; i++)
        {
            var sample = module.Collect(previous, _clock.Now).Sample;
            if (sample is null) break;
            reference.Add(Describe(sample.Payload, sample.CursorAfter));
            previous = new CapturedPosition(sample.Generation, sample.CursorAfter);
        }

        var asynchronous = new DamagedHistory(valid);
        var actual = new List<string>();
        using var reader = new DcHistorySchedule.HistoryRead();
        bool complete = false;
        var validIds = new List<long>();
        var markersSent = 0;
        var markerSlots = 0;
        var endings = 0;
        long? start = null;
        for (int cycle = 0; cycle < 7 && !complete; cycle++)
        {
            await Deliver(policy);
            var turn = Turn(reader, policy, asynchronous);
            complete = turn.Complete;
            foreach (var packet in _queue.Pending())
            {
                var envelope = packet.Envelope;
                var records = packet.Payload["records"]!.AsArray();
                var markers = packet.Payload["context"]!["ad_dc"]!["malformed_records"]?.AsArray();
                var progress = DcCursor.Parse(envelope.CursorAfter).Progress["Security"];
                Assert.Equal(0, endings);
                Assert.True(records.Count + envelope.FilteredCount <= policy.Control.BatchSize);
                Assert.Equal((long)(markers?.Count ?? 0), envelope.FilteredCount);
                if (markers is not null)
                    Assert.All(markers, marker => Assert.Null(marker!["record_id"]));
                if (progress.Complete == true)
                {
                    endings++;
                    Assert.Empty(records);
                    Assert.Equal(0L, envelope.FilteredCount);
                }
                if (progress.RecordId is long last && (start is null || last > start))
                {
                    // Every advance must come from a genuine fixture event. The server
                    // only permits markers on advancing packets within the batch limit.
                    Assert.Equal(records.Last()!["record_id"]!.GetValue<long>(), last);
                    markerSlots += policy.Control.BatchSize - records.Count;
                }
                else Assert.Equal(0L, envelope.FilteredCount);
                start = progress.RecordId;
                validIds.AddRange(records.Select(row => row!["record_id"]!.GetValue<long>()));
                markersSent += markers?.Count ?? 0;
                actual.Add(Describe(packet.Payload, envelope.CursorAfter));
            }
            if (reader.Completion is { } work) await work;
        }
        Assert.True(complete && reference.SequenceEqual(actual) && referenceRows.Attempts.SequenceEqual(asynchronous.Attempts),
            $"Serial reads {string.Join(", ", referenceRows.Attempts)} => {string.Join(", ", reference)}. " +
            $"Cycle reads {string.Join(", ", asynchronous.Attempts)} => {string.Join(", ", actual)}, complete={complete}.");
        Assert.Equal(Enumerable.Range(1, actual.Count).Select(n => (long)n), _transport.Posted.Select(p => p.Sequence));
        Assert.Equal(Enumerable.Range(1, valid).Select(n => (long)n), validIds);
        Assert.Equal(1, endings);
        Assert.Equal(Math.Min(2, markerSlots), markersSent);
        if (valid == 1) Assert.True(markerSlots < 2, "A second marker needs another verified advance or a different contract.");
        else Assert.Equal(2, markersSent);
    }

    [Fact]
    public async Task ReplacedHistoryCannotCarryAnOpaqueBookmarkIntoANewAssignment()
    {
        var policy = Policy(batch: 2);
        var damaged = new DamagedHistory(2);
        using var reader = new DcHistorySchedule.HistoryRead();
        Assert.Equal(0, Turn(reader, policy, damaged).Count);
        await reader.Completion!;
        Assert.Equal(1, Turn(reader, policy, damaged).Count);
        await reader.Completion!;
        var original = Assert.Single(_queue.Pending());
        var next = policy with { Revision = policy.Revision + 1 };
        var clean = new Source { Old = 1 };
        Assert.Equal(0, Turn(reader, next, clean).Count);
        Assert.Same(original, Assert.Single(_queue.Pending()));
        await reader.Completion!;
        Assert.Equal(1, Turn(reader, next, clean).Count);
        var accepted = _queue.Pending()[1];
        Assert.Equal(original.Envelope.CursorAfter, accepted.Envelope.CursorBefore);
        Assert.Equal(1L, Assert.Single(accepted.Payload["records"]!.AsArray())!["record_id"]!.GetValue<long>());
        Assert.Null(accepted.Payload["context"]!["ad_dc"]!["malformed_records"]);
        Assert.Equal(1, clean.HistoryReads);
    }

    [Fact]
    public async Task ReadyHistoryAtEndOfTurnDoesNotSleepOrSpinAfterCompletion()
    {
        using var reader = new DcHistorySchedule.HistoryRead();
        var source = new Source { Old = 0 };
        var policy = Policy();
        var turn = Turn(reader, policy, source, beforeSchedule: () => reader.Completion!.GetAwaiter().GetResult());
        Assert.Equal((0, true, false, false), turn);
        Assert.Empty(_queue.Pending());
        Assert.Equal(1, Turn(reader, policy, source).Count);
        await reader.Completion!;
        Assert.Equal(1, (await Deliver(policy)).Attempted);
        Assert.Equal((0, false, true, false), Turn(reader, policy, source));
        Assert.Equal((0, false, true, false), Turn(reader, policy, source));
        Assert.Null(reader.Completion);
        Assert.Equal(1, source.HistoryReads);
    }

    [Fact]
    public async Task IndependentReaderPreservesTheQuietSingleSlotAndNextLiveDelivery()
    {
        using var reader = new DcHistorySchedule.HistoryRead();
        var source = new Source { Old = 1 };
        var policy = Policy(rate: 1, interval: 180);
        Assert.Equal(0, (await Deliver(policy)).Attempted);
        ObserveLive(policy);
        _last = new(_clock.Now, policy.Revision, DcHistorySchedule.CapturePolicy(policy), false);
        Assert.True(Turn(reader, policy, source).Immediate);
        await reader.Completion!;
        _clock.Now += TimeSpan.FromMilliseconds(250);
        Assert.Equal(1, (await Deliver(policy)).Attempted);
        Assert.Equal((1, false, false, false), Turn(reader, policy, source));
        for (int i = 1; i <= 3; i++)
        {
            _clock.Now += WorkerDelay.Calculate(policy.Control.IntervalSeconds, 0, null, TimeSpan.Zero, TimeSpan.Zero);
            if (i == 3) _reader.Fresh = 1;
            // At 120.25 less than one minute remains before the next live observation.
            Assert.Equal(i == 1 ? 1 : 0, (await Deliver(policy)).Attempted);
            if (i == 3)
            {
                Assert.Equal(1, ObserveLive(policy).Envelope.RecordCount);
                _last = new(_clock.Now, policy.Revision, DcHistorySchedule.CapturePolicy(policy), false);
            }
            if (reader.Completion is { } completion) await completion;
            Assert.Equal(i == 3, Turn(reader, policy, source).Immediate);
        }
        Assert.Equal(1, (await Deliver(policy)).Attempted);
        Assert.Equal([(Live, 1L), (History, 1L), (Live, 2L)], _transport.Posted);
        _clock.Now += WorkerDelay.Calculate(policy.Control.IntervalSeconds, 0, null, TimeSpan.Zero, TimeSpan.Zero);
        Assert.Equal(1, (await Deliver(policy)).Attempted);
        Assert.Equal([(Live, 1L), (History, 1L), (Live, 2L), (History, 2L)], _transport.Posted);
    }

    [Fact]
    public async Task ReadErrorIsReportedOnceThenHistoryRecoversAndCompletes()
    {
        using var reader = new DcHistorySchedule.HistoryRead();
        var source = new Source { Old = 1, OnHistoryRead = () => throw new EventLogReadException() };
        var policy = Policy(batch: 2);
        Assert.Equal(0, Turn(reader, policy, source).Count);
        await reader.Completion!;
        Assert.Equal((1, false, false, true), Turn(reader, policy, source));
        var gap = Assert.Single(_queue.Pending());
        Assert.NotNull(gap.Payload["context"]?["ad_dc"]?["read_error"]);
        Assert.Null(reader.Completion);
        Assert.Equal(1, (await Deliver(policy)).Attempted);
        source.OnHistoryRead = null;
        Assert.Equal(0, Turn(reader, policy, source).Count);
        await reader.Completion!;
        Assert.Equal(1, Turn(reader, policy, source).Count);
        Assert.Equal(1, Assert.Single(_queue.Pending()).Envelope.RecordCount);
        await reader.Completion!;
        Assert.Equal(1, (await Deliver(policy)).Attempted);
        Assert.Equal(1, Turn(reader, policy, source).Count);
        var end = Assert.Single(_queue.Pending());
        Assert.Equal(0, end.Envelope.RecordCount);
        Assert.Null(end.Payload["context"]?["ad_dc"]?["read_error"]);
        await reader.Completion!;
        Assert.Equal(1, (await Deliver(policy)).Attempted);
        Assert.Equal((0, false, true, false), Turn(reader, policy, source));
        Assert.Equal([1L, 2L, 3L], _transport.Posted.Select(p => p.Sequence));
        Assert.Equal(3, source.HistoryReads);
        Assert.Empty(_queue.Pending());
        Assert.Null(reader.Completion);
    }

    [Fact]
    public void ControlBatchOneBoundsHistoryCapture()
    {
        var policy = Policy(batch: 1);
        Assert.Equal((1, true), Capture(policy));
        Assert.Equal(1, Assert.Single(_queue.Pending()).Envelope.RecordCount);
        Assert.Equal((0, true), Capture(policy));
        Assert.Equal(1, _reader.HistoryReads);
    }

    [Fact]
    public async Task LowerModuleBatchAlsoBoundsAlreadyQueuedHistory()
    {
        Assert.Equal((4, true), Capture(Policy()));
        var smaller = Policy(moduleBatch: 1);
        for (int remaining = 3; remaining >= 0; remaining--)
        {
            Assert.Equal(1, (await Deliver(smaller)).Attempted);
            Assert.Equal(remaining, _queue.Pending().Count);
            Assert.Equal(remaining == 0 ? 1 : 0, Capture(smaller).Count);
        }
        Assert.Equal(5, _reader.HistoryReads);
        Assert.Equal(1, Assert.Single(_queue.Pending()).Envelope.RecordCount);
        Assert.Equal([1L, 2L, 3L, 4L], _transport.Posted.Select(p => p.Sequence));
    }

    [Fact]
    public async Task QuietLiveStreamAllowsFourHistoryPacketsThenStopsAfterCompletion()
    {
        var policy = Policy();
        _reader.Old = 12;
        Assert.Equal(0, ObserveLive(policy).Envelope.RecordCount);
        Assert.Equal((4, true), Capture(policy));
        Assert.Equal([4L, 4L, 4L, 0L], _queue.Pending().Skip(1).Select(p => p.Envelope.RecordCount));
        Assert.Equal(5, (await Deliver(policy)).Acknowledged);
        Assert.Equal([Live, History, History, History, History], _transport.Posted.Select(item => item.Module));
        Assert.Equal((0, false), Capture(policy));
        Assert.Equal(4, _reader.HistoryReads);
        Assert.Empty(_queue.Pending());
    }

    [Fact]
    public async Task NextLiveEventGetsTheLastSlotEvenAfterHistoryDelivery()
    {
        var policy = Policy(rate: 3);
        _attempts.Enqueue(_clock.Now.AddSeconds(-30));
        Assert.Equal((4, true), Capture(policy));
        Assert.Equal(1, (await Deliver(policy)).Attempted);
        Assert.Equal(2, _attempts.Count);
        Assert.False(Capture(policy).Immediate);
        _reader.Fresh = 1;
        Assert.Equal(1, ObserveLive(policy).Envelope.RecordCount);
        Assert.True(Capture(policy).Immediate);
        Assert.Equal(1, (await Deliver(policy)).Acknowledged);
        Assert.Equal([History, Live], _transport.Posted.Select(item => item.Module));
        Assert.Equal(3, _attempts.Count);
        _clock.Now = _clock.Now.AddSeconds(29);
        Assert.Equal(0, (await Deliver(policy)).Attempted);
        _clock.Now = _clock.Now.AddSeconds(1);
        Assert.Equal(0, (await Deliver(policy)).Attempted);
        Assert.Equal(2, _attempts.Count);
        _clock.Now = _clock.Now.AddSeconds(30);
        Assert.Equal(2, (await Deliver(policy)).Attempted);
        Assert.Equal([1L, 2L, 3L], _transport.Posted.Where(item => item.Module == History).Select(item => item.Sequence));
    }

    [Fact]
    public async Task SingleSlotRespectsTheMinuteLimitAndAvoidsBusyLoops()
    {
        var policy = Policy(rate: 1);
        int captured = 0;
        // The regular check-in sends before capture. A fast turn is not a second scheduled observation.
        // This covers the ceiling and queue integrity without an intermediate worker wake.
        for (int cycle = 0; cycle < 6; cycle++)
        {
            var scheduled = await Deliver(policy);
            Assert.Equal(0, ObserveLive(policy).Envelope.RecordCount);
            var turn = Capture(policy);
            captured += 1 + turn.Count;
            int attempts = scheduled.Attempted;
            if (turn.Immediate)
            {
                attempts += (await Deliver(policy)).Attempted;
                var fast = Capture(policy);
                captured += fast.Count;
                Assert.False(fast.Immediate);
            }
            Assert.Equal(1, attempts);
            Assert.Single(_attempts);
            Assert.Equal(captured, _transport.Posted.Count + _queue.Pending().Count);
            _clock.Now = _clock.Now.AddSeconds(policy.Control.IntervalSeconds);
        }
    }

    [Fact]
    public async Task SingleSlotPrioritizesFreshEvidenceOverAlreadyQueuedHistory()
    {
        var policy = Policy(rate: 1);
        Assert.Equal(4, Capture(policy).Count);
        _reader.Fresh = 1;
        Assert.Equal(1, ObserveLive(policy).Envelope.RecordCount);
        Assert.True(Capture(policy).Immediate);
        Assert.Equal(1, (await Deliver(policy)).Acknowledged);
        Assert.Equal(Live, Assert.Single(_transport.Posted).Module);
        Assert.False(Capture(policy).Immediate);
        _clock.Now = _clock.Now.AddSeconds(59);
        Assert.Equal(0, (await Deliver(policy)).Attempted);
        Assert.Equal([1L, 2L, 3L, 4L], _queue.Pending().Select(packet => packet.Envelope.Sequence));
    }

    private async Task ScheduledObservation(AgentPolicy policy, long records = 0, int sendDelayMs = 0)
    {
        Assert.Equal(0, (await Deliver(policy)).Attempted);
        Assert.Equal(records, ObserveLive(policy).Envelope.RecordCount);
        _last = new(_clock.Now, policy.Revision, DcHistorySchedule.CapturePolicy(policy), false);
        Assert.True(Capture(policy).Immediate);
        _clock.Now = _clock.Now.AddMilliseconds(sendDelayMs);
        Assert.Equal(1, (await Deliver(policy)).Acknowledged);
        Assert.Equal(Live, _transport.Posted[^1].Module);
        Assert.False(Capture(policy).Immediate);
    }

    [Fact]
    public async Task SingleSlotUsesWorkerWakeBetweenSixQuietObservations()
    {
        var policy = Policy(rate: 1);
        var delay = Backoff.Delay(policy.Control.IntervalSeconds, failures: 0);
        Assert.Equal(TimeSpan.FromSeconds(60), delay);
        _reader.Old = 12;
        for (int cycle = 0; cycle < 6; cycle++)
        {
            await ScheduledObservation(policy);
            _clock.Now += delay;
            await Deliver(policy);
            Assert.False(Capture(policy).Immediate);
            _clock.Now += delay;
        }
        Assert.Equal([1L, 2L, 3L, 4L], _transport.Posted.Where(p => p.Module == History).Select(p => p.Sequence));
        Assert.Equal([1L, 2L, 3L, 4L, 5L, 6L], _transport.Posted.Where(p => p.Module == Live).Select(p => p.Sequence));
        Assert.Empty(_queue.Pending());
    }

    [Fact]
    public async Task SingleSlotLateLiveSendLeavesNoRoomAtTwoMinutes()
    {
        var policy = Policy(rate: 1);
        var start = _clock.Now;
        await ScheduledObservation(policy, sendDelayMs: 250);
        _clock.Now = start.AddSeconds(60);
        Assert.Equal(0, (await Deliver(policy)).Attempted);
        _clock.Now = _clock.Now.AddMilliseconds(250);
        Assert.Equal(0, (await Deliver(policy)).Attempted);
        Assert.Empty(_attempts);
        Assert.False(Capture(policy).Immediate);
        _clock.Now = start.AddSeconds(120);
        _reader.Fresh = 1;
        await ScheduledObservation(policy, records: 1);
    }

    [Fact]
    public async Task SingleSlotDelayedWakeFitsLongerPeriodAndLeavesNextLiveDue()
    {
        var policy = Policy(rate: 1, interval: 180);
        var start = _clock.Now;
        await ScheduledObservation(policy, sendDelayMs: 250);
        _clock.Now = _clock.Now.AddSeconds(60).AddTicks(-1);
        Assert.Equal(0, (await Deliver(policy)).Attempted);
        _clock.Now = start.AddSeconds(61);
        Assert.Equal(1, (await Deliver(policy)).Acknowledged);
        Assert.Equal((History, 1L), _transport.Posted[^1]);
        Assert.False(Capture(policy).Immediate);
        _reader.Fresh = 1;
        _clock.Now = _clock.Now.AddSeconds(60);
        Assert.Equal(0, (await Deliver(policy)).Attempted);
        _clock.Now = start.AddSeconds(181);
        await ScheduledObservation(policy, records: 1);
        Assert.Equal([Live, History, Live], _transport.Posted.Select(p => p.Module));
    }

    [Fact]
    public async Task SingleSlotDoesNotPassQueuedLiveDuringIntermediateWake()
    {
        var policy = Policy(rate: 1);
        await ScheduledObservation(policy);
        _clock.Now = _clock.Now.AddSeconds(60).AddTicks(-1);
        _reader.Fresh = 1;
        Assert.Equal(1, ObserveLive(policy).Envelope.RecordCount);
        Assert.Equal(0, (await Deliver(policy)).Attempted);
        _clock.Now = _clock.Now.AddTicks(1);
        Assert.Equal(1, (await Deliver(policy)).Acknowledged);
        Assert.Equal((Live, 2L), _transport.Posted[^1]);
        Assert.Equal(4, _queue.Pending().Count);
    }

    [Fact]
    public async Task SingleSlotLostHistoryAnswerRetriesOnlyAfterTheNextLiveObservation()
    {
        var policy = Policy(rate: 1);
        await ScheduledObservation(policy);
        var first = _queue.Pending()[0];
        _transport.DropAnswerOnce = true;
        _clock.Now = _clock.Now.AddSeconds(60);
        var lost = await Deliver(policy);
        Assert.Equal(1, lost.Attempted);
        Assert.Equal(0, lost.Acknowledged);
        Assert.NotNull(lost.TransportFailure);
        Assert.Same(first, _queue.Pending()[0]);
        Assert.Equal(0, (await Deliver(policy)).Attempted);
        _clock.Now = _clock.Now.AddSeconds(60);
        _reader.Fresh = 1;
        await ScheduledObservation(policy, records: 1);
        _clock.Now = _clock.Now.AddSeconds(60);
        Assert.Equal(1, (await Deliver(policy)).Acknowledged);
        Assert.Equal([(Live, 1L), (History, 1L), (Live, 2L), (History, 1L)], _transport.Posted);
        Assert.Equal(2L, _queue.Pending()[0].Envelope.Sequence);
    }

    [Fact]
    public async Task SingleSlotNeverBorrowsFromDenseObservations()
    {
        var policy = Policy(rate: 1, interval: 60);
        for (int turn = 0; turn < 4; turn++)
        {
            _reader.Fresh++;
            await ScheduledObservation(policy, records: 1);
            _clock.Now += Backoff.Delay(policy.Control.IntervalSeconds, failures: 0);
        }
        Assert.Equal([1L, 2L, 3L, 4L], _transport.Posted.Select(p => p.Sequence));
        Assert.All(_transport.Posted, p => Assert.Equal(Live, p.Module));
    }

    [Fact]
    public async Task SingleSlotRequiresUnchangedAssignmentAndAFullRemainingMinute()
    {
        var policy = Policy(rate: 1);
        await ScheduledObservation(policy);
        _clock.Now = _clock.Now.AddSeconds(60);
        Assert.Equal(0, (await Deliver(policy with { Revision = policy.Revision + 1 })).Attempted);
        Assert.Equal(0, (await Deliver(Policy(rate: 1, batch: 2))).Attempted);
        Assert.Equal(0, (await Deliver(Policy(rate: 1, history: false))).Attempted);
        Assert.Equal(0, (await Deliver(policy with { FileAuditActivity = true })).Attempted);
        _last = _last with { CatchUpPending = true };
        Assert.Equal(0, (await Deliver(policy)).Attempted);
        _last = _last with { CatchUpPending = false };
        Assert.Equal(0, (await Deliver(policy with { Control = policy.Control with { State = "drain" } })).Attempted);
        _clock.Now = _clock.Now.AddTicks(1);
        Assert.Equal(0, (await Deliver(policy)).Attempted);
        Assert.False(Capture(policy).Immediate);
    }

    [Fact]
    public async Task SingleSlotPermissionNeverConsumesTheLastOfTwo()
    {
        var policy = Policy(rate: 2, interval: 180);
        Assert.Equal(0, ObserveLive(policy).Envelope.RecordCount);
        _last = new(_clock.Now, policy.Revision, DcHistorySchedule.CapturePolicy(policy), false);
        Assert.Equal(4, Capture(policy).Count);
        _clock.Now = _clock.Now.AddSeconds(1);
        Assert.Equal(1, (await Deliver(policy)).Attempted);
        _clock.Now = _clock.Now.AddSeconds(59);
        Assert.Equal(0, (await Deliver(policy)).Attempted);
        _reader.Fresh = 1;
        Assert.Equal(1, ObserveLive(policy).Envelope.RecordCount);
        Assert.Equal(1, (await Deliver(policy)).Acknowledged);
        Assert.Equal([Live, Live], _transport.Posted.Select(p => p.Module));
    }

    [Fact]
    public Task SingleSlotInstantHistoryResponseKeepsLiveDeadline() =>
        CheckLiveDeadlineAfterHistory(responseSeconds: 0, loseAnswer: false);

    [Fact]
    public Task SingleSlotSlowHistoryResponseMustNotShiftLiveDeadline() =>
        CheckLiveDeadlineAfterHistory(responseSeconds: 10, loseAnswer: false);

    [Fact]
    public Task SingleSlotLostHistoryResponseMustNotShiftLiveDeadline() =>
        CheckLiveDeadlineAfterHistory(responseSeconds: 10, loseAnswer: true);

    [Fact]
    public Task SingleSlotPreparationDoesNotShiftLiveDeadline() =>
        CheckLiveDeadlineAfterHistory(responseSeconds: 10, loseAnswer: false, prepareMs: 250);

    [Fact]
    public Task SingleSlotPreparationAndReceiptAreChargedOnce() =>
        CheckLiveDeadlineAfterHistory(responseSeconds: 10, loseAnswer: false, prepareMs: 250, acknowledgeMs: 125);

    private async Task CheckLiveDeadlineAfterHistory(double responseSeconds, bool loseAnswer, int prepareMs = 0, int acknowledgeMs = 0)
    {
        var policy = Policy(rate: 1, interval: 180);
        var start = _clock.Now;
        var due = start.AddSeconds(policy.Control.IntervalSeconds);
        var arrival = start.AddSeconds(179);
        _reader.FreshAt = arrival;
        _reader.Old = 12;
        await ScheduledObservation(policy, sendDelayMs: 250);
        var first = _queue.Pending()[0];
        var wakes = new List<TimeSpan>();
        DateTimeOffset? observed = null;
        DateTimeOffset? sent = null;
        _queue.OnPrepare = () => { _queue.OnPrepare = null; _clock.Now = _clock.Now.AddMilliseconds(prepareMs); };
        _queue.OnAcknowledge = () => { _queue.OnAcknowledge = null; _clock.Now = _clock.Now.AddMilliseconds(acknowledgeMs); };
        _transport.Override = (packet, _) =>
        {
            if (packet.Envelope.ModuleId == History)
            {
                Assert.Same(first, packet);
                Assert.Equal(TimeSpan.FromMilliseconds(60250 + prepareMs), _clock.Now - start);
                // Both event sources return immediately. The transport delay is independent of the spool.
                _clock.Now = _clock.Now.AddSeconds(responseSeconds);
                _transport.DropAnswerOnce = loseAnswer;
            }
            else if (packet.Envelope.ModuleId == Live) sent = _clock.Now;
            return null;
        };

        // AgentWorker waits after each completed cycle. File Audit is absent in this assignment.
        string? error = null;
        var idleHistoryTime = TimeSpan.Zero;
        var firstCharge = TimeSpan.Zero;
        for (int cycle = 0; cycle < 5 && sent is null; cycle++)
        {
            _clock.Now += WorkerDelay.Calculate(policy.Control.IntervalSeconds, 0, error, TimeSpan.Zero, idleHistoryTime);
            wakes.Add(_clock.Now - start);
            var result = await Deliver(policy);
            Assert.True(result.Success); // An unconfirmed history packet does not fail live delivery.
            error = result.TransportFailure?.Code;
            idleHistoryTime = result.IdleHistoryTime;
            if (cycle == 0)
            {
                firstCharge = idleHistoryTime;
                Assert.Equal(1, result.Attempted);
                Assert.Equal(loseAnswer ? 0 : 1, result.Acknowledged);
                Assert.Equal(loseAnswer, error is not null);
                Assert.Equal(loseAnswer, _queue.Pending().Contains(first));
            }
            if (_clock.Now >= due && observed is null)
            {
                _reader.Fresh = _clock.Now >= arrival ? 1 : 0;
                Assert.Equal(1, ObserveLive(policy).Envelope.RecordCount);
                observed = _clock.Now;
                _last = new(observed, policy.Revision, DcHistorySchedule.CapturePolicy(policy), false);
            }
            if (error is not null || !Capture(policy).Immediate) continue;
            Assert.NotNull(observed);
            Assert.Equal(1, (await Deliver(policy)).Acknowledged);
            Assert.False(Capture(policy).Immediate);
        }
        Assert.Equal([(Live, 1L), (History, 1L), (Live, 2L)], _transport.Posted);
        Assert.Equal(loseAnswer, _queue.Pending().Contains(first));
        var baseline = due.AddMilliseconds(250);
        Assert.False(_clock.TimerActive);
        Assert.True(observed <= baseline && sent <= baseline,
            $"wakes=[{string.Join(", ", wakes)}], observed={observed - start}, sent={sent - start}, latest={baseline - start}");
        Assert.Equal([TimeSpan.FromMilliseconds(60250), TimeSpan.FromMilliseconds(120250), baseline - start], wakes);
        Assert.Equal(TimeSpan.FromSeconds(responseSeconds) + TimeSpan.FromMilliseconds(prepareMs + acknowledgeMs), firstCharge);
    }

    [Fact]
    public Task SingleSlotFractionalResponseIsSubtractedOnlyOnce() =>
        CheckLiveDeadlineAfterHistory(responseSeconds: 10.4375, loseAnswer: true);

    [Fact]
    public async Task SingleSlotLateReceiptKeepsNextLiveWake()
    {
        var baseline = await new DcHistoryScheduleTests().ObserveWithReceipt(null);
        Assert.Equal(TimeSpan.FromMilliseconds(180250), baseline.Observed);
        Assert.Equal(baseline.Observed, baseline.Sent);
        var actual = await ObserveWithReceipt(55);
        Assert.Equal(baseline, actual);
    }

    [Fact]
    public async Task SingleSlotReceiptPastObservationDoesNotDelayTheNewInterval()
    {
        // Delivery finishes at 60.25 + 10 + 115. The capture runs in that same cycle.
        var actual = await ObserveWithReceipt(115);
        var finished = TimeSpan.FromMilliseconds(185250);
        Assert.Equal((finished, finished, TimeSpan.FromSeconds(60)), actual);
    }

    private async Task<(TimeSpan Observed, TimeSpan Sent, TimeSpan NextDelay)> ObserveWithReceipt(int? receiptSeconds)
    {
        var policy = Policy(rate: 1, interval: 180, history: receiptSeconds.HasValue);
        var start = _clock.Now;
        _reader.FreshAt = start.AddSeconds(179);
        _reader.Old = 12;
        TimeSpan? observed = null;
        TimeSpan? sent = null;
        var delay = TimeSpan.Zero;
        _transport.Override = (packet, _) =>
        {
            if (packet.Envelope.ModuleId == History)
            {
                Assert.Equal(TimeSpan.FromMilliseconds(60250), _clock.Now - start);
                _clock.Now = _clock.Now.AddSeconds(10);
                _queue.OnAcknowledge = () =>
                {
                    _queue.OnAcknowledge = null;
                    _clock.Now = _clock.Now.AddSeconds(receiptSeconds!.Value);
                };
            }
            else if (packet.Envelope.Sequence == 2)
            {
                Assert.Equal(1, packet.Envelope.RecordCount);
                sent = _clock.Now - start;
            }
            return null;
        };

        DcHistorySchedule.WakeBudget missed = default;
        for (int cycle = 0; cycle < 8 && sent is null; cycle++)
        {
            _clock.Now += delay;
            var lateBy = missed.Carry(policy, _last, hasFileAuditReport: false);
            missed = default;
            var result = await Deliver(policy, lateBy: lateBy);
            var wake = new DcHistorySchedule.WakeBudget(_last, lateBy + result.IdleHistoryTime);
            Assert.True(result.Success);
            Assert.Null(result.TransportFailure);
            Assert.Equal(result.Attempted, result.Acknowledged);
            Assert.InRange(_attempts.Count, 0, 1);
            if (result.IdleHistoryTime > TimeSpan.Zero)
                Assert.Equal(TimeSpan.FromSeconds(10 + receiptSeconds!.Value), result.IdleHistoryTime);

            // RunCycleAsync reads the clock again AFTER receipt processing. Do not age out
            // the attempt before the next delivery cycle, even if this capture is overdue.
            if (_last.At is null || _clock.Now - _last.At.Value >= TimeSpan.FromSeconds(policy.Control.IntervalSeconds))
            {
                _reader.Fresh = _clock.Now >= _reader.FreshAt ? 1 : 0;
                var live = ObserveLive(policy);
                Assert.Equal(_reader.Fresh, live.Envelope.RecordCount);
                if (_reader.Fresh != 0) observed = _clock.Now - start;
                _last = new(_clock.Now, policy.Revision, DcHistorySchedule.CapturePolicy(policy), false);
            }
            var immediate = receiptSeconds.HasValue ? Capture(policy).Immediate
                : DcHistorySchedule.ContinueImmediately(policy, true, _attempts.Count, false, false, true, false, _queue.Pending());
            delay = immediate ? TimeSpan.Zero : WorkerDelay.Calculate(policy.Control.IntervalSeconds, 0, null,
                TimeSpan.Zero, wake, out missed);
            if (cycle == 0)
            {
                Assert.True(immediate);
                _clock.Now = _clock.Now.AddMilliseconds(250);
            }
        }
        Assert.False(_clock.TimerActive);
        if (receiptSeconds.HasValue) Assert.Equal([(Live, 1L), (History, 1L), (Live, 2L)], _transport.Posted);
        else Assert.Equal([(Live, 1L), (Live, 2L)], _transport.Posted);
        Assert.NotNull(observed);
        Assert.NotNull(sent);
        return (observed.Value, sent.Value, delay);
    }

    [Fact]
    public async Task SingleSlotOverrunOnlyShortensTheNextUnchangedWake()
    {
        var policy = Policy(rate: 1, interval: 240);
        await ScheduledObservation(policy);
        _clock.Now += Backoff.Delay(policy.Control.IntervalSeconds, 0);
        _queue.OnAcknowledge = () => { _queue.OnAcknowledge = null; _clock.Now = _clock.Now.AddSeconds(115); };
        var delayed = await Deliver(policy);
        Assert.Equal(1, delayed.Acknowledged);
        var completed = new DcHistorySchedule.WakeBudget(_last, delayed.IdleHistoryTime);
        Assert.Equal(TimeSpan.Zero, WorkerDelay.Calculate(policy.Control.IntervalSeconds, 0, null,
            TimeSpan.Zero, completed, out var wake));
        var lateBy = wake.Carry(policy, _last, false);
        Assert.Equal(TimeSpan.FromSeconds(55), lateBy);
        Assert.Equal(TimeSpan.Zero, wake.Carry(policy, _last, true));
        Assert.Equal(TimeSpan.Zero, wake.Carry(policy with { Revision = 2 }, _last, false));
        Assert.Equal(TimeSpan.Zero, wake.Carry(Policy(rate: 1, interval: 240, history: false), _last, false));
        Assert.Equal(TimeSpan.Zero, wake.Carry(policy, _last with { CatchUpPending = true }, false));
        Assert.Equal(TimeSpan.Zero, wake.Carry(policy, _last with { At = _clock.Now }, false));

        // The next otherwise eligible historical send must also respect the shortened wake.
        var head = _queue.Pending()[0];
        var transport = new WaitingTransport();
        var pending = Deliver(policy, new PacketDelivery(_queue, transport), lateBy: lateBy);
        _clock.Now = _clock.Now.AddSeconds(5).AddTicks(-1);
        Assert.False(pending.IsCompleted);
        _clock.Now = _clock.Now.AddTicks(1);
        var timeout = await pending;
        Assert.True(transport.Finished);
        Assert.Equal("agent_http_timeout", timeout.TransportFailure?.Code);
        Assert.Equal(TimeSpan.FromSeconds(5), timeout.IdleHistoryTime);
        Assert.Same(head, _queue.Pending()[0]);
        Assert.Single(_attempts);
        var next = new DcHistorySchedule.WakeBudget(_last, lateBy + timeout.IdleHistoryTime);
        Assert.Equal(TimeSpan.Zero, next.Carry(policy, _last, false));
        Assert.False(_clock.TimerActive);
    }

    private sealed class EightSecondResponse(ManualClock clock, FakeServer server) : IPacketTransport
    {
        public async Task<JsonNode?> PostPacketAsync(SignedPacket packet, CancellationToken cancellationToken)
        {
            var reply = await server.PostPacketAsync(packet, cancellationToken);
            clock.Now = clock.Now.AddSeconds(5);
            cancellationToken.ThrowIfCancellationRequested();
            clock.Now = clock.Now.AddSeconds(3);
            cancellationToken.ThrowIfCancellationRequested();
            return reply;
        }
    }

    [Fact]
    public async Task SingleSlotFailedCycleCannotCarryAnUnusedDelayReduction()
    {
        var policy = Policy(moduleBatch: 2, rate: 1, interval: 600);
        await ScheduledObservation(policy);
        Assert.Equal([1L, 2L], _queue.Pending().Select(packet => packet.Envelope.Sequence));
        _clock.Now += Backoff.Delay(policy.Control.IntervalSeconds, 0);
        _queue.OnAcknowledge = () => { _queue.OnAcknowledge = null; _clock.Now = _clock.Now.AddSeconds(115); };
        var first = await Deliver(policy);
        Assert.Equal(1, first.Acknowledged);
        Assert.Equal(TimeSpan.FromSeconds(115), first.IdleHistoryTime);
        var wake = new DcHistorySchedule.WakeBudget(_last, first.IdleHistoryTime);

        // The final cycle status can fail after a valid packet receipt. No status file is involved here.
        var status = new CycleStatus("agent_cycle_status_write_failed", true, 0, 1, true);
        var failures = status.DeliveryFailed ? 1 : 0;
        var delay = WorkerDelay.Calculate(policy.Control.IntervalSeconds, failures, status.ErrorCode,
            TimeSpan.Zero, wake, out var missed);
        Assert.InRange(delay, TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(3));
        _clock.Now += delay;

        var lateBy = missed.Carry(policy, _last, false);
        var transport = new EightSecondResponse(_clock, _transport);
        var second = await Deliver(policy, new PacketDelivery(_queue, transport), lateBy: lateBy);
        Assert.Equal([(Live, 1L), (History, 1L), (History, 2L)], _transport.Posted);
        Assert.Single(_attempts);
        Assert.False(_clock.TimerActive);
        Assert.True(second.Acknowledged == 1,
            $"lateBy={lateBy}, elapsed={second.IdleHistoryTime}, error={second.TransportFailure?.Code}, pending={_queue.Pending().Count}");
        Assert.Null(second.TransportFailure);
        Assert.Empty(_queue.Pending());
        Assert.Equal(TimeSpan.Zero, lateBy);
        Assert.Equal(TimeSpan.FromSeconds(8), second.IdleHistoryTime);
        Assert.Equal(TimeSpan.FromSeconds(52), WorkerDelay.Calculate(policy.Control.IntervalSeconds, 0, null,
            TimeSpan.Zero, new(_last, lateBy + second.IdleHistoryTime), out var next));
        Assert.Equal(TimeSpan.Zero, next.Carry(policy, _last, false));
        Assert.Equal(TimeSpan.FromMinutes(15), WorkerDelay.Calculate(policy.Control.IntervalSeconds, 0,
            "agent_identity_missing_reenroll_required", TimeSpan.Zero, wake, out var identity));
        Assert.Equal(TimeSpan.Zero, identity.Carry(policy, _last, false));
    }

    private sealed class WaitingTransport : IPacketTransport
    {
        public CancellationToken Token { get; private set; }
        public bool Finished { get; private set; }

        public async Task<JsonNode?> PostPacketAsync(SignedPacket packet, CancellationToken cancellationToken)
        {
            Assert.Equal(History, packet.Envelope.ModuleId);
            Assert.False(Token.CanBeCanceled);
            Token = cancellationToken;
            var reply = new TaskCompletionSource<JsonNode?>();
            using var registration = cancellationToken.Register(() => reply.TrySetCanceled(cancellationToken));
            try { return await reply.Task; }
            finally { Finished = true; }
        }
    }

    [Fact]
    public async Task SingleSlotCancelsAtWorkerBudgetAndPreservesHead()
    {
        var policy = Policy(rate: 1, interval: 180);
        await ScheduledObservation(policy);
        var first = _queue.Pending()[0];
        _clock.Now = _clock.Now.AddMinutes(1);
        var transport = new WaitingTransport();
        var budget = TimeSpan.FromMilliseconds(5375);
        var pending = Deliver(policy, new PacketDelivery(_queue, transport), TimeSpan.FromMinutes(1) - budget);
        Assert.True(_clock.TimerActive);
        _clock.Now += budget - TimeSpan.FromTicks(1);
        Assert.False(pending.IsCompleted);
        _clock.Now = _clock.Now.AddTicks(1);
        Assert.True(transport.Token.IsCancellationRequested);
        var result = await pending;
        Assert.True(transport.Finished);
        Assert.False(_clock.TimerActive);
        Assert.Equal("agent_http_timeout", result.TransportFailure?.Code);
        Assert.Equal(budget, result.IdleHistoryTime);
        Assert.Equal((1, 0), (result.Attempted, result.Acknowledged));
        Assert.Single(_attempts);
        Assert.Same(first, _queue.Pending()[0]);
        Assert.Equal(0, (await Deliver(policy)).Attempted);
    }

    [Fact]
    public async Task SingleSlotCannotExtendTransportTimeoutOrDelayNextObservation()
    {
        var policy = Policy(rate: 1, interval: 180);
        var start = _clock.Now;
        await ScheduledObservation(policy, sendDelayMs: 250);
        var first = _queue.Pending()[0];
        _clock.Now += WorkerDelay.Calculate(180, 0, null, TimeSpan.Zero, TimeSpan.Zero);
        var transport = new WaitingTransport();
        var pending = Deliver(policy, new PacketDelivery(_queue, transport));
        _clock.Now += AgentHttp.Timeout;
        Assert.True(transport.Token.IsCancellationRequested);
        var result = await pending;
        Assert.Equal("agent_http_timeout", result.TransportFailure?.Code);
        Assert.True(result.Success);
        Assert.Equal(AgentHttp.Timeout, result.IdleHistoryTime);
        Assert.False(_clock.TimerActive);
        _clock.Now += WorkerDelay.Calculate(180, 0, result.TransportFailure?.Code, TimeSpan.Zero, result.IdleHistoryTime);
        Assert.Equal(0, (await Deliver(policy)).Attempted);
        Assert.False(Capture(policy).Immediate);
        _clock.Now += WorkerDelay.Calculate(180, 0, null, TimeSpan.Zero, TimeSpan.Zero);
        Assert.Equal(TimeSpan.FromMilliseconds(180250), _clock.Now - start);
        _reader.Fresh = 1;
        await ScheduledObservation(policy, records: 1);
        Assert.Same(first, _queue.Pending()[0]);
    }

    [Fact]
    public async Task SingleSlotPreservesEarlierHttpTimeoutAndChargesTheAttempt()
    {
        var policy = Policy(rate: 1, interval: 180);
        await ScheduledObservation(policy);
        var first = _queue.Pending()[0];
        _clock.Now = _clock.Now.AddMinutes(1);
        var elapsed = TimeSpan.FromMilliseconds(2750);
        _transport.Override = (_, _) =>
        {
            _clock.Now += elapsed;
            throw new TransportException("agent_http_timeout");
        };
        var result = await Deliver(policy);
        Assert.Equal("agent_http_timeout", result.TransportFailure?.Code);
        Assert.Equal((1, 0), (result.Attempted, result.Acknowledged));
        Assert.Single(_attempts);
        Assert.Same(first, _queue.Pending()[0]);
        Assert.False(_clock.TimerActive);
        Assert.Equal(elapsed, result.IdleHistoryTime);
        Assert.Equal(TimeSpan.FromMinutes(1) - elapsed,
            WorkerDelay.Calculate(180, 0, result.TransportFailure?.Code, TimeSpan.Zero, result.IdleHistoryTime));
        Assert.Equal(0, (await Deliver(policy)).Attempted);
    }

    [Fact]
    public async Task SingleSlotHonorsExternalCancellationAndWaitsForTransportExit()
    {
        var policy = Policy(rate: 1, interval: 180);
        await ScheduledObservation(policy);
        var first = _queue.Pending()[0];
        _clock.Now = _clock.Now.AddMinutes(1);
        using var stop = new CancellationTokenSource();
        var transport = new WaitingTransport();
        var pending = Deliver(policy, new PacketDelivery(_queue, transport), token: stop.Token);
        Assert.False(pending.IsCompleted);
        stop.Cancel();
        Assert.True(transport.Token.IsCancellationRequested);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        Assert.True(transport.Finished);
        Assert.False(_clock.TimerActive);
        Assert.Single(_attempts);
        Assert.Same(first, _queue.Pending()[0]);
    }

    [Fact]
    public async Task SingleSlotSkipsWhenNoTimeRemainsBeforeSending()
    {
        var policy = Policy(rate: 1, interval: 180);
        await ScheduledObservation(policy);
        _clock.Now = _clock.Now.AddMinutes(1);
        Assert.Equal(0, (await Deliver(policy, fileAuditTime: TimeSpan.FromSeconds(60))).Attempted);
        _queue.OnPrepare = () => _clock.Now = _clock.Now.AddSeconds(1);
        var skipped = await Deliver(policy, fileAuditTime: TimeSpan.FromSeconds(59));
        Assert.Equal(0, skipped.Attempted);
        Assert.Empty(_attempts);
        Assert.False(_clock.TimerActive);
        Assert.Equal(TimeSpan.FromSeconds(1), skipped.IdleHistoryTime);
        Assert.Equal(Live, Assert.Single(_transport.Posted).Module);
        Assert.Equal(4, _queue.Pending().Count);
    }

    [Fact]
    public async Task SingleSlotReservesAReconciliationCycleAfterFileAuditRemoval()
    {
        var policy = Policy(rate: 1, interval: 180);
        Assert.Null(policy.FileAudit);
        Assert.False(policy.FileAuditActivity);
        await ScheduledObservation(policy);
        _clock.Now = _clock.Now.AddMinutes(1);
        var audit = TimeSpan.FromMilliseconds(125);
        var skipped = await DcHistorySchedule.DeliverAsync(_delivery, policy, _attempts, _clock.Now, _clock,
            CancellationToken.None, last: _last, fileAuditTime: audit, hasFileAuditReport: true);
        Assert.Equal(0, skipped.Attempted);
        Assert.Empty(_attempts);
        Assert.Equal(TimeSpan.Zero, skipped.IdleHistoryTime);
        Assert.Equal(TimeSpan.FromMinutes(1) - audit, WorkerDelay.Calculate(180, 0, null, audit, skipped.IdleHistoryTime));
        Assert.Equal(4, _queue.Pending().Count);
        Assert.Equal(Live, Assert.Single(_transport.Posted).Module);
    }

    [Fact]
    public async Task SingleSlotDoesNotSubtractTheSharedQueueScan()
    {
        var policy = Policy(rate: 1, interval: 180);
        await ScheduledObservation(policy);
        _clock.Now = _clock.Now.AddMinutes(1);
        _queue.OnPending = () => { _queue.OnPending = null; _clock.Now = _clock.Now.AddMilliseconds(500); };
        _transport.Override = (_, _) => { _clock.Now = _clock.Now.AddSeconds(2); return null; };
        var sent = await Deliver(policy);
        Assert.Equal(1, sent.Acknowledged);
        Assert.Equal(TimeSpan.FromSeconds(2), sent.IdleHistoryTime);
    }

    [Fact]
    public async Task OrdinaryTransportTimeDoesNotChangeWorkerDelayOrDiagnostics()
    {
        var policy = Policy(rate: 1, interval: 180, history: false);
        _reader.Fresh = 1;
        ObserveLive(policy);
        _transport.Override = (_, _) => { _clock.Now = _clock.Now.AddSeconds(10); return null; };
        var result = await Deliver(policy);
        Assert.Equal(1, result.Acknowledged);
        Assert.Equal(TimeSpan.Zero, result.IdleHistoryTime);
        var audit = TimeSpan.FromMilliseconds(8750);
        Assert.Equal(TimeSpan.FromSeconds(60) - audit, WorkerDelay.Calculate(180, 0, null, audit, result.IdleHistoryTime));
        Assert.Equal(TimeSpan.FromSeconds(60), WorkerDelay.Calculate(180, 0, "agent_transport_failed", audit, result.IdleHistoryTime));
        Assert.Equal(TimeSpan.FromMinutes(15), WorkerDelay.Calculate(180, 0, "agent_identity_missing_reenroll_required", audit, result.IdleHistoryTime));
        _clock.Now = _clock.Now.AddMinutes(1);
        ObserveLive(policy);
        _transport.Override = (_, _) => throw new TransportException("agent_http_timeout");
        var error = await Assert.ThrowsAsync<TransportException>(() => Deliver(policy));
        Assert.Equal("agent_http_timeout", error.Code);
        Assert.False(_clock.TimerActive);
    }

    [Fact]
    public async Task NoHistoryAssignmentDoesNotBatchOrDelayOrdinaryPackets()
    {
        var policy = Policy(batch: 1, history: false);
        _reader.Fresh = 3;
        for (int i = 0; i < 3; i++) ObserveLive(policy);
        Assert.Equal(3, (await Deliver(policy)).Acknowledged);
        Assert.Equal([1L, 2L, 3L], _transport.Posted.Select(p => p.Sequence));
        Assert.Empty(_queue.Pending());
        Assert.Equal(0, _reader.HistoryReads);
    }
}
