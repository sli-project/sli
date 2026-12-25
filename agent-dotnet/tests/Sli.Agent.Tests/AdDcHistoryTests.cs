using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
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
