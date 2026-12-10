using System.Text.Json.Nodes;
using Sli.Server.Jobs;
using Xunit;

namespace Sli.Server.Tests.Jobs;

public class CoreJobWorkerTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Empty_queue_reuses_dispatcher_and_limits_source_reads_then_picks_up_work(bool enqueue)
    {
        var clock = new Clock();
        using var stopping = new CancellationTokenSource();
        var session = new Session(clock, enqueue);
        int opened = 0, children = 0, schedules = 0;
        var catalog = new CoreJobPluginCatalog();
        catalog.Add("sli.remote-access", "radius-session-observation", new((_, _, _) => throw new Exception("unused"), (_, _, _, _) => Task.CompletedTask));
        var worker = new CoreJobWorker(catalog);
        await worker.RunAsync("light", false, stopping.Token,
            _ => { opened++; return Task.FromResult<ICoreJobSession>(session); },
            (_, _, _, _) => { schedules++; return Task.CompletedTask; },
            (_, purpose, _, _, _) => { children++; return Task.FromResult(new JsonObject { ["status"] = purpose == "handler" ? "success" : "committed" }); },
            key => key switch { "SLI_CORE_JOB_RADIUS_PILOT" => "1", "SLI_CORE_JOB_RADIUS_SOURCE_INSTANCE_ID" => "synthetic-source", _ => null },
            clock, (pause, _) => { clock.Advance(pause); if (clock.Seconds >= 60) stopping.Cancel(); return Task.CompletedTask; });
        Assert.Equal(1, opened);
        Assert.Equal(2, schedules);
        Assert.Equal(enqueue ? 2 : 0, children);
        Assert.Equal(enqueue ? 1 : 0, session.Completed);
        Assert.True(session.Disposed);
        var empty = session.Claims.Where(at => !enqueue || at != session.PickedAt).ToArray();
        Assert.All(empty.Zip(empty.Skip(1)), pair => Assert.True(pair.Second - pair.First >= 5));
        Console.WriteLine($"synthetic 60s: dispatcher_opens={opened}; schedules={schedules}; child_calls={children}; picked_at={session.PickedAt}s");
    }

    [Fact]
    public async Task Busy_queue_does_not_repeat_source_reads_after_every_job()
    {
        var clock = new Clock();
        using var stopping = new CancellationTokenSource();
        var session = new Session(clock, busy: true);
        int opened = 0, schedules = 0;
        var catalog = Catalog();
        await new CoreJobWorker(catalog).RunAsync("light", false, stopping.Token,
            _ => { opened++; return Task.FromResult<ICoreJobSession>(session); },
            (_, _, _, _) => { schedules++; return Task.CompletedTask; },
            (_, purpose, _, _, _) =>
            {
                if (purpose == "handler") { clock.Advance(TimeSpan.FromSeconds(1)); if (clock.Seconds >= 60) stopping.Cancel(); }
                return Task.FromResult(new JsonObject { ["status"] = purpose == "handler" ? "success" : "committed" });
            }, EnvironmentSetting, clock, (_, _) => throw new Exception("busy queue should not sleep"));
        Assert.Equal(1, opened); Assert.Equal(2, schedules); Assert.Equal(60, session.Completed);
    }

    [Fact]
    public async Task Broken_dispatcher_connection_is_disposed_and_reopened_without_repeated_scheduling()
    {
        var clock = new Clock();
        using var stopping = new CancellationTokenSource();
        var sessions = new List<Session>();
        int schedules = 0;
        await new CoreJobWorker(Catalog()).RunAsync("light", false, stopping.Token,
            _ =>
            {
                var session = new Session(clock, enqueue: false, breakConnection: sessions.Count == 0);
                sessions.Add(session); return Task.FromResult<ICoreJobSession>(session);
            }, (_, _, _, _) => { schedules++; return Task.CompletedTask; },
            (_, _, _, _, _) => throw new Exception("empty queue must not start children"), EnvironmentSetting,
            clock, (pause, _) => { clock.Advance(pause); if (clock.Seconds >= 60) stopping.Cancel(); return Task.CompletedTask; });
        Assert.Equal(2, sessions.Count);
        Assert.All(sessions, session => Assert.True(session.Disposed));
        Assert.Equal(2, schedules);
    }

    [Fact]
    public async Task Draining_plugin_does_not_schedule_or_claim_work()
    {
        var runtime = Directory.CreateTempSubdirectory("sli-worker-runtime-");
        try
        {
            Directory.CreateDirectory(Path.Combine(runtime.FullName, "sli.remote-access", "draining.json"));
            var clock = new Clock();
            var session = new Session(clock, enqueue: false);
            int schedules = 0;
            await using var worker = new CoreJobWorker(Catalog());
            await worker.RunAsync("light", true, TestContext.Current.CancellationToken,
                _ => Task.FromResult<ICoreJobSession>(session),
                (_, _, _, _) => { schedules++; return Task.CompletedTask; },
                (_, _, _, _, _) => throw new Exception("draining plugin must not start children"),
                key => key == "SLI_PLUGIN_RUNTIME_DIR" ? runtime.FullName : EnvironmentSetting(key),
                clock, (_, _) => throw new Exception("one cycle should not sleep"));

            Assert.Equal(0, schedules);
            Assert.Empty(session.Claims);
            Assert.True(session.Disposed);
        }
        finally { runtime.Delete(recursive: true); }
    }

    [Fact]
    public async Task Concurrent_heartbeats_of_one_profile_never_fail_or_leave_partial_files()
    {
        // Parallel workers of the same profile share the heartbeat path.
        string profile = "light";
        string path = Path.Combine(Environment.GetEnvironmentVariable("SLI_EXECUTOR_STATUS_DIR") ?? Path.GetTempPath(), $"sli-executor-{profile}.json");
        await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
        {
            for (int i = 0; i < 200; i++) CoreJobWorker.WriteHeartbeat(profile, i % 2 == 0);
        }, TestContext.Current.CancellationToken)));
        Assert.Equal(profile, JsonNode.Parse(File.ReadAllText(path))!["profile"]!.GetValue<string>());
    }

    private static CoreJobPluginCatalog Catalog()
    {
        var catalog = new CoreJobPluginCatalog();
        catalog.Add("sli.remote-access", "radius-session-observation", new((_, _, _) => throw new Exception("unused"), (_, _, _, _) => Task.CompletedTask));
        return catalog;
    }
    private static string? EnvironmentSetting(string key) => key switch
    { "SLI_CORE_JOB_RADIUS_PILOT" => "1", "SLI_CORE_JOB_RADIUS_SOURCE_INSTANCE_ID" => "synthetic-source", _ => null };

    private sealed class Clock : TimeProvider
    {
        public double Seconds { get; private set; }
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => (long)(Seconds * TimeSpan.TicksPerSecond);
        public void Advance(TimeSpan by) => Seconds += by.TotalSeconds;
    }

    private sealed class Session(Clock clock, bool enqueue = true, bool busy = false, bool breakConnection = false) : ICoreJobSession
    {
        public List<double> Claims { get; } = [];
        public int Completed { get; private set; }
        public double PickedAt { get; private set; }
        public bool Disposed { get; private set; }
        public Task<object?> CallAsync(string function, object?[] args, CancellationToken ct)
        {
            object? result = true;
            if (function == "claim_core_job_v1")
            {
                Claims.Add(clock.Seconds);
                if (breakConnection && clock.Seconds >= 10) throw new IOException("synthetic disconnect");
                result = null;
                if (busy || enqueue && clock.Seconds >= 15 && Completed == 0)
                {
                    Completed++; PickedAt = clock.Seconds;
                    result = CoreJobTests.Job();
                }
            }
            return Task.FromResult(result);
        }
        public Task BeginAsync(CancellationToken ct) => Task.CompletedTask;
        public Task CommitAsync(CancellationToken ct) => Task.CompletedTask;
        public Task RollbackAsync(CancellationToken ct) => Task.CompletedTask;
        public ValueTask DisposeAsync() { Disposed = true; return ValueTask.CompletedTask; }
    }
}
