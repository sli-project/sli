using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Sli.Server.Notifications;
using Sli.Server.Operations;
using Xunit;

namespace Sli.Server.Tests.Notifications;

public sealed class SystemStatusNotificationTests
{
    private static readonly DateTimeOffset Start = new(2026, 12, 12, 1, 44, 0, TimeSpan.Zero);
    private static readonly TimeSpan Processing = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan Detection = TimeSpan.FromSeconds(30);

    private static JsonObject Problem(string key, string title = "worker_failed") => new()
    {
        ["row_key"] = key, ["title"] = title, ["subject"] = key == "semantic"
            ? "systemStatus.service.detection" : "systemStatus.service.processing"
    };

    [Fact]
    public void Alternating_cycles_hold_one_incident_then_require_a_full_stable_streak()
    {
        var incidents = new SystemStatusIncidents();
        const int cyclesPerHour = 360;
        for (int i = 0; i < 2 * cyclesPerHour; i++)
        {
            var at = Start + i * Processing;
            var problems = i % 2 == 0 ? new JsonArray(Problem("post_collection")) : new JsonArray();
            Assert.Single(incidents.Observe(problems, at, Processing));
        }
        var afterFlaps = Start.AddHours(2);
        for (int i = 0; i < cyclesPerHour - 2; i++)
            Assert.Single(incidents.Observe([], afterFlaps + i * Processing, Processing));
        Assert.Empty(incidents.Observe([], afterFlaps + (cyclesPerHour - 2) * Processing, Processing));
    }

    [Theory]
    [InlineData("worker_failed")]
    [InlineData("agent_offline")]
    [InlineData("collection_failed")]
    [InlineData("disk_full")]
    [InlineData("disk_forecast")]
    [InlineData("notification_counter_unreadable")]
    public void Two_separate_incidents_emit_two_pairs(string kind)
    {
        var incidents = new SystemStatusIncidents();
        for (int day = 0; day <= 1; day++)
        {
            var at = Start.AddDays(day);
            Assert.Single(incidents.Observe([Problem("source", kind)], at, Detection));
            Assert.Single(incidents.Observe([], at + Detection, Detection));
            Assert.Empty(incidents.Observe([], at + 2 * Detection, Detection));
            Assert.Empty(incidents.Observe([], at + 3 * Detection, Detection));
        }
    }

    [Fact]
    public void Recovery_ignores_duplicate_and_in_progress_heartbeats_and_resumes_after_restart()
    {
        var incidents = new SystemStatusIncidents();
        Assert.Single(incidents.Observe([Problem("semantic")], Start, Detection));
        var first = Start + Detection;
        Assert.Single(incidents.Observe([], first, Detection, _ => new(Detection, first)));

        var restarted = new SystemStatusIncidents();
        restarted.Restore(incidents.Snapshot());
        restarted.InterruptRecovery();
        var worker = new JsonObject { ["state"] = "active", ["status"] = "running", ["phase"] = "production_poll",
            ["expected_interval_seconds"] = 30, ["heartbeat_at"] = (first + Detection).ToString("O") };
        Assert.Single(restarted.Observe([], first + Detection, Detection, _ => SystemStatusNotifications.WorkerRecovery(worker)));
        Assert.Single(restarted.Observe([], first + Detection, Detection, _ => new(Detection, first)));

        var next = first + 2 * Detection;
        Assert.Single(restarted.Observe([], next, Detection, _ => new(Detection, next)));
        Assert.Empty(restarted.Observe([], next + Detection, Detection, _ => new(Detection, next + Detection)));
    }

    [Fact]
    public void Cycle_receipt_exposes_a_failure_between_observer_reads()
    {
        var incidents = new SystemStatusIncidents();
        Assert.Single(incidents.Observe([Problem("post_collection")], Start, Processing));
        Assert.Single(incidents.Observe([], Start + Processing, Processing, _ => new(Processing, Start + Processing, Start, 1, Start + Processing)));
        var missedFailure = Start + 2 * Processing;
        Assert.Single(incidents.Observe([], missedFailure + Processing, Processing,
            _ => new(Processing, missedFailure + Processing, missedFailure, 1, missedFailure + Processing)));
        Assert.Empty(incidents.Observe([], missedFailure + 3 * Processing, Processing,
            _ => new(Processing, missedFailure + 3 * Processing, missedFailure, 3, missedFailure + Processing)));
    }

    [Fact]
    public async Task Native_observation_counts_only_successes_after_the_latest_failed_cycle()
    {
        using var state = new Storage.StorageLifecycleTests.State();
        var files = new OperationsFiles(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Sli:DataDirectory"] = state.Path
        }).Build());
        await OperationsWorkerObservation.RunAsync("post_collection", () =>
        {
            OperationsWorkerObservation.RecordCycle(true);
            OperationsWorkerObservation.RecordCycle(false);
            OperationsWorkerObservation.RecordCycle(true);
            OperationsWorkerObservation.RecordCycle(true);
            return Task.FromResult(0);
        }, files, TestContext.Current.CancellationToken);
        var outcome = Assert.IsType<JsonObject>(files.NativeHeartbeat("post_collection")?["cycle_outcome"]);
        Assert.Equal(2, (long?)outcome["consecutive_successes"]);
        Assert.NotNull(outcome["last_failure_at"]);
        Assert.NotNull(outcome["streak_started_at"]);
    }

    [Fact]
    public void December_12_reconstruction_reduces_26_worker_transitions_to_two()
    {
        var incidents = new SystemStatusIncidents();
        var old = new HashSet<string>();
        string? subject = null;
        int legacyMessages = 0;
        var transitions = new List<string>();
        bool open = false;
        for (int second = 0; second <= 196 * 60; second += 10)
        {
            var at = Start.AddSeconds(second);
            int minute = second / 60;
            var problems = new JsonArray();
            if (minute < 136 && minute % 14 != 13) problems.Add(Problem("post_collection"));
            if (minute is >= 20 and <= 120 and not (50 or 90)) problems.Add(Problem("semantic"));

            if (second % 60 == 0)
            {
                var live = problems.Select(problem => (string)problem!["row_key"]!).ToHashSet();
                legacyMessages += old.Except(live).Count() + live.Except(old).Count();
                old = live;
            }

            var tracked = incidents.Observe(problems, at, Processing, key => key == "post_collection"
                ? new(Processing, at) : new(Detection, second % 30 == 0 ? at : null));
            bool active = SystemStatusNotifications.GroupWorkers(tracked, ref subject).Count > 0;
            if (active != open) transitions.Add(active ? "failed" : "recovered");
            open = active;
            if (minute < 136) Assert.True(open);
        }
        Assert.Equal(26, legacyMessages);
        Assert.Equal(["failed", "recovered"], transitions);
    }
}
