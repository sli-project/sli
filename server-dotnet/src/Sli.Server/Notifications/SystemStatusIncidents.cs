using System.Text.Json;
using System.Text.Json.Nodes;
using static Sli.Server.Operations.OpsJson;

namespace Sli.Server.Notifications;

internal readonly record struct SystemStatusRecovery(TimeSpan Interval, DateTimeOffset? Completed,
    DateTimeOffset? LastFailure = null, long? ConsecutiveSuccesses = null, DateTimeOffset? StreakStarted = null, bool Unavailable = false);

internal sealed class SystemStatusIncidents
{
    private sealed record Incident(JsonObject Problem, DateTimeOffset FirstFailure, DateTimeOffset LastFailure,
        int Successes = 0, DateTimeOffset? LastSuccess = null);

    private Dictionary<string, Incident> open = new(StringComparer.Ordinal);

    internal bool IsOpen(string key) => open.ContainsKey(key);
    internal JsonNode? Snapshot() => JsonSerializer.SerializeToNode(open);
    internal void Restore(JsonNode? snapshot) => open = snapshot?.Deserialize<Dictionary<string, Incident>>() ?? new(StringComparer.Ordinal);

    internal JsonArray Observe(JsonArray problems, DateTimeOffset observed, TimeSpan interval,
        Func<string, SystemStatusRecovery>? recovery = null)
    {
        var failing = problems.OfType<JsonObject>().ToDictionary(row => S(row["row_key"]), StringComparer.Ordinal);
        foreach (var (key, problem) in failing)
        {
            var firstFailure = open.TryGetValue(key, out var previous) ? previous.FirstFailure : observed;
            open[key] = new(problem, firstFailure, observed);
        }

        foreach (var (key, prior) in open.ToArray())
        {
            if (failing.ContainsKey(key)) continue;
            var cycle = recovery?.Invoke(key) ?? new SystemStatusRecovery(interval, observed);
            if (cycle.Unavailable)
            {
                open[key] = prior with { Successes = 0 };
                continue;
            }
            var incident = prior;
            if (cycle.LastFailure is { } failed && failed > incident.LastFailure)
                open[key] = incident = incident with { LastFailure = failed, Successes = 0 };
            if (cycle.Completed is not { } completed || completed <= incident.LastFailure || completed <= incident.LastSuccess) continue;
            // One good cycle can be the healthy half of an alternating failure.
            var required = Math.Min(Math.Max(2, 1 + (incident.LastFailure - incident.FirstFailure).Ticks / cycle.Interval.Ticks),
                Math.Max(1, TimeSpan.TicksPerHour / cycle.Interval.Ticks));
            long successes = cycle.StreakStarted > incident.LastFailure && cycle.ConsecutiveSuccesses is { } actual
                ? actual : incident.Successes + 1;
            if (successes >= required) open.Remove(key);
            else open[key] = incident with { Successes = (int)successes, LastSuccess = completed };
        }
        return new JsonArray(open.Values.Select(incident => incident.Problem.DeepClone()).ToArray());
    }

    internal void InterruptRecovery()
    {
        foreach (var (key, incident) in open.ToArray())
            open[key] = incident with { Successes = 0 };
    }
}
