using System.Text.Json.Nodes;
using static Sli.Server.Operations.OpsJson;

namespace Sli.Server.Operations;

public sealed partial class OperationsService
{
    internal async Task<JsonObject> AgentEventAgeAsync(Guid? agentId, CancellationToken ct)
    {
        var now = Now;
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(TimeSpan.FromMilliseconds(1500));
        try
        {
            var samples = await queries.ReadAsync(OperationsSql.AgentEventAge, budget.Token,
                ("agent_id", agentId), ("now", now.UtcDateTime));
            return new() { ["state"] = samples.Count > 100 ? "partial" : "ok", ["checked_at_utc"] = Stamp(now),
                ["items"] = A(samples.Take(100)) };
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            return new() { ["state"] = "unavailable", ["checked_at_utc"] = Stamp(now), ["items"] = new JsonArray() };
        }
    }
}
