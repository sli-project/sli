using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Access.Administration;

namespace Sli.Server.Agents.Control;

public sealed class AgentControlException(string code, int status = 400, string[]? allowedHosts = null) : Exception(code)
{
    public int Status { get; } = status;
    public string[]? AllowedHosts { get; } = allowedHosts;
    public int[]? AllowedEventIds { get; init; }
}

public interface IAgentControlAudit
{
    Task AppendAsync(NpgsqlConnection db, NpgsqlTransaction tx, string action, string actor, string target, object details, CancellationToken ct);
}

public sealed class AgentControlAudit : IAgentControlAudit
{
    // A single plan request may update multiple modules and the collection policy.
    internal JsonArray Changes { get; } = new();
    internal string? Host { get; private set; }

    internal async Task RecordAsync(NpgsqlTransaction tx, Auth.Principal principal, string? address, Guid agentId, bool plan, CancellationToken ct)
    {
        await using var lookup = new NpgsqlCommand("select coalesce(registration_host_name,instance_name) from sli_agents where id=@id", tx.Connection, tx);
        lookup.Parameters.AddWithValue("id", agentId);
        string? host = Host ?? await lookup.ExecuteScalarAsync(ct) as string;
        await ActionJournal.AppendAsync(tx, principal.Type, principal.Id, principal.Username, address,
            "agents", plan ? "audit_plan" : "agent_collection_update", "agent", agentId.ToString(), host ?? "SLI",
            "/app/agents/" + agentId, Changes, ct);
    }

    internal static Task AppendSettingsAsync(IAgentControlAudit audit, NpgsqlTransaction tx, string actor, Guid agentId, JsonObject agent,
        JsonArray changes, CancellationToken ct, string? module = null)
    {
        var parts = actor.Split(':', 2);
        if (changes.Count == 0 || parts.Length != 2 || parts[0] is not ("session" or "api_key")
            || !long.TryParse(parts[1], out long user) || user <= 0) return Task.CompletedTask;
        string? host = agent["registration_host_name"]?.GetValue<string>() ?? agent["instance_name"]?.GetValue<string>();
        if (audit is AgentControlAudit request)
        {
            request.Host = host;
            foreach (var row in ActionJournal.Settings(changes)) request.Changes.Add(row!.DeepClone());
        }
        var details = new JsonObject { ["object_name"] = host?[..Math.Min(host.Length, 253)],
            ["module_id"] = module, ["changes"] = changes };
        return AssignmentAudit.AppendEventAsync(tx, new AssignmentActor(parts[0], user), "agent_collection_update",
            null, null, "agent", agentId.ToString(), null, details, null, ct);
    }

    public async Task AppendAsync(NpgsqlConnection db, NpgsqlTransaction tx, string action, string actor, string target, object details, CancellationToken ct)
    {
        await using var query = new NpgsqlCommand("insert into sli_agent_audit(action,actor,target,details) values(@action,@actor,@target,@details::jsonb)", db, tx);
        query.Parameters.AddWithValue("action", action); query.Parameters.AddWithValue("actor", actor); query.Parameters.AddWithValue("target", target);
        query.Parameters.AddWithValue("details", JsonSerializer.Serialize(details)); await query.ExecuteNonQueryAsync(ct);
    }
}

public interface IAgentPolicyService
{
    Task<JsonElement> UpdateControlAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonElement payload, string actor, CancellationToken ct);
}
