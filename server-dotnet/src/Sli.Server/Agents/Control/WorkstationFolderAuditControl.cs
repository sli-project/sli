using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Agents.Ingress;

namespace Sli.Server.Agents.Control;

internal static class WorkstationFolderAuditControl
{
    internal static async Task<JsonArray?> LoadActiveTargetsAsync(NpgsqlConnection db, NpgsqlTransaction tx,
        JsonObject agent, CancellationToken ct)
    {
        if (agent["assigned_modules"] is not JsonArray modules
            || AgentPolicyAssignments.FindCurrent(modules, WorkstationsModule.ModuleId) is not { } assignment
            || assignment["enabled"]?.GetValue<bool>() != true
            || assignment["config"] is not JsonObject)
            return null;

        if (!Guid.TryParse(agent["id"]?.ToString(), out var agentId) || agentId == Guid.Empty)
            return null;

        await using (var exists = new NpgsqlCommand(
            "select to_regclass('public.workstation_folder_audit_targets625') is not null", db, tx))
        {
            if (await exists.ExecuteScalarAsync(ct) is not true)
                return null;
        }

        string agentIdText = agentId.ToString("D");
        string agentKey = Guid.TryParse(agent["source_agent_id"]?.ToString(), out var sourceAgent) && sourceAgent != Guid.Empty
            ? sourceAgent.ToString("D")
            : agentIdText;

        await using var cmd = new NpgsqlCommand("""
            select t.target_id, t.local_path, t.recursive, t.audit_read,
                   t.audit_write_delete, t.audit_permissions, t.audit_denials
            from public.workstation_folder_audit_targets625 t
            where t.revoked_at is null
              and (
                  t.agent_id = @agent_id
                  or t.station_key = @agent_id_text
                  or t.station_key = @agent_key
                  or exists (
                      select 1 from public.sli_agent_audit issued
                      join public.sli_agent_group_approval_links c
                        on issued.actor = 'enrollment:' || c.enrollment_token_id::text
                      join public.sli_agent_group_requests r on r.id = c.request_id
                      where issued.target = @agent_id_text and issued.action = 'issue'
                        and t.station_key = 'ws:ad:' || r.computer_entity_id::text
                  )
              )
            order by t.created_at, t.target_id
            limit 16
            """, db, tx);
        cmd.Parameters.AddWithValue("agent_id", agentId);
        cmd.Parameters.AddWithValue("agent_id_text", agentIdText);
        cmd.Parameters.AddWithValue("agent_key", agentKey);

        var targets = new JsonArray();
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            targets.Add(new JsonObject
            {
                ["target_id"] = reader.GetGuid(0).ToString("D"),
                ["path"] = reader.GetString(1),
                ["recursive"] = reader.GetBoolean(2),
                ["audit_read"] = reader.GetBoolean(3),
                ["audit_write_delete"] = reader.GetBoolean(4),
                ["audit_permissions"] = reader.GetBoolean(5),
                ["audit_denials"] = reader.GetBoolean(6),
            });
        }

        return targets.Count > 0 ? targets : null;
    }
}
