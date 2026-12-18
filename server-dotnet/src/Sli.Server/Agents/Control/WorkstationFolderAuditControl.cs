using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;
using Sli.Agent.Core;
using Sli.Server.Agents.Ingress;

namespace Sli.Server.Agents.Control;

internal static class WorkstationFolderAuditControl
{
    internal const string AgentOwnershipPredicate = """
        (
            t.agent_id = @agent_id
            or (
                t.agent_id is null
                and (
                    t.station_key = @agent_id_text
                    or t.station_key = @agent_key
                    or lower(btrim(t.station_key) collate pg_catalog.pg_unicode_fast) = any(@station_names)
                    or (
                        strpos(btrim(t.station_key), '.') = 0
                        and lower(btrim(t.station_key) collate pg_catalog.pg_unicode_fast) = any(@netbios_names)
                    )
                    or (
                        @reg_netbios is not null
                        and lower(split_part(btrim(t.station_key), '.', 1) collate pg_catalog.pg_unicode_fast) = @reg_netbios
                    )
                    or exists (
                        select 1 from sli_plugin_workstations.station_inventory si
                        where si.agent_key in (@agent_id_text, @agent_key)
                          and (
                              t.station_key = si.station_id
                              or (si.ad_computer_id is not null and t.station_key = 'ws:ad:' || si.ad_computer_id::text)
                              or (si.entity_id is not null and t.station_key = 'ws:ad:' || si.entity_id::text)
                          )
                    )
                    or exists (
                        select 1 from public.sli_agent_audit issued
                        join public.sli_agent_group_approval_links c
                          on issued.actor = 'enrollment:' || c.enrollment_token_id::text
                        join public.sli_agent_group_requests r on r.id = c.request_id
                        where issued.target = @agent_id_text and issued.action = 'issue'
                          and t.station_key = 'ws:ad:' || r.computer_entity_id::text
                    )
                    or exists (
                        select 1 from public.core_entity_scope_resources csr
                        join public.core_entity_associations cea on cea.source_entity_id = csr.entity_id
                        where csr.natural_key = 'core:' || encode(sha256(convert_to(
                              '["device","sli.agent.key","agent-registry","' || @agent_id_text || '"]', 'UTF8')), 'hex')
                          and csr.plugin_id = 'sli.workstations'
                          and csr.entity_type = 'device' and csr.resolution = 'resolved'
                          and cea.relation = 'directory_computer'
                          and t.station_key = 'ws:ad:' || cea.target_entity_id::text
                    )
                )
            )
        )
        """;

    internal static async Task<bool> TableAvailableAsync(NpgsqlConnection db, NpgsqlTransaction tx, CancellationToken ct)
    {
        await using var exists = new NpgsqlCommand(
            "select to_regclass('public.workstation_folder_audit_targets625') is not null", db, tx);
        return await exists.ExecuteScalarAsync(ct) is true;
    }

    internal static async Task BindAgentOwnershipAsync(
        NpgsqlConnection db,
        NpgsqlTransaction tx,
        NpgsqlCommand cmd,
        Guid agentId,
        JsonObject? agent,
        CancellationToken ct)
    {
        string agentIdText = agentId.ToString("D");
        string agentKey = Guid.TryParse(agent?["source_agent_id"]?.ToString(), out var sourceAgent) && sourceAgent != Guid.Empty
            ? sourceAgent.ToString("D")
            : agentIdText;

        var fullNames = new HashSet<string>(StringComparer.Ordinal);
        var netbiosNames = new HashSet<string>(StringComparer.Ordinal);
        string? regNetbios = null;

        void AddName(string? raw, bool fromRegistration = false)
        {
            if (string.IsNullOrWhiteSpace(raw)) return;
            string normalized = raw.Trim().TrimEnd('.').ToLowerInvariant();
            if (normalized.Length == 0) return;
            fullNames.Add(normalized);
            int dot = normalized.IndexOf('.');
            if (dot > 0)
            {
                netbiosNames.Add(normalized[..dot]);
            }
            else
            {
                netbiosNames.Add(normalized);
                if (fromRegistration) regNetbios = normalized;
            }
        }

        AddName(agent?["registration_host_name"]?.ToString(), fromRegistration: true);

        await using (var scopeExists = new NpgsqlCommand(
            "select to_regprocedure('public.workstation_journal_scope412(uuid,text,text)') is not null", db, tx))
        {
            if (await scopeExists.ExecuteScalarAsync(ct) is true)
            {
                await using var scopeCmd = new NpgsqlCommand(
                    "select computer, alias from public.workstation_journal_scope412(@id, null, null)", db, tx);
                scopeCmd.Parameters.AddWithValue("id", agentId);
                await using var reader = await scopeCmd.ExecuteReaderAsync(ct);
                if (await reader.ReadAsync(ct))
                {
                    AddName(reader.IsDBNull(0) ? null : reader.GetString(0));
                    AddName(reader.IsDBNull(1) ? null : reader.GetString(1));
                }
            }
        }

        cmd.Parameters.AddWithValue("agent_id", agentId);
        cmd.Parameters.AddWithValue("agent_id_text", agentIdText);
        cmd.Parameters.AddWithValue("agent_key", agentKey);
        cmd.Parameters.AddWithValue("station_names", NpgsqlDbType.Array | NpgsqlDbType.Text, fullNames.ToArray());
        cmd.Parameters.AddWithValue("netbios_names", NpgsqlDbType.Array | NpgsqlDbType.Text, netbiosNames.ToArray());
        cmd.Parameters.AddWithValue("reg_netbios", NpgsqlDbType.Text, (object?)regNetbios ?? DBNull.Value);
    }

    internal static async Task<JsonArray?> LoadActiveTargetsForAgentAsync(NpgsqlConnection db, NpgsqlTransaction tx,
        Guid agentId, CancellationToken ct)
    {
        if (agentId == Guid.Empty) return null;
        await using var read = new NpgsqlCommand("select to_jsonb(a)::text from public.sli_agents a where id = @id", db, tx);
        read.Parameters.AddWithValue("id", agentId);
        if (await read.ExecuteScalarAsync(ct) is not string raw) return null;
        return await LoadActiveTargetsAsync(db, tx, JsonNode.Parse(raw)!.AsObject(), ct);
    }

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

        if (!await TableAvailableAsync(db, tx, ct))
            return null;

        await using var cmd = new NpgsqlCommand($"""
            select t.target_id, t.local_path, t.recursive, t.audit_read,
                   t.audit_write_delete, t.audit_permissions, t.audit_denials
            from public.workstation_folder_audit_targets625 t
            where t.revoked_at is null
              and {AgentOwnershipPredicate}
            order by t.created_at, t.target_id
            limit 16
            """, db, tx);
        await BindAgentOwnershipAsync(db, tx, cmd, agentId, agent, ct);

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

    internal static JsonObject WithFolderTargets(JsonObject config, JsonArray? targets)
    {
        if (targets is not { Count: > 0 }) return config;
        var clone = (JsonObject)config.DeepClone();
        clone[WorkstationFolderAudit.ReportKey] = targets.DeepClone();
        return clone;
    }
}
