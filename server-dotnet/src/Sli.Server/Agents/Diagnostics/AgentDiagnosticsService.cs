using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;

namespace Sli.Server.Agents.Diagnostics;

public sealed class AgentDiagnosticsService(AgentLifecycleService lifecycle,IAgentControlAudit audit,TimeProvider clock)
{
    public async Task<JsonObject> RevocationsAsync(NpgsqlConnection db,NpgsqlTransaction tx,long after,CancellationToken ct)
    {
        await using(var gate=new NpgsqlCommand("select pg_advisory_xact_lock(hashtext('sli-agent-revocations'))",db,tx))await gate.ExecuteNonQueryAsync(ct);
        await using var q=new NpgsqlCommand("select to_jsonb(f)::text from (select id,target as agent_id,details->>'serial' as serial,occurred_at as revoked_at from sli_agent_audit where action='revoke' and id>@after order by id limit 500) f",db,tx);
        q.Parameters.AddWithValue("after",after);var items=new JsonArray();
        await using(var r=await q.ExecuteReaderAsync(ct))while(await r.ReadAsync(ct))items.Add(AgentControlJson.Row(r.GetString(0)));
        return new JsonObject{["items"]=items,["next_cursor"]=items.Count>0?items[^1]!["id"]!.DeepClone():JsonValue.Create(after)};
    }
    public async Task<JsonObject> LocalUninstallAsync(NpgsqlConnection db,NpgsqlTransaction tx,AgentIdentity agent,CancellationToken ct)
    {
        bool pending;
        await using(var q=new NpgsqlCommand("select command_id,state,requested_at from sli_agent_removals where agent_id=@id for update",db,tx))
        {
            q.Parameters.AddWithValue("id",agent.Id);await using var r=await q.ExecuteReaderAsync(ct);
            pending=await r.ReadAsync(ct)&&r.GetString(1)!="state_cleaned";
        }
        if(!pending)await lifecycle.RequestRemovalAsync(db,tx,JsonSerializer.SerializeToElement(new{operation_id=Guid.NewGuid(),agent_ids=new[]{agent.Id}}),"agent:"+agent.Id,ct);
        return await AgentClientControlService.RemovalCommandAsync(db,tx,agent,ct);
    }
    public async Task<JsonObject> RemovalResultAsync(NpgsqlConnection db,NpgsqlTransaction tx,AgentIdentity agent,JsonNode? body,CancellationToken ct)
    {
        var result=AgentDiagnosticRules.RemovalResult(body);
        await using(var q=new NpgsqlCommand("select command_id,state,requested_at from sli_agent_removals where agent_id=@id for update",db,tx))
        {
            q.Parameters.AddWithValue("id",agent.Id);await using var r=await q.ExecuteReaderAsync(ct);
            if(!await r.ReadAsync(ct)||r.GetString(1)=="state_cleaned"||r.GetGuid(0)!=result.CommandId)throw new AgentControlException("agent_removal_replay",409);
        }
        await using(var q=new NpgsqlCommand("update sli_agent_removals set state=@state,reason=@reason,reported_at=clock_timestamp() where agent_id=@id",db,tx))
        {
            q.Parameters.AddWithValue("state",result.State);q.Parameters.AddWithValue("reason",NpgsqlDbType.Text,(object?)result.Reason??DBNull.Value);q.Parameters.AddWithValue("id",agent.Id);await q.ExecuteNonQueryAsync(ct);
        }
        await audit.AppendAsync(db,tx,"removal_result","agent:"+agent.Id,agent.Id.ToString(),new{command_id=result.CommandId,state=result.State,reason=result.Reason},ct);
        return new JsonObject{["state"]=result.State};
    }
    public async Task<JsonObject> WindowsAuditAsync(NpgsqlConnection db,NpgsqlTransaction tx,AgentIdentity agent,JsonNode? body,CancellationToken ct,
        System.Security.Cryptography.ECDsa? key = null)
    {
        JsonObject stored;
        await using(var q=new NpgsqlCommand("select to_jsonb(a)::text from sli_agents a where id=@id",db,tx))
        {q.Parameters.AddWithValue("id",agent.Id);stored=JsonNode.Parse((string?)await q.ExecuteScalarAsync(ct)??throw new InvalidOperationException("agent_identity_unavailable"))!.AsObject();}
        var change=AgentWindowsAuditReport.Prepare(stored,body,clock.GetUtcNow(),key);
        if(change.Write)
        {
            if (change.State["dc_health"] is JsonObject health)
                await SnapshotPublication.AdPublicationPreparation.BindLocalHealthAsync(db, tx, agent.Id, stored, change.State, health, ct);
            var now = clock.GetUtcNow();
            bool verified = stored["rights_probe"]?[AgentDcRoleConfirmation.Pending]?.ToString() == "report"
                && stored["machine_role"]?.ToString() == "domain_controller"
                && stored["rights_probe"]?["windows_product_type"]?.ToString() == "LanmanNT"
                && stored["rights_probe"]?["identity_conflict"] is null
                && change.State["families"]?["domain_controller"] is JsonObject
                && AgentDcAuditPlanService.HasCurrentObservation(change.State, stored["policy_revision"]!.GetValue<long>(),
                    stored["applied_policy_revision"]?.GetValue<long>(), stored["collection_policy"]?["interval_seconds"]?.GetValue<int>() ?? 60, now)
                && Iso8601.TryParseUtc(change.State["checked_at"]?.ToString(), out var check)
                && (!Iso8601.TryParseUtc(stored["windows_audit"]?["checked_at"]?.ToString(), out var prior) || check > prior);
            await using var q=new NpgsqlCommand(verified
                ? "update sli_agents set windows_audit=@state,rights_probe=rights_probe - @pending::text where id=@id"
                : "update sli_agents set windows_audit=@state where id=@id",db,tx);
            if (verified) q.Parameters.AddWithValue("pending", AgentDcRoleConfirmation.Pending);
            q.Parameters.AddWithValue("state",NpgsqlDbType.Jsonb,change.State.ToJsonString());q.Parameters.AddWithValue("id",agent.Id);await q.ExecuteNonQueryAsync(ct);
            if (change.State[WorkstationFolderAudit.ReportKey] is JsonArray folderTargets && folderTargets.Count > 0
                && await WorkstationFolderAuditControl.TableAvailableAsync(db, tx, ct))
                await UpdateFolderAuditTargetsAsync(db, tx, agent.Id, stored, folderTargets, ct);
        }
        return new JsonObject{["windows_audit"]=change.State};
    }

    private static async Task UpdateFolderAuditTargetsAsync(NpgsqlConnection db, NpgsqlTransaction tx,
        Guid agentId, JsonObject storedAgent, JsonArray reportedTargets, CancellationToken ct)
    {
        foreach (var row in reportedTargets.OfType<JsonObject>())
        {
            if (!Guid.TryParseExact(AgentDiagnosticRules.Text(row["target_id"]), "D", out var targetId))
                continue;

            string rawStatus = AgentDiagnosticRules.Text(row["status"]) ?? "pending";
            string mappedStatus = rawStatus switch
            {
                "applied" => "active",
                "blocked_path" or "gpo_conflict" or "path_not_found" => "error",
                _ => rawStatus,
            };
            string statusDetail = AgentDiagnosticRules.Text(row["status_detail"])
                ?? AgentDiagnosticRules.Text(row["detail"])
                ?? AgentDiagnosticRules.Text(row["error"])
                ?? (mappedStatus != rawStatus && rawStatus != "applied" ? rawStatus : "");
            DateTime? updatedAt = Iso8601.TryParseUtc(AgentDiagnosticRules.Text(row["updated_at_utc"]), out var ts)
                ? ts.UtcDateTime
                : null;

            await using var cmd = new NpgsqlCommand($"""
                update public.workstation_folder_audit_targets625 t
                set status = @status,
                    status_detail = @status_detail,
                    updated_at = coalesce(@updated_at, statement_timestamp())
                where t.target_id = @target_id
                  and t.revoked_at is null
                  and {WorkstationFolderAuditControl.AgentOwnershipPredicate}
                """, db, tx);
            cmd.Parameters.AddWithValue("target_id", targetId);
            cmd.Parameters.AddWithValue("status", mappedStatus);
            cmd.Parameters.AddWithValue("status_detail", statusDetail);
            cmd.Parameters.AddWithValue("updated_at", NpgsqlDbType.TimestampTz, (object?)updatedAt ?? DBNull.Value);
            await WorkstationFolderAuditControl.BindAgentOwnershipAsync(db, tx, cmd, agentId, storedAgent, ct);
            await cmd.ExecuteNonQueryAsync(ct);
        }
    }
}
