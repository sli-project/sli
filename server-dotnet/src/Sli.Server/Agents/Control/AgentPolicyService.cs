using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Access.Administration;

namespace Sli.Server.Agents.Control;

public sealed class AgentPolicyService(IAgentControlAudit audit) : IAgentPolicyService
{
    private enum PolicyOrigin { Legacy, DomainControllerAudit, WorkstationAudit, FirewallAudit }

    public Task<JsonElement> UpdateControlAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonElement payload, string actor, CancellationToken ct)
        => UpdateAsync(db, tx, payload, actor, PolicyOrigin.Legacy, ct);

    internal Task<JsonElement> UpdateAuditPlanAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonElement payload, string actor, CancellationToken ct)
        => UpdateAsync(db, tx, payload, actor, PolicyOrigin.DomainControllerAudit, ct);

    internal Task<JsonElement> UpdateWorkstationAuditPlanAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonElement payload, string actor, CancellationToken ct)
        => UpdateAsync(db, tx, payload, actor, PolicyOrigin.WorkstationAudit, ct);

    internal Task<JsonElement> UpdateFirewallAuditPlanAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonElement payload, string actor, CancellationToken ct)
        => UpdateAsync(db, tx, payload, actor, PolicyOrigin.FirewallAudit, ct);

    private async Task<JsonElement> UpdateAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonElement payload, string actor, PolicyOrigin origin, CancellationToken ct)
    {
        if (payload.ValueKind != JsonValueKind.Object || !payload.EnumerateObject().Select(p => p.Name).ToHashSet().SetEquals(["agent_id", "expected_revision", "collection_policy"])
            || payload.GetProperty("collection_policy").ValueKind != JsonValueKind.Object
            || origin == PolicyOrigin.Legacy && payload.GetProperty("collection_policy").EnumerateObject().Any(item =>
                AgentDcAuditPlanService.IsPlanKey(item.Name) || AgentWorkstationAuditConsent.IsPlanKey(item.Name)))
            throw new AgentControlException("invalid_agent_collection_policy");
        var changesRequested = payload.GetProperty("collection_policy");
        if (origin != PolicyOrigin.FirewallAudit && changesRequested.EnumerateObject().Any(item => AgentFirewallAuditConsent.IsPlanKey(item.Name))
            || origin == PolicyOrigin.FirewallAudit && changesRequested.EnumerateObject().Any(item =>
                item.Name is not (FirewallAuditPlan.Selection or AgentFirewallAuditConsent.ProfileKey)))
            throw new AgentControlException("invalid_agent_collection_policy");
        Guid id = AgentControlJson.Id(payload.GetProperty("agent_id"));
        JsonObject agent;
        await using (var read = new NpgsqlCommand("select to_jsonb(a) from sli_agents a where id=@id for update", db, tx))
        {
            read.Parameters.AddWithValue("id", id);
            if (await read.ExecuteScalarAsync(ct) is not string row) throw new AgentControlException("agent_not_found", 404);
            agent = JsonNode.Parse(row)!.AsObject();
        }
        if (agent["status"]!.GetValue<string>() != "active") throw new AgentControlException("agent_disabled", 409);
        long current = agent["policy_revision"]!.GetValue<long>(); var expected = payload.GetProperty("expected_revision");
        if (expected.ValueKind != JsonValueKind.Number || !expected.TryGetInt64(out long n) || n != current) throw new AgentControlException("agent_policy_revision_conflict", 409);
        if (current >= 9007199254740991) throw new AgentControlException("agent_policy_revision_exhausted", 409);
        long revision = current + 1;
        var oldControl = AgentPolicyStore.NormalizeCollectionPolicy(AgentControlJson.Element(agent["collection_policy"]!));
        if (origin == PolicyOrigin.Legacy && oldControl.TryGetProperty("dc_audit_groups", out _)
            && payload.GetProperty("collection_policy").EnumerateObject().Any(item => item.Value.ValueKind == JsonValueKind.True
                && item.Name is "manage_windows_audit" or "audit_process_command_line" or "manage_domain_root_sacl"))
            throw new AgentControlException("agent_audit_plan_required", 409);
        bool hasWorkstationPlan = oldControl.TryGetProperty(WorkstationAuditPlan.GroupsKey, out _);
        bool requiresWorkstationPlan = hasWorkstationPlan || agent["machine_role"]?.ToString() == "workstation"
            && agent["rights_probe"]?[AgentWorkstationAuditConsent.CapabilityKey]?.GetValue<bool>() == true;
        if (origin == PolicyOrigin.Legacy && requiresWorkstationPlan && payload.GetProperty("collection_policy").EnumerateObject().Any(item =>
            item.Name is "manage_windows_audit" or "audit_process_command_line" && (hasWorkstationPlan || item.Value.ValueKind == JsonValueKind.True)))
            throw new AgentControlException("agent_audit_plan_required", 409);
        var merged = origin == PolicyOrigin.DomainControllerAudit ? AgentDcAuditConsent.Effective(agent) : JsonNode.Parse(oldControl.GetRawText())!.AsObject();
        foreach (var property in payload.GetProperty("collection_policy").EnumerateObject()) merged[property.Name] = JsonNode.Parse(property.Value.GetRawText());
        if (origin == PolicyOrigin.DomainControllerAudit && merged.ContainsKey("dc_audit_groups")) merged[AgentDcAuditConsent.RegistrationKey] = id.ToString("D");
        if (origin == PolicyOrigin.WorkstationAudit) merged[AgentWorkstationAuditConsent.RegistrationKey] = id.ToString("D");
        if (origin == PolicyOrigin.FirewallAudit)
        {
            merged[AgentFirewallAuditConsent.RegistrationKey] = id.ToString("D");
            if (!changesRequested.TryGetProperty(AgentFirewallAuditConsent.ProfileKey, out _)) merged.Remove(AgentFirewallAuditConsent.ProfileKey);
        }
        var control = AgentPolicyStore.NormalizeCollectionPolicy(AgentControlJson.Element(merged));
        var modules = AgentControlJson.Element(agent["assigned_modules"]!);
        await AgentPolicyStore.SnapshotAsync(db, tx, id, current, modules, oldControl, ct);
        await AgentPolicyStore.SnapshotAsync(db, tx, id, revision, modules, control, ct);
        await using (var update = new NpgsqlCommand("update sli_agents set collection_policy=@control::jsonb,policy_revision=@revision where id=@id", db, tx))
        { update.Parameters.AddWithValue("control", control.GetRawText()); update.Parameters.AddWithValue("revision", revision); update.Parameters.AddWithValue("id", id); await update.ExecuteNonQueryAsync(ct); }
        agent["collection_policy"] = JsonNode.Parse(control.GetRawText());
        var visibleControl = AgentDcAuditConsent.Effective(agent);
        AgentWorkstationAuditConsent.Limit(visibleControl, agent, capable: true);
        AgentFirewallAuditConsent.RemovePrivateKeys(visibleControl);
        visibleControl.Remove(AgentDcAuditPlanService.JournalKey);
        visibleControl.Remove(AgentWorkstationAuditConsent.RemovedKey);
        var previous = JsonNode.Parse(oldControl.GetRawText())!.AsObject();
        previous.Remove(AgentDcAuditPlanService.JournalKey);
        previous.Remove(AgentWorkstationAuditConsent.RemovedKey);
        var fields = changesRequested.EnumerateObject().Select(p => p.Name)
            .Where(key => key is not (AgentDcAuditPlanService.JournalKey or AgentWorkstationAuditConsent.RemovedKey))
            .Distinct().Order(StringComparer.Ordinal).ToArray();
        if (fields.Length != 0)
        {
            var details = visibleControl.DeepClone().AsObject();
            details["revision"] = revision;
            details["changed_fields"] = JsonSerializer.SerializeToNode(fields);
            await audit.AppendAsync(db, tx, "policy_update", actor, id.ToString(), details, ct);
            var changes = AssignmentAudit.SettingsChanges(previous, visibleControl, fields);
            await AgentControlAudit.AppendSettingsAsync(audit, tx, actor, id, agent, changes, ct);
        }
        return JsonSerializer.SerializeToElement(new { agent_id = id, policy_revision = revision, collection_policy = visibleControl });
    }
}
