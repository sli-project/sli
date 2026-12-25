using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Agents.Ingress;

namespace Sli.Server.Agents.Control;

internal static class WorkstationDefaultAssignment
{
    private const string Actor = "system:workstation-default";

    internal static bool IsCandidate(JsonObject agent) =>
        agent["machine_role"]?.ToString() == "workstation"
        && agent["rights_probe"]?["windows_product_type"]?.ToString() == "WinNT"
        && agent["collection_policy"]?["state"]?.ToString() == "active"
        && AgentPolicyAssignments.FindCurrent(agent["assigned_modules"]!.AsArray(), WorkstationsModule.ModuleId) is null;

    // Upgrade only a server-issued default, never a manually reduced profile.
    internal static bool LegacyDefault(JsonObject config)
    {
        if (config["allow_event_ids"] is not JsonArray ids || ids.Count != WorkstationJournalAdmission.LegacyEventIds.Length)
            return false;
        var previous = AgentModuleAssignmentRules.NormalizeWorkstation(new JsonObject
        {
            ["policy_revision"] = config["policy_revision"]?.DeepClone()
        }, true, WorkstationJournalAdmission.LegacyEventIds);
        return JsonNode.DeepEquals(previous, config);
    }

    internal static async Task<bool> UpgradeAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonObject agent,
        IAgentControlAudit audit, CancellationToken ct)
    {
        if (agent["machine_role"]?.ToString() != "workstation" || agent["collection_policy"]?["state"]?.ToString() != "active"
            || agent["rights_probe"]?["windows_product_type"]?.ToString() != "WinNT" || agent["template_id"] is not null
            || AgentPolicyAssignments.FindCurrent(agent["assigned_modules"]!.AsArray(), WorkstationsModule.ModuleId)
                is not JsonObject module || module["enabled"]?.GetValue<bool>() != true
            || module["config"] is not JsonObject config || !LegacyDefault(config)
            || !await WorkstationJournalAdmission.AdminAsync(db, tx, ct)) return false;
        await using var check = new NpgsqlCommand("""
            select actor=@actor or actor like 'enrollment:%' from sli_agent_audit
            where target=@agent and action='module_assign' and details->>'module_id'='sli.workstations'
            order by id desc limit 1
            """, db, tx);
        check.Parameters.AddWithValue("actor", Actor);
        check.Parameters.AddWithValue("agent", agent["id"]!.ToString());
        if (await check.ExecuteScalarAsync(ct) is not true) return false;
        // A new revision would disable accepted packets not imported yet (MarkDisabledAsync), so wait for the
        // consumer. A packet that a later one of the stream overtook is stuck and does not hold the change back.
        // "offset 0" keeps the later-packet probe a per-row walk of the (received_at,packet_id) index.
        await using var pending = new NpgsqlCommand("""
            select exists(select 1 from sli_agent_packet_inbox i
                where i.imported_at is null and i.module_disabled_at is null
                    and i.envelope->>'agent_id'=@agent and i.envelope->>'module_id'='sli.workstations'
                    and not exists(select 1 from sli_agent_packet_quarantine q where q.packet_id=i.packet_id)
                    and not exists(select 1 from sli_agent_packet_inbox later
                        where (later.received_at,later.packet_id)>(i.received_at,i.packet_id) and later.imported_at is not null
                            and later.envelope->>'agent_id'=@agent and later.envelope->>'module_id'='sli.workstations'
                        offset 0))
            """, db, tx);
        pending.Parameters.AddWithValue("agent", agent["id"]!.ToString());
        if (await pending.ExecuteScalarAsync(ct) is true) return false;
        await new AgentModuleAssignmentService(audit).AssignAsync(db, tx, JsonSerializer.SerializeToElement(new
        {
            agent_id = agent["id"], expected_revision = agent["policy_revision"], module_id = WorkstationsModule.ModuleId,
            enabled = true, config = new { allow_event_ids = WorkstationJournalAdmission.EventIds }
        }), Actor, ct, upgradeDefault: true);
        return true;
    }

    // Enrollment and authenticated check-in both own the agent row. Use the same
    // assignment transaction and grant checks as an operator-initiated enable.
    internal static async Task<bool> ReconcileAsync(NpgsqlConnection db, NpgsqlTransaction tx, Guid agent,
        IAgentControlAudit audit, CancellationToken ct)
    {
        if (!await WorkstationJournalAdmission.AvailableAsync(db, tx, ct)
            || !await WorkstationJournalAdmission.PluginEnabledAsync(db, tx, ct)) return false;

        bool expanded = await WorkstationJournalAdmission.ExpandedAsync(db, tx, ct);
        // A redeemed server-built installer grant is the administrator's approval.
        // Approval for other enrollments still comes from the group or named token.
        string packageApproval = expanded ? "public.workstation_package_approved459(a.id) or " : "";
        await using var eligible = new NpgsqlCommand($$"""
            select exists(
                select 1 from sli_agents a
                join sli_agent_enrollment_tokens e on e.enrolled_agent_id=a.id
                where a.id=@agent and a.status='active' and a.machine_role='workstation'
                    and a.rights_probe->>'windows_product_type'='WinNT' and a.collection_policy->>'state'='active'
                    and a.template_id is null and e.used_at is not null and e.replacement_for is null
                    and ({{packageApproval}}exists(select 1 from sli_agent_group_approval_links link where link.enrollment_token_id=e.id)
                        or exists(select 1 from sli_agent_audit approval where approval.target=e.id::text
                            and approval.action='token_create'
                            and lower(approval.details->>'registration_host_name')=lower(a.registration_host_name)))
                    and coalesce((select actor=@actor or actor like 'enrollment:%' from sli_agent_audit change
                        where change.target=a.id::text and change.action='module_assign'
                            and change.details->>'module_id'='sli.workstations'
                        order by id desc limit 1), not exists(
                            select 1 from jsonb_array_elements(a.assigned_modules) m
                            where coalesce(m->>'module_id',m#>>'{}')='sli.workstations'))
            )
            """, db, tx);
        eligible.Parameters.AddWithValue("agent", agent);
        eligible.Parameters.AddWithValue("actor", Actor);
        if (await eligible.ExecuteScalarAsync(ct) is not true) return false;

        const string savepoint = "workstation_default";
        await tx.SaveAsync(savepoint, ct);
        try
        {
            await new AgentModuleAssignmentService(audit).AssignAsync(db, tx, JsonSerializer.SerializeToElement(new
            {
                agent_id = agent, module_id = WorkstationsModule.ModuleId, enabled = true,
            }), Actor, ct);
        }
        catch (AgentControlException error) when (error.Message is "agent_source_not_bound" or "agent_channel_owner_conflict"
            or "workstation_journal_profile_unsupported" or "module_disabled" or AgentPolicy.UnsupportedModuleCode)
        {
            await tx.RollbackAsync(savepoint, ct);
            await tx.ReleaseAsync(savepoint, ct);
            return false;
        }
        await tx.ReleaseAsync(savepoint, ct);
        return true;
    }
}
