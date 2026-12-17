using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Ingress;

namespace Sli.Server.Agents.Registry;

public sealed partial class AgentEnrollmentService
{
    private static void SelectCoreGroups(JsonObject control, Guid id, IEnumerable<string> groups)
    {
        control["dc_audit_groups"] = JsonSerializer.SerializeToNode(groups);
        control[AgentDcAuditConsent.RegistrationKey] = id.ToString("D");
    }

    // The old plan editor was additive. A group never offered/selected is
    // different from one present in an earlier revision and then removed.
    internal static JsonObject? UpgradeDcPolicy(JsonObject agent, IEnumerable<string> previouslySelected, bool subscribeNtlm = false)
    {
        var modules = agent["assigned_modules"]!.DeepClone().AsArray();
        var live = AgentPolicyAssignments.FindCurrent(modules, AdDcModule.ModuleId);
        if (live?["enabled"]?.GetValue<bool>() != true || live["config"] is not JsonObject config) return null;
        // The binding issuer validates the old assignment too. Never invent
        // missing settings or publish a revision for an incomplete legacy row.
        try
        {
            if (!JsonNode.DeepEquals(config, AgentModuleAssignmentRules.NormalizeAd(config, false))) return null;
        }
        catch (AgentException error) when (error.Code == "agent_ad_dc_config_invalid")
        {
            return null;
        }
        var control = agent["collection_policy"]!.DeepClone().AsObject();
        bool planned = control["dc_audit_groups"] is JsonArray;
        // A replacement registration never inherits Windows management consent.
        if (planned && AgentDcAuditConsent.Effective(agent)["dc_audit_groups"] is null) return null;
        var selected = planned ? AgentDcAuditPlanService.ReadGroups(AgentControlJson.Element(control["dc_audit_groups"]!)) : [];
        var removed = planned ? previouslySelected.Except(selected) : [];
        var core = DcAuditPlan.CoreGroups.Except(removed).ToArray();
        var added = subscribeNtlm ? [] : core.Except(selected).ToArray();
        if (core.Length == 0) return null;
        JsonObject? updated;
        if (subscribeNtlm)
        {
            // Collection only. Never grant the Windows audit plan permission to change NTLM settings.
            if (!NeedsNtlmSubscription(agent) || removed.Contains("ntlm_dc")) return null;
            updated = config.DeepClone().AsObject();
            updated["channels"]![DcCursor.Ntlm] = true;
            if (config["allow_event_ids"] is JsonArray allowed)
                updated["allow_event_ids"] = JsonSerializer.SerializeToNode(allowed.Select(id => id!.GetValue<int>())
                    .Union(DcAuditPlan.NtlmAuditEvents).Order());
        }
        else
        {
            updated = UpgradeCore(config, control, core, selected);
        }
        if (added.Length == 0 && updated is null) return null;
        var id = Guid.Parse(agent["id"]!.ToString());
        if (added.Length > 0) SelectCoreGroups(control, id, selected.Concat(added));
        long current = agent["policy_revision"]!.GetValue<long>();
        long revision = AgentModuleAssignmentRules.NextRevision(current, current);
        if (updated is not null)
        {
            updated["policy_revision"] = revision.ToString(CultureInfo.InvariantCulture);
            live["config"] = AgentAdDcValidator.NormalizePolicy(updated, false);
        }
        AgentModuleAssignmentRules.ValidateChannelOwnership(modules);
        var result = agent.DeepClone().AsObject();
        result["collection_policy"] = control;
        result["assigned_modules"] = modules;
        result["policy_revision"] = revision;
        if (CanonicalJson.Length(AgentModuleAssignmentService.CheckIn(result, modules, revision)) > 60 * 1024 - 1024)
            throw new AgentControlException("agent_policy_size_limit");
        return result;
    }

    internal static bool NeedsNtlmSubscription(JsonObject agent) =>
        agent["machine_role"]?.ToString() == "domain_controller" && !AgentDcRoleConfirmation.Waiting(agent)
        && agent["rights_probe"]?["windows_product_type"]?.ToString() == "LanmanNT"
        && agent["collection_policy"]?["state"]?.ToString() != "drain"
        && agent["collection_policy"]?["dc_audit_groups"] is JsonArray groups
        && groups.Any(group => group?.ToString() == "logons")
        && AgentPolicyAssignments.FindCurrent(agent["assigned_modules"]!.AsArray(), AdDcModule.ModuleId)?["config"]?["channels"]
            is JsonObject channels && !channels.ContainsKey(DcCursor.Ntlm);

    private static JsonObject? UpgradeCore(JsonObject config, JsonObject control, string[] core, string[] selected)
    {
        // Reuse the additive channel/ID merge, including the unrestricted
        // profile and the exclusions for opt-in IDs on shared channels.
        var change = AgentDcAuditPlanService.Plan(config, control, JsonSerializer.SerializeToElement(core),
            JsonSerializer.SerializeToElement<object?>(null));
        var updated = change.Config;
        // Planned filters are flat. Replace the core portion but retain only
        // those optional IDs that the administrator already allowed.
        if ((updated ?? config)["allow_event_ids"] is JsonArray stored)
        {
            var optional = DcAuditPlan.EventIds(selected.Except(DcAuditPlan.CoreGroups));
            var oldIds = stored.Select(node => node!.GetValue<int>()).ToHashSet();
            var shipped = DcAuditPlan.EventIds(core).Union(oldIds.Intersect(optional)).ToHashSet();
            if (config["channels"]?[DcCursor.Ntlm]?.GetValue<bool>() == true)
                shipped.UnionWith(oldIds.Intersect(DcAuditPlan.NtlmEvents));
            if (!shipped.SetEquals(oldIds))
            {
                updated ??= config.DeepClone().AsObject();
                updated["allow_event_ids"] = JsonSerializer.SerializeToNode(shipped.Order());
            }
        }
        return updated;
    }

    // The caller holds the registration row and the import lock. Keep the
    // old signed assignment for in-flight packets and publish one revision.
    internal static async Task<bool> ReconcileDcPolicyAsync(NpgsqlConnection db, NpgsqlTransaction tx,
        Guid id, CancellationToken ct, bool subscribeNtlm = false)
    {
        await using var read = new NpgsqlCommand("""
            select to_jsonb(a), array(
                select distinct g from sli_agent_policy_history h,
                    lateral jsonb_array_elements_text(h.collection_policy->'dc_audit_groups') g
                where h.agent_id=a.id and h.revision<a.policy_revision
                    and h.collection_policy->>'dc_audit_consent_agent_id'=a.id::text)
            from sli_agents a where a.id=@id and a.status='active'
                and (a.machine_role='domain_controller' or a.machine_role is null)
                and not a.rights_probe ? 'identity_conflict'
                and a.assigned_modules @> '[{"module_id":"sli.windows.ad-dc","enabled":true}]'::jsonb
                and exists(select 1 from sli_agent_module_bindings b
                    where b.agent_id=a.id and b.module_id='sli.windows.ad-dc')
            """, db, tx);
        read.Parameters.AddWithValue("id", id);
        JsonObject agent;
        string[] previous;
        await using (var row = await read.ExecuteReaderAsync(ct))
        {
            if (!await row.ReadAsync(ct)) return false;
            agent = JsonNode.Parse(row.GetString(0))!.AsObject();
            previous = row.GetFieldValue<string[]>(1);
        }
        var updated = UpgradeDcPolicy(agent, previous, subscribeNtlm);
        if (updated is null) return false;
        long current = agent["policy_revision"]!.GetValue<long>();
        long revision = updated["policy_revision"]!.GetValue<long>();
        var modules = AgentControlJson.Element(updated["assigned_modules"]!);
        var control = AgentControlJson.Element(updated["collection_policy"]!);
        await AgentPolicyStore.SnapshotAsync(db, tx, id, current, AgentControlJson.Element(agent["assigned_modules"]!),
            AgentControlJson.Element(agent["collection_policy"]!), ct);
        await AgentPolicyStore.SnapshotAsync(db, tx, id, revision, modules, control, ct);
        await using var update = new NpgsqlCommand("""
            update sli_agents set assigned_modules=@modules::jsonb, collection_policy=@control::jsonb,
                policy_revision=@revision where id=@id and policy_revision=@current
            """, db, tx);
        update.Parameters.AddWithValue("id", id);
        update.Parameters.AddWithValue("current", current);
        update.Parameters.AddWithValue("revision", revision);
        update.Parameters.AddWithValue("modules", modules.GetRawText());
        update.Parameters.AddWithValue("control", control.GetRawText());
        if (await update.ExecuteNonQueryAsync(ct) != 1) throw new AgentControlException("agent_policy_revision_conflict", 409);
        await AuditAsync(db, tx, "policy_update", "system:dc-core-upgrade", id.ToString("D"), new JsonObject
        {
            ["kind"] = "dc_core_upgrade", ["base_revision"] = current, ["revision"] = revision,
            ["groups"] = updated["collection_policy"]!["dc_audit_groups"]!.DeepClone(),
        }, ct);
        return true;
    }
}
