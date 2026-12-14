using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Ingress;

namespace Sli.Server.Agents.Control;

internal sealed class AgentFirewallAuditPlanService(IAgentControlAudit audit)
{
    internal const string PreviewPath = "/api/v1/admin/agents/firewall-audit-plan";
    internal const string ApplyPath = PreviewPath + "/apply";
    private static readonly IReadOnlyDictionary<string, int[]> CollectionGroups = new Dictionary<string, int[]>(StringComparer.Ordinal)
    {
        [DcFirewallAudit.Policy] = DcFirewallAudit.PolicyIds,
        [DcFirewallAudit.Blocks] = DcFirewallAudit.BlockIds,
        [DcFirewallAudit.Operational] = DcFirewallAudit.OperationalIds,
    };

    internal async Task<JsonElement> ExecuteAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonElement body,
        string actor, bool apply, CancellationToken ct)
    {
        var keys = new HashSet<string>(["agent_id", "expected_revision", "action", "groups"], StringComparer.Ordinal);
        if (apply) keys.Add("plan_sha256");
        if (body.ValueKind == JsonValueKind.Object && body.TryGetProperty("expand_groups", out _)) keys.Add("expand_groups");
        if (body.ValueKind != JsonValueKind.Object || body.EnumerateObject().Count() != keys.Count
            || !keys.SetEquals(body.EnumerateObject().Select(property => property.Name))
            || body.GetProperty("expected_revision").ValueKind != JsonValueKind.Number
            || !body.GetProperty("expected_revision").TryGetInt64(out long expected) || expected < 1) throw Invalid();
        var action = AgentControlJson.String(body.GetProperty("action"));
        if (action is not ("inspect" or "collect" or "manage" or "restore")) throw Invalid();

        Guid id = AgentControlJson.Id(body.GetProperty("agent_id"));
        var names = ReadGroups(body.GetProperty("groups"), action == "collect" ? CollectionGroups.Keys : FirewallAuditPlan.Requirements.Keys);
        string[] expand = [];
        if (body.TryGetProperty("expand_groups", out var expansion))
        {
            if (action != "collect") throw Invalid();
            expand = ReadGroups(expansion, names);
        }
        if (action is ("inspect" or "restore") && names.Length != 0 || action == "inspect" && apply) throw Invalid();
        JsonObject agent;
        await using (var select = new NpgsqlCommand("select to_jsonb(a) from sli_agents a where id=@id" + (apply ? " for update" : ""), db, tx))
        {
            select.Parameters.AddWithValue("id", id);
            agent = await select.ExecuteScalarAsync(ct) is string result ? JsonNode.Parse(result)!.AsObject()
                : throw new AgentControlException("agent_not_found", 404);
        }
        if (agent["policy_revision"]!.GetValue<long>() != expected) throw new AgentControlException("agent_policy_revision_conflict", 409);
        var module = AgentFirewallAuditConsent.RoleModule(agent) ?? throw new AgentControlException("agent_firewall_audit_role_required", 409);
        bool workstation = module == WorkstationsModule.ModuleId;
        if (action == "collect" && !workstation) throw Invalid();
        var config = AgentFirewallAuditConsent.Config(agent, module);
        var control = agent["collection_policy"]!.AsObject();
        bool enabled = workstation
            ? config is not null && await WorkstationJournalAdmission.AvailableAsync(db, tx, ct)
                && await WorkstationJournalAdmission.PluginEnabledAsync(db, tx, ct)
                && await WorkstationJournalAdmission.ReadAsync(db, tx, id, null, null, ct) is { Firewall: true } scope
                && WorkstationJournalAdmission.SupportsConfig(scope.Config, WorkstationJournalAdmission.FirewallEventIds)
            : config is not null && await AgentPolicyAssignments.ModuleEnabledAsync(db, tx, module, ct);
        bool capable = AgentFirewallAuditConsent.Supported(agent) && await WorkstationJournalAdmission.FirewallAsync(db, tx, ct);
        bool confirmedRole = !AgentDcRoleConfirmation.Waiting(agent) && Enrollment.RoleForProductType(agent["rights_probe"]?["windows_product_type"]?.ToString())
            == agent["machine_role"]?.ToString();
        var observation = CurrentObservation(agent, expected, capable && confirmedRole);
        var checks = (observation?.Report[FirewallAuditPlan.Observation]?["checks"] as JsonArray)?.OfType<JsonObject>()
            .ToDictionary(row => row["name"]!.ToString(), StringComparer.Ordinal);
        var settings = FirewallAuditPlan.Requirements.Select(pair =>
        {
            var check = checks?.GetValueOrDefault(pair.Key);
            return new Check(pair.Key, pair.Value.Mask, check?["mask"]?.GetValue<int>(),
                check?["state"]?.ToString() ?? "unknown", check?["owned"]?.GetValue<bool>() ?? false);
        }).ToArray();
        bool bound = AgentFirewallAuditConsent.HasRegistration(agent);
        string[] previous = bound ? FirewallAuditPlan.ReadManagementGroups(control[FirewallAuditPlan.Selection]) : [];
        string[]? wire = AgentFirewallAuditConsent.AuthorizedSelection(agent, enabled);
        bool restoreRequired = bound && previous.Length != 0 && wire is null;
        bool olderCollectionSuspended = workstation
            ? WorkstationFirewall.HasOperationalBookmark(config)
            : config?["channels"] is JsonObject channels && channels.ContainsKey(DcFirewallAudit.Channel);
        bool settingsRestored = observation is not null && previous.Length == 0 && checks?.Count == settings.Length
            && settings.All(item => !item.owned && item.current_mask.HasValue && item.state is "ok" or "missing" or "restored");
        var previousIds = WorkstationFirewall.RequestedIds(config);
        var currentGroups = CollectionGroups.Select(group => new
        {
            name = group.Key, event_ids = group.Value, selected = group.Value.Any(previousIds.Contains),
            selected_ids = group.Value.Intersect(previousIds).ToArray(),
        }).ToArray();
        if (expand.Any(name => !currentGroups.Any(group => group.name == name && group.selected
            && group.selected_ids.Length < group.event_ids.Length))) throw Invalid();
        // The numeric editor can narrow a group. Editing a different group must
        // never turn a retained subset into an implicit request for every ID.
        var selectedIds = action == "collect" ? currentGroups.Where(group => names.Contains(group.name))
            .SelectMany(group => group.selected && !expand.Contains(group.name) ? group.selected_ids : group.event_ids)
            .ToArray() : previousIds;

        string? reason = agent["status"]?.ToString() != "active" ? "agent_disabled"
            : !capable ? "agent_upgrade" : !confirmedRole ? "role_unconfirmed" : null;
        JsonObject? nextConfig = null;
        if (reason is null && action == "collect")
        {
            if (!enabled) reason = "scope_unavailable";
            else if (selectedIds.ToHashSet().SetEquals(previousIds)) reason = "unchanged";
            else
            {
                nextConfig = CollectionConfig(config!, selectedIds);
                var nextPolicy = WorkstationPolicy.Parse(nextConfig);
                if (!selectedIds.All(nextPolicy.FirewallEventEnabled)) reason = "excluded_by_profile";
                else if (selectedIds.Except(previousIds).Any() && observation is null) reason = "agent_check_pending";
                else if (DcFirewallAudit.OperationalIds.Except(previousIds).Intersect(selectedIds).Any()
                    && settings.Single(item => item.name == FirewallAuditPlan.ChannelSetting).current_mask != 1)
                    reason = "channel_unverified";
                else if (selectedIds.Except(previousIds).Any() && control["state"]?.ToString() != "active")
                    reason = "collection_paused";
            }
        }
        if (reason is null && action == "manage")
        {
            if (names.Length == 0 || !enabled) reason = "scope_unavailable";
            else if (restoreRequired) reason = "restore_required";
            else if (!workstation && !AgentDcFirewallSupport.Supported(agent)) reason = "agent_upgrade";
            else if (control["state"]?.ToString() != "active") reason = "collection_paused";
            else if (previous.SequenceEqual(names)) reason = "unchanged";
            else if (observation is null) reason = "agent_check_pending";
            else if (settings.Any(item => names.Except(previous).Contains(item.name)
                && item.state is not ("ok" or "applied" or "restored" or "missing")))
                reason = "setting_blocked";
        }
        if (reason is null && action == "restore" && (!bound || previous.Length == 0 && settingsRestored))
            reason = "unchanged";
        if (reason is null && action == "inspect" && !enabled) reason = "scope_unavailable";

        var relevant = settings.Where(item => action == "manage" && (names.Contains(item.name) || previous.Contains(item.name))
            || action == "collect" && item.name == FirewallAuditPlan.ChannelSetting && selectedIds.Any(DcFirewallAudit.OperationalIds.Contains)
            || action == "restore").ToArray();
        var profile = AgentFirewallAuditConsent.Fingerprint(agent, module);
        // The same deterministic contract as the workstation and DC audit plans.
        // Re-evaluate under the agent lock and bind this digest to the authenticated actor.
        string digest = Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new
        {
            id, expected, actor, action, names, expand, profile, reason, relevant, observed = observation is not null,
            previous, previousIds, selectedIds, event_profile = nextConfig,
        })));
        if (!apply)
            return JsonSerializer.SerializeToElement(new
            {
                agent_id = id, expected_revision = expected, plan_sha256 = digest, can_apply = action != "inspect" && reason is null,
                blocking_reason = reason, workstation, current_groups = currentGroups, active_settings = previous,
                checks = settings, observed_at = observation?.CheckedAt, settings_restored = settingsRestored,
                safe_to_downgrade = settingsRestored && !olderCollectionSuspended,
                older_collection_suspended = olderCollectionSuspended, restore_required = restoreRequired,
                older_collection_suspended_after = olderCollectionSuspended || WorkstationFirewall.HasOperationalBookmark(nextConfig),
                can_restore = bound && agent["status"]?.ToString() == "active" && capable && confirmedRole && (!settingsRestored || previous.Length != 0),
                added_event_ids = selectedIds.Except(previousIds).ToArray(), removed_event_ids = previousIds.Except(selectedIds).ToArray(),
                event_ids_after = selectedIds, settings_after = action == "manage" ? names : action == "restore" ? [] : previous,
            });

        if (AgentControlJson.String(body.GetProperty("plan_sha256")) is not { Length: 64 } provided
            || !CryptographicOperations.FixedTimeEquals(System.Text.Encoding.UTF8.GetBytes(provided), System.Text.Encoding.UTF8.GetBytes(digest)))
            throw new AgentControlException("agent_audit_plan_changed", 409);
        if (reason is not null) throw new AgentControlException("agent_firewall_audit_" + reason, 409);
        JsonElement updated;
        if (action == "collect")
            updated = await new AgentModuleAssignmentService(audit).AssignAsync(db, tx, JsonSerializer.SerializeToElement(new
            {
                agent_id = id, expected_revision = expected, module_id = module, enabled = true, config = nextConfig,
            }), actor, ct, firewallPlan: true);
        else
        {
            var changes = new JsonObject { [FirewallAuditPlan.Selection] = JsonSerializer.SerializeToNode(names) };
            if (action == "manage") changes[AgentFirewallAuditConsent.ProfileKey] = profile;
            updated = await new AgentPolicyService(audit).UpdateFirewallAuditPlanAsync(db, tx, JsonSerializer.SerializeToElement(new
            {
                agent_id = id, expected_revision = expected, collection_policy = changes,
            }), actor, ct);
        }
        long revision = updated.GetProperty("policy_revision").GetInt64();
        await audit.AppendAsync(db, tx, "policy_update", actor, id.ToString("D"), new
        {
            revision, base_revision = expected, kind = "firewall_audit_plan", action, groups = names, expand_groups = expand, plan_sha256 = digest,
            added_event_ids = selectedIds.Except(previousIds).ToArray(), removed_event_ids = previousIds.Except(selectedIds).ToArray(),
        }, ct);
        return JsonSerializer.SerializeToElement(new { agent_id = id, policy_revision = revision, status = "saved" });
    }

    private static string[] ReadGroups(JsonElement value, IEnumerable<string> allowed)
    {
        var options = allowed.ToArray();
        if (value.ValueKind != JsonValueKind.Array || value.GetArrayLength() > options.Length) throw Invalid();
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var group in value.EnumerateArray())
            if (group.ValueKind != JsonValueKind.String || group.GetString() is not { } name
                || !options.Contains(name) || !names.Add(name)) throw Invalid();
        return options.Where(names.Contains).ToArray();
    }

    private static JsonObject CollectionConfig(JsonObject original, int[] ids)
    {
        var config = original.DeepClone().AsObject();
        var allowed = config["allow_event_ids"]!.AsArray().Select(node => node!.GetValue<int>())
            .Where(id => !WorkstationFirewall.IsEvent(id)).Concat(ids);
        config["allow_event_ids"] = JsonSerializer.SerializeToNode(allowed);
        if (ids.Any(DcFirewallAudit.OperationalIds.Contains)) config[WorkstationFirewall.Extension] = true;
        if (!ids.Contains(5157) && config["rate_limits"] is JsonObject rates) rates.Remove(WorkstationFirewall.BlockEventKey);
        return config;
    }

    private static Observation? CurrentObservation(JsonObject agent, long expected, bool capable)
    {
        var now = AgentControlJson.Now();
        long interval = agent["collection_policy"]?["interval_seconds"]?.GetValue<int>() ?? 60;
        var maxAge = TimeSpan.FromSeconds(Math.Clamp(interval * 3, 900, 3600));
        return capable && agent["applied_policy_revision"]?.GetValue<long>() == expected
            && agent["windows_audit"] is JsonObject report && report[FirewallAuditPlan.Observation] is JsonObject
            && report["policy_revision"]?.GetValue<long>() == expected
            && Iso8601.TryParseUtc(report["reported_at"]?.ToString(), out var received) && received <= now
            && Iso8601.TryParseUtc(report["checked_at"]?.ToString(), out var checkedAt)
            && checkedAt <= received && now - checkedAt <= maxAge ? new(report, checkedAt) : null;
    }

    private sealed record Check(string name, int target_mask, int? current_mask, string state, bool owned);
    private sealed record Observation(JsonObject Report, DateTimeOffset CheckedAt);
    private static AgentControlException Invalid() => new("invalid_agent_firewall_audit_plan");
}
