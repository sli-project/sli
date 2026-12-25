using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Ingress;

namespace Sli.Server.Agents.Control;

internal sealed class AgentWorkstationAuditPlanService(IAgentControlAudit audit)
{
    internal const string PreviewPath = "/api/v1/admin/agents/workstation-audit-plan";
    internal const string ApplyPath = PreviewPath + "/apply";

    internal async Task<JsonElement> ExecuteAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonElement body,
        string actor, bool apply, CancellationToken ct)
    {
        var keys = new HashSet<string>(["agent_id", "expected_revision", "groups", "command_line", "restore"], StringComparer.Ordinal);
        bool remove = body.ValueKind == JsonValueKind.Object && body.TryGetProperty("remove_groups", out _);
        if (remove) keys.Add("remove_groups");
        if (apply) keys.Add("plan_sha256");
        if (body.ValueKind != JsonValueKind.Object || body.EnumerateObject().Count() != keys.Count
            || !keys.SetEquals(body.EnumerateObject().Select(item => item.Name))
            || body.GetProperty("expected_revision").ValueKind != JsonValueKind.Number
            || !body.GetProperty("expected_revision").TryGetInt64(out long expected) || expected < 1
            || body.GetProperty("restore").ValueKind is not (JsonValueKind.True or JsonValueKind.False)
            || body.GetProperty("command_line").ValueKind is not (JsonValueKind.True or JsonValueKind.False or JsonValueKind.Null)) throw Invalid();

        Guid id = AgentControlJson.Id(body.GetProperty("agent_id"));
        string[] requested;
        try { requested = WorkstationAuditPlan.ReadGroups(JsonNode.Parse(body.GetProperty(remove ? "remove_groups" : "groups").GetRawText())); }
        catch (AgentException) { throw Invalid(); }
        bool restore = body.GetProperty("restore").GetBoolean();
        bool? commandRequest = body.GetProperty("command_line").ValueKind == JsonValueKind.Null ? null : body.GetProperty("command_line").GetBoolean();
        if (remove && (restore || commandRequest.HasValue || requested.Length == 0
            || body.GetProperty("groups").ValueKind != JsonValueKind.Array || body.GetProperty("groups").GetArrayLength() != 0)) throw Invalid();
        if (restore && (requested.Length != 0 || commandRequest.HasValue) || commandRequest == true && !requested.Contains("processes")) throw Invalid();

        JsonObject agent;
        await using (var select = new NpgsqlCommand("select to_jsonb(a) from sli_agents a where id=@id" + (apply ? " for update" : ""), db, tx))
        {
            select.Parameters.AddWithValue("id", id);
            agent = await select.ExecuteScalarAsync(ct) is string result ? JsonNode.Parse(result)!.AsObject()
                : throw new AgentControlException("agent_not_found", 404);
        }
        if (agent["status"]!.ToString() != "active") throw new AgentControlException("agent_disabled", 409);
        if (agent["policy_revision"]!.GetValue<long>() != expected) throw new AgentControlException("agent_policy_revision_conflict", 409);
        if (agent["machine_role"]?.ToString() != "workstation") throw new AgentControlException("agent_workstation_audit_role_required", 409);

        var controls = agent["collection_policy"]!.AsObject();
        var assignment = AgentPolicyAssignments.FindCurrent(agent["assigned_modules"]!.AsArray(), WorkstationsModule.ModuleId);
        bool assigned = assignment?["enabled"]?.GetValue<bool>() == true && assignment["config"] is JsonObject;
        var scope = assigned && await WorkstationJournalAdmission.AvailableAsync(db, tx, ct)
            ? await WorkstationJournalAdmission.ReadAsync(db, tx, id, null, null, ct) : null;
        bool sessions = scope?.Sessions == true && WorkstationSessions.Supported(agent);
        bool integrity = scope?.HostIntegrity == true && AgentDcAuditConsent.SupportsHostIntegrity(agent);
        int[] admitted = integrity ? WorkstationJournalAdmission.IntegrityEventIds
            : scope is not null && await WorkstationJournalAdmission.ExpandedAsync(db, tx, ct)
                ? WorkstationJournalAdmission.LegacyEventIds : WorkstationJournalAdmission.PreviousEventIds;
        if (scope?.AdminEvents == true) admitted = [.. admitted, .. WorkstationJournalAdmission.AdminEventIds];
        var workstation = scope is not null && WorkstationJournalAdmission.SupportsConfig(scope.Config,
            scope.Firewall ? WorkstationJournalAdmission.FirewallEventIds : WorkstationJournalAdmission.SessionEventIds)
            ? WorkstationPolicy.Parse(scope.Config) : null;
        bool supported = agent["rights_probe"]?[AgentWorkstationAuditConsent.CapabilityKey]?.GetValue<bool>() == true;
        bool removalSupported = agent["rights_probe"]?[WindowsAuditManager.GroupOffCapability]?.GetValue<bool>() == true
            && agent["windows_audit"]?["windows_audit_v2"]?.GetValue<bool>() == true;
        if (remove) supported &= removalSupported;
        bool roleObserved = Enrollment.RoleForProductType(agent["rights_probe"]?["windows_product_type"]?.ToString()) == "workstation";
        var report = agent["windows_audit"] as JsonObject;
        var now = AgentControlJson.Now();
        bool observed = supported && roleObserved && HasCurrentObservation(agent, report, expected, now);
        string? pending = !assigned ? "module_disabled" : workstation is null ? "scope_unavailable"
            : controls["state"]?.ToString() != "active" ? "collection_paused"
            : !supported ? "agent_upgrade" : !roleObserved ? "role_unconfirmed" : !observed ? "agent_check_pending" : null;

        bool adminEvents = agent["rights_probe"]?[WorkstationAuditPlan.AdminCapability]?.GetValue<bool>() == true;
        var options = WorkstationAuditPlan.Groups.Select(entry => new GroupOption(entry.Key,
            entry.Key == "scheduled_tasks" && scope?.AdminEvents != true ? [4698] : entry.Value.EventIds,
            workstation is null ? "scope_unavailable" : HostIntegrityAudit.Groups.Contains(entry.Key) && !integrity ? "agent_upgrade"
                : entry.Key == WorkstationSessions.Group && !sessions ? "agent_upgrade"
                : entry.Key is WorkstationAuditPlan.Accounts or WorkstationAuditPlan.Services && !adminEvents ? "agent_upgrade"
                : entry.Key != WorkstationSessions.Group && !entry.Value.EventIds.Any(admitted.Contains) ? "not_admitted"
                : !WorkstationAuditPlan.Allows(workstation, entry.Key) ? "excluded_by_profile" : null,
            WorkstationAuditPlan.Requirements(entry.Key).Select(item => Observe(observed ? report : null, entry.Value.Family, item)).ToArray())).ToArray();
        var unavailable = requested.Except(options.Where(option => option.unavailable is null).Select(option => option.group)).ToArray();
        bool hasBinding = AgentWorkstationAuditConsent.IsBound(controls, agent);
        bool legacyManaged = !hasBinding && !controls.ContainsKey(WorkstationAuditPlan.GroupsKey)
            && controls["manage_windows_audit"]?.GetValue<bool>() == true;
        string[] previous = hasBinding ? WorkstationAuditPlan.ReadGroups(controls[WorkstationAuditPlan.GroupsKey])
            : legacyManaged ? options.Where(option => option.unavailable is null).Select(option => option.group).ToArray() : [];
        bool previousCommand = hasBinding ? controls[WorkstationAuditPlan.CommandLineKey]?.GetValue<bool>() == true
            : legacyManaged && controls["audit_process_command_line"]?.GetValue<bool>() == true
                && options.Any(option => option.group == "processes" && option.unavailable is null);
        if (remove && requested.Except(previous).Any()) throw Invalid();
        bool command = !restore && !(remove && requested.Contains("processes")) && (commandRequest ?? previousCommand);
        var chosen = restore ? [] : remove ? previous.Except(requested).ToArray() : WorkstationAuditPlan.Groups.Keys.Where(group => requested.Contains(group) || previous.Contains(group)
            || command && group == "processes").ToArray();
        bool changed = restore ? previous.Length > 0
            : (requested.Length != 0 || commandRequest.HasValue && (hasBinding || legacyManaged)) && (!hasBinding || !previous.SequenceEqual(chosen) || previousCommand != command);

        var definition = new
        {
            id, expected, profile = workstation is null ? null : AgentWorkstationAuditConsent.ProfileSha256(scope!.Config),
            requested, commandRequest, restore, remove, chosen, command,
            observations = options.Where(option => chosen.Contains(option.group) || (restore || remove) && previous.Contains(option.group)).ToArray(),
            command_line_enabled = observed ? report?["command_line_enabled"] : null,
        };
        string digest = Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(definition)));
        if (!apply)
            return JsonSerializer.SerializeToElement(new
            {
                agent_id = id, expected_revision = expected, plan_sha256 = digest,
                can_apply = pending is null && unavailable.Length == 0 && changed,
                blocking_reason = pending, unavailable_groups = unavailable, groups = options,
                defender_event_ids = workstation is null ? [] : new[] { 5001, 5004, 5007, 5010, 5012 }
                    .Where(code => (code != 5004 || adminEvents) && workstation.DefenderEnabled(code)).ToArray(),
                supports_group_removal = removalSupported && observed, active_groups = previous, command_line = previousCommand, resulting_groups = chosen, resulting_command_line = command,
                command_line_enabled = observed ? report?["command_line_enabled"] : null,
                powershell = observed ? report?["powershell_logging"] : null, powershell_unavailable = "not_admitted",
                observed_at = observed ? report?["checked_at"] : null,
            });

        if (pending is not null) throw new AgentControlException("agent_workstation_audit_" + pending, 409);
        if (unavailable.Length != 0) throw new AgentControlException("agent_workstation_audit_groups_unavailable", 409);
        if (AgentControlJson.String(body.GetProperty("plan_sha256")) != digest) throw new AgentControlException("agent_audit_plan_changed", 409);
        if (!changed) throw new AgentControlException("agent_audit_plan_unchanged", 409);
        var settings = new JsonObject
        {
            [WorkstationAuditPlan.GroupsKey] = JsonSerializer.SerializeToNode(chosen),
            [WorkstationAuditPlan.CommandLineKey] = command,
            [AgentWorkstationAuditConsent.ProfileKey] = definition.profile,
        };
        if (remove || controls.ContainsKey(AgentWorkstationAuditConsent.RemovedKey))
        {
            var released = hasBinding && controls[AgentWorkstationAuditConsent.RemovedKey] is JsonArray prior
                ? WorkstationAuditPlan.ReadGroups(prior) : [];
            settings[AgentWorkstationAuditConsent.RemovedKey] = JsonSerializer.SerializeToNode(released.Union(previous).Except(chosen));
        }
        var resultPolicy = await new AgentPolicyService(audit).UpdateWorkstationAuditPlanAsync(db, tx, JsonSerializer.SerializeToElement(new
        {
            agent_id = id, expected_revision = expected, collection_policy = settings,
        }), actor, ct);
        long revision = resultPolicy.GetProperty("policy_revision").GetInt64();
        await audit.AppendAsync(db, tx, "policy_update", actor, id.ToString("D"), new
        {
            revision, base_revision = expected, kind = "workstation_audit_plan", groups = chosen, command_line = command,
            restored = restore, plan_sha256 = digest,
        }, ct);
        return JsonSerializer.SerializeToElement(new { agent_id = id, policy_revision = revision, status = "saved" });
    }

    private static bool HasCurrentObservation(JsonObject agent, JsonObject? report, long expected, DateTimeOffset now)
    {
        var interval = agent["collection_policy"]?["interval_seconds"]?.GetValue<int>() ?? 60;
        var maxAge = TimeSpan.FromSeconds(Math.Clamp(interval * 3L, 900, 3600));
        return agent["applied_policy_revision"]?.GetValue<long>() == expected && report?[WorkstationAuditPlan.ReportKey]?.ToString() == "v1"
            && report["policy_revision"]?.GetValue<long>() == expected
            && Iso8601.TryParseUtc(report["reported_at"]?.ToString(), out var reported) && reported <= now
            && Iso8601.TryParseUtc(report["checked_at"]?.ToString(), out var checkedAt) && checkedAt <= reported && now - checkedAt <= maxAge;
    }

    private static Check Observe(JsonObject? report, string family, AuditRequirement requirement)
    {
        var result = report?["families"]?[family];
        var observed = (result?["required"] as JsonArray)?.OfType<JsonObject>().FirstOrDefault(row => row["guid"]?.ToString() == requirement.Guid);
        string? policyName = report?["workstation_audit_gpos"]?[requirement.Guid]?.ToString();
        bool? success = observed?["actual_success"]?.GetValue<bool>();
        bool? failure = observed?["actual_failure"]?.GetValue<bool>();
        string state = policyName is not null || result?["state"]?.ToString() == "managed_by_gpo" ? "managed_by_gpo"
            : success is null || failure is null ? "unknown"
            : (requirement.Mask & 1) != 0 && success != true || (requirement.Mask & 2) != 0 && failure != true ? "missing" : "ok";
        return new(requirement.Name, (requirement.Mask & 1) != 0, (requirement.Mask & 2) != 0, success, failure, state, policyName);
    }

    private sealed record GroupOption(string group, int[] event_ids, string? unavailable, Check[] checks);
    private sealed record Check(string name, bool success, bool failure, bool? actual_success, bool? actual_failure, string state, string? policy_name);
    private static AgentControlException Invalid() => new("invalid_agent_workstation_audit_plan");
}
