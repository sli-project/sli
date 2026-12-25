using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Ingress;
using Sli.Server.Workspace;

namespace Sli.Server.Agents.Control;

internal sealed class AgentNpsAuditPlanService(IAgentControlAudit audit, IConfiguration configuration)
{
    internal const string Path = "/api/v1/admin/agents/nps-audit-plan";
    internal const string ApplyPath = Path + "/apply";
    internal const string Observation = "nps_audit";
    private const string Support = "nps_audit_client_v1";
    private const string Grant = "nps_audit_registration";

    internal static void RedactProbe(JsonObject probe)
    {
        probe.Remove(Support);
        probe.Remove(Grant);
        probe.Remove(Observation);
        probe.Remove(WorkstationDefender.FirewallState);
    }

    internal async Task<JsonElement> ExecuteAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonElement payload,
        string actor, bool apply, CancellationToken ct)
    {
        string[] keys = apply ? ["agent_id", "expected_revision", "action", "plan_sha256"] : ["agent_id", "expected_revision", "action"];
        if (payload.ValueKind != JsonValueKind.Object || payload.EnumerateObject().Count() != keys.Length
            || !payload.EnumerateObject().Select(item => item.Name).ToHashSet().SetEquals(keys)
            || !JsonRead.TryInteger(JsonNode.Parse(payload.GetProperty("expected_revision").GetRawText()), out var expected)
            || expected < 1 || expected > 9007199254740991L
            || AgentControlJson.String(payload.GetProperty("action")) is not ("inspect" or "enable" or "restore") ||
            apply && AgentControlJson.String(payload.GetProperty("action")) == "inspect")
            throw new AgentControlException("agent_nps_audit_invalid");
        string action = AgentControlJson.String(payload.GetProperty("action"))!;
        var id = AgentControlJson.Id(payload.GetProperty("agent_id"));
        await using var read = new NpgsqlCommand("select to_jsonb(a)::text from sli_agents a where id=@id" + (apply ? " for update" : ""), db, tx);
        read.Parameters.AddWithValue("id", id);
        if (await read.ExecuteScalarAsync(ct) is not string row) throw new AgentControlException("agent_not_found", 404);
        var agent = JsonNode.Parse(row)!.AsObject();
        long revision = agent["policy_revision"]!.GetValue<long>();
        if (revision != (long)expected) throw new AgentControlException("agent_policy_revision_conflict", 409);
        var modules = agent["assigned_modules"]!.AsArray();
        var flags = await AvailabilityAsync(db, tx, configuration, modules, WindowsServerCandidate(agent), ct);
        var probe = agent["rights_probe"]!.AsObject();
        bool bound = IsBound(agent, probe);
        bool supported = probe[Support]?.GetValue<bool>() == true;
        bool active = agent["status"]?.ToString() == "active";
        var current = supported && (flags.Nps || flags.Accounting) ? CurrentReport(agent, probe, AgentControlJson.Now()) : null;
        var windows = flags.Nps ? current?["windows"] as JsonObject : null;
        var availability = !active ? "agent_disabled" : flags.State != "enabled" ? flags.State
            : !flags.Nps ? "not_assigned" : !supported ? "agent_update" : windows is null ? "awaiting_report" : "ready";
        string accounting = flags.Accounting ? current?["accounting_state"]?.ToString() ?? "awaiting_read"
            : Active(modules, NpsPolicy.Accounting) ? "route_unavailable" : "not_assigned";
        bool enable = availability == "ready" && !bound && windows?["service"]?.ToString() == "running"
            && windows["state"]?.ToString() is ("ok" or "missing" or "restored");
        bool restore = active && bound;

        var plan = new JsonObject
        {
            ["agent_id"] = id.ToString("D"), ["policy_revision"] = revision, ["action"] = action,
            ["availability"] = availability, ["manage"] = bound,
            ["can_enable"] = enable, ["can_restore"] = restore, ["can_apply"] = action == "enable" ? enable : action == "restore" && restore,
            ["event_ids"] = new JsonArray(NpsWindowsAudit.EventIds.Select(number => (JsonNode?)JsonValue.Create(number)).ToArray()),
            ["windows"] = windows?.DeepClone(), ["accounting_state"] = accounting,
            ["proposed_mask"] = action == "enable" ? 3 : action == "restore" ? windows?["original_mask"]?.DeepClone() : null,
        };
        var digestInput = plan.DeepClone().AsObject();
        if (digestInput["windows"] is JsonObject checkedWindows) checkedWindows.Remove("enabled_at");
        // Accounting is independent of the local NPS setting and does not invalidate its preview.
        digestInput.Remove("accounting_state");
        string digest = Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(digestInput)));
        if (!apply)
        {
            plan["plan_sha256"] = digest;
            plan["observed_at"] = current?["reported_at"]?.DeepClone();
            plan["accounting_checked_at"] = flags.Accounting ? current?["accounting_checked_at"]?.DeepClone() : null;
            // These are observations about transport, outside of the signed Windows plan.
            if (action == "inspect" && active && (flags.Nps || flags.Accounting))
            {
                var now = AgentControlJson.Now();
                if (flags.Nps)
                    plan["security_packet"] = await NpsPacketStatus.ReadAsync(db, tx, id, agent,
                        NpsPolicy.Nps, windows is not null, now, ct);
                if (flags.Accounting)
                    plan["accounting_packet"] = await NpsPacketStatus.ReadAsync(db, tx, id, agent,
                        NpsPolicy.Accounting, current is not null, now, ct);
            }
            return AgentControlJson.Element(plan);
        }
        if (AgentControlJson.String(payload.GetProperty("plan_sha256")) != digest)
            throw new AgentControlException("agent_nps_audit_changed", 409);
        if (plan["can_apply"]?.GetValue<bool>() != true) throw new AgentControlException("agent_nps_audit_unavailable", 409);
        var next = AgentModuleAssignmentRules.NextRevision(revision, revision);
        if (action == "enable") probe[Grant] = id.ToString("D"); else probe.Remove(Grant);
        var assignments = AgentControlJson.Element(modules);
        var control = AgentControlJson.Element(agent["collection_policy"]!);
        await AgentPolicyStore.SnapshotAsync(db, tx, id, revision, assignments, control, ct);
        await AgentPolicyStore.SnapshotAsync(db, tx, id, next, assignments, control, ct);
        await using var update = new NpgsqlCommand("update sli_agents set rights_probe=@probe::jsonb,policy_revision=@revision where id=@id", db, tx);
        update.Parameters.AddWithValue("probe", probe.ToJsonString());
        update.Parameters.AddWithValue("revision", next);
        update.Parameters.AddWithValue("id", id);
        await update.ExecuteNonQueryAsync(ct);
        await audit.AppendAsync(db, tx, "policy_update", actor, id.ToString("D"), new
        {
            kind = "nps_windows_audit_plan", action, base_revision = revision, revision = next, plan_sha256 = digest,
        }, ct);
        return JsonSerializer.SerializeToElement(new { agent_id = id, policy_revision = next, status = "saved" });
    }

    internal static async Task PrepareCheckInAsync(NpgsqlConnection db, NpgsqlTransaction tx, IConfiguration? configuration,
        JsonObject agent, JsonObject assignment, bool supportsReport, JsonObject added, List<string> removed, CancellationToken ct)
    {
        var probe = agent["rights_probe"]!.AsObject();
        var assigned = assignment["assigned_modules"]!.AsArray();
        if (!Assigned(assigned, NpsPolicy.Nps) && !Assigned(assigned, NpsPolicy.Accounting)
            && !probe.ContainsKey(Support) && !probe.ContainsKey(Grant)) return;
        var options = await AvailabilityAsync(db, tx, configuration, assigned, WindowsServerCandidate(agent), ct, accountingAlreadyFiltered: true);
        bool handshake = supportsReport && (options.Nps || options.Accounting);
        bool managing = handshake && options.Nps && IsBound(agent, probe);
        if (handshake)
        {
            if (probe[Support]?.GetValue<bool>() != true) added[Support] = true;
            assignment[NpsWindowsAudit.Capability] = true;
            if (managing) assignment[NpsWindowsAudit.Consent] = true;
        }
        else
        {
            if (probe.ContainsKey(Support)) removed.Add(Support);
            if (probe.ContainsKey(Observation)) removed.Add(Observation);
        }
        if (!managing && probe.ContainsKey(Grant)) removed.Add(Grant);
    }

    private static bool Assigned(JsonArray modules, string id) => modules.Any(item =>
        (item is JsonObject assignment ? assignment["module_id"]?.ToString() : item?.ToString()) == id);

    private static bool WindowsServerCandidate(JsonObject agent) => agent["machine_role"]?.ToString() != "workstation"
        && agent["rights_probe"]?["windows_product_type"]?.ToString() != "WinNT";

    private static bool Active(JsonArray modules, string id)
    {
        var assignment = AgentPolicyAssignments.FindCurrent(modules, id);
        if (assignment?["enabled"]?.GetValue<bool>() != true || assignment["config"] is not JsonObject config) return false;
        try { return NpsPolicy.Parse(id, config).Active; }
        catch (AgentException) { return false; }
    }

    private static async Task<(string State, bool Nps, bool Accounting)> AvailabilityAsync(NpgsqlConnection db, NpgsqlTransaction tx,
        IConfiguration? configuration, JsonArray modules, bool npsRole, CancellationToken ct, bool accountingAlreadyFiltered = false)
    {
        if (!NavigationRegistry.PreviewEnabled(configuration)) return ("hidden", false, false);
        await using var read = new NpgsqlCommand("""
            select case when exists(select 1 from public.read_plugin_states_v1()
                where plugin_id='sli.remote-access' and installed and configured and enabled and component_runtime='running')
                then case when public.agent_module_enabled_v380('sli.vpn-nps') then 2 else 1 end else 0 end
            """, db, tx);
        int availability = (int)(await read.ExecuteScalarAsync(ct))!;
        if (availability == 0) return ("plugin_disabled", false, false);
        var accounting = Active(modules, NpsPolicy.Accounting);
        if (accounting && !accountingAlreadyFiltered)
        {
            var checkedAssignment = new JsonObject { ["assigned_modules"] = modules.DeepClone() };
            await AgentPolicyAssignments.FilterAccountingCheckInAsync(db, tx, checkedAssignment, ct);
            accounting = Active(checkedAssignment["assigned_modules"]!.AsArray(), NpsPolicy.Accounting);
        }
        return (availability == 2 ? "enabled" : "module_disabled", availability == 2 && npsRole && Active(modules, NpsPolicy.Nps), accounting);
    }

    private static bool IsBound(JsonObject agent, JsonObject probe) => Guid.TryParse(probe[Grant]?.ToString(), out var bound)
        && Guid.TryParse(agent["id"]?.ToString(), out var actual) && bound == actual;

    private static JsonObject? CurrentReport(JsonObject agent, JsonObject probe, DateTimeOffset now)
    {
        var report = probe[Observation] as JsonObject;
        var revision = agent["policy_revision"]?.GetValue<long>();
        var freshness = NpsPacketStatus.Freshness(agent);
        return report is not null && agent["applied_policy_revision"]?.GetValue<long>() == revision
            && report["policy_revision"]?.GetValue<long>() == revision
            && Iso8601.TryParseUtc(report["reported_at"]?.ToString(), out var at) && at <= now && now - at <= freshness ? report : null;
    }

    internal static void Record(JsonObject probe, JsonNode? node, long revision, long current, DateTimeOffset now)
    {
        var invalid = new AgentControlException("invalid_agent_nps_audit_report");
        if (node is not JsonObject report || !JsonRead.HasExactly(report, "windows", "accounting_state", "accounting_checked_at")
            || report["accounting_state"]?.ToString() is not ("not_assigned" or "awaiting_read" or "readable" or "no_files" or "read_failed" or "collection_blocked"))
            throw invalid;
        var dated = report["accounting_state"]?.ToString() is not ("not_assigned" or "awaiting_read");
        if (dated ? !Time(report["accounting_checked_at"]) : report["accounting_checked_at"] is not null) throw invalid;
        if (report["windows"] is not null)
        {
            if (report["windows"] is not JsonObject windows || !JsonRead.HasExactly(windows, "service", "state", "actual_mask", "original_mask", "policy_name", "enabled_at")
                || windows["service"]?.ToString() is not ("running" or "stopped" or "missing" or "unknown")
                || windows["state"]?.ToString() is not ("ok" or "missing" or "restored" or "managed_by_gpo" or "access_denied" or "conflict" or "unknown")
                || !Mask(windows["actual_mask"], 3) || !Mask(windows["original_mask"], 2)
                || windows["policy_name"] is not null && (!JsonRead.TryString(windows["policy_name"], out var name) || name.Length is < 1 or > 200 || name.Any(char.IsControl))
                || windows["enabled_at"] is not null && (windows["state"]?.ToString() != "ok" || !Time(windows["enabled_at"]))
                || windows["state"]?.ToString() == "ok" && windows["actual_mask"]?.GetValue<int>() != 3
                || windows["state"]?.ToString() == "missing" && (windows["actual_mask"] is null || windows["actual_mask"]?.GetValue<int>() == 3)
                || windows["state"]?.ToString() == "restored" && (windows["original_mask"] is null
                    || !JsonNode.DeepEquals(windows["original_mask"], windows["actual_mask"]))) throw invalid;
        }
        if (revision != current || probe[Support]?.GetValue<bool>() != true) return;
        var value = report.DeepClone().AsObject();
        value["policy_revision"] = revision;
        value["reported_at"] = Iso8601.Format(now);
        probe[Observation] = value;

        static bool Mask(JsonNode? mask, int max) => mask is null || JsonRead.TryInteger(mask, out var value) && value >= 0 && value <= max;
        bool Time(JsonNode? stamp) => JsonRead.TryString(stamp, out var text) && Iso8601.TryParseUtc(text, out var date) && date <= now.AddMinutes(2);
    }
}
