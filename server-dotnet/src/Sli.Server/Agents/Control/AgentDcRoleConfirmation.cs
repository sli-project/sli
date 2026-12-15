using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Agents.Ingress;
using Sli.Server.Agents.Registry;

namespace Sli.Server.Agents.Control;

// Registrations predating machine_role can already be collecting DC events.
// Confirming this fact must not opt a host into a new subscription or OS change.
internal static class AgentDcRoleConfirmation
{
    internal const string Pending = "dc_role_confirmation_pending";
    internal static bool Waiting(JsonObject agent) => agent["rights_probe"]?[Pending] is not null;

    internal static bool RequiresRole(string group) => DcAuthSmbSettings.OwnsGroup(group)
        || group is DcAuditPlan.Adws or DcDpapiAudit.Group or DcAuditPlan.DpapiBackupKey or DcAuditPlan.CertificateTemplates || HostIntegrityAudit.Groups.Contains(group) || DcFirewallAudit.Group(group);

    internal static string? Review(JsonObject agent)
    {
        var policy = AgentDcAuditConsent.Effective(agent);
        if (policy["manage_windows_audit"]?.GetValue<bool>() == true &&
            (DcAuthSmbSettings.Consents.Keys.Any(key => policy[key]?.GetValue<bool>() == true)
            || policy["dc_audit_groups"] is JsonArray groups && groups.Any(group => RequiresRole(group!.ToString()))))
            return "review_windows";
        if (AgentFirewallAuditConsent.HasOutstandingConsent(agent)) return "review_firewall";
        foreach (var module in agent["assigned_modules"]!.AsArray().OfType<JsonObject>())
        {
            if (module["enabled"]?.GetValue<bool>() != true || module["config"] is not JsonObject config) continue;
            if (module["module_id"]?.ToString() == WorkstationsModule.ModuleId) return "review_collection";
            if (module["module_id"]?.ToString() is not (AgentAdDcValidator.Live or AgentAdDcValidator.History)) continue;
            // Even a disabled key can suspend the entire signed cursor on a legacy client.
            if (config["channels"] is JsonObject channels && channels.Any(entry => DcCursor.FixedPositionLog(entry.Key))
                || config["allow_event_ids"] is JsonArray ids && ids.Any(id => id is JsonValue scalar
                    && scalar.TryGetValue<int>(out var code) && (code == 5156 || DcDpapiAudit.EventIds.Contains(code)
                        || HostIntegrityAudit.EventIds.Contains(code) || DcFirewallAudit.EventIds.Contains(code)
                        || DcAuditPlan.AuthSmbNewIds.Contains(code))))
                return "review_collection";
        }
        return null;
    }

    internal static async Task<string?> AssessAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonObject agent,
        long? server, CancellationToken ct)
    {
        if (agent["status"]?.ToString() != "active") return null;
        if (Waiting(agent)) return agent["rights_probe"]?["windows_product_type"]?.ToString() == "LanmanNT"
            ? "pending" : "verify_source";
        if (agent["machine_role"] is not null || agent["assigned_modules"] is not JsonArray modules
            || AgentPolicyAssignments.FindCurrent(modules, AdDcModule.ModuleId)?["config"] is not JsonObject config)
            return null;
        if (server is null || agent["rights_probe"] is not JsonObject probe || probe.ContainsKey("identity_conflict")
            || probe["windows_product_type"]?.ToString() != "LanmanNT"
            || probe["certificate_reissue_required"]?.GetValue<bool>() == true
            || probe["module_errors"]?[AdDcModule.ModuleId] is not null
            || config["source_name"]?.ToString() is not { Length: > 0 } source
            || config["policy_revision"]?.ToString() is not { Length: > 0 } bindingRevision)
            return "verify_source";
        if (Review(agent) is { } issue) return issue;
        if (probe["dc_audit_client_v1"]?.GetValue<bool>() != true || agent["collection_policy"]?["state"]?.ToString() == "drain"
            || !await AgentPolicyAssignments.ModuleEnabledAsync(db, tx, AdDcModule.ModuleId, ct)
            || agent["windows_audit"] is not JsonObject report || report["families"]?["domain_controller"] is not JsonObject
            || !AgentDcAuditPlanService.HasCurrentObservation(report, agent["policy_revision"]!.GetValue<long>(),
                agent["applied_policy_revision"]?.GetValue<long>(), agent["collection_policy"]?["interval_seconds"]?.GetValue<int>() ?? 60,
                AgentControlJson.Now()))
            return "check_required";

        Guid id = Guid.Parse(agent["id"]!.ToString());
        await using var evidence = new NpgsqlCommand("""
            select exists(
                select 1 from sli_agents a join sli_agent_module_bindings b on b.agent_id=a.id
                join servers s on s.id=@server and s.is_active and s.role='domain_controller'
                where a.id=@id and a.status='active' and a.machine_role is null
                  and a.last_seen between statement_timestamp()-make_interval(secs =>
                      greatest(300,3*coalesce((a.collection_policy->>'interval_seconds')::integer,60))) and statement_timestamp()
                  and b.module_id='sli.windows.ad-dc' and b.channel='ad-dc' and b.source_name=@source
                  and b.source_instance_id=coalesce(a.source_host_id,a.host_id)::text and b.policy_revision=@revision
                  and (b.password_detection_domain_id is null or b.password_detection_domain_id=s.domain_id)
                  and lower(b.source_name) in (lower(s.hostname),lower(s.fqdn),split_part(lower(s.hostname),'.',1),
                      split_part(lower(s.fqdn),'.',1))
                  and (a.registration_host_name is null or lower(a.registration_host_name) in
                      (lower(s.hostname),lower(s.fqdn),split_part(lower(s.hostname),'.',1),split_part(lower(s.fqdn),'.',1)))
                  and not exists(select 1 from sli_agent_removals r where r.agent_id=a.id)
                  and exists(select 1 from sli_agent_certificates c where c.agent_id=a.id and c.revoked_at is null
                      and c.not_before<=statement_timestamp() and c.not_after>statement_timestamp())
                  and not exists(select 1 from sli_agents other
                      left join sli_agent_module_bindings ob on ob.agent_id=other.id and ob.module_id=b.module_id
                      where other.id<>a.id and other.status='active' and (
                          other.host_id=a.host_id or other.key_fingerprint=a.key_fingerprint
                          or ob.source_instance_id=b.source_instance_id
                          or split_part(lower(coalesce(ob.source_name,other.registration_host_name)),'.',1)=split_part(lower(b.source_name),'.',1)
                          or exists(select 1 from sli_agent_audit i where i.target=other.id::text
                              and i.action in ('issue','module_assign') and i.details->>'server_id'=s.id::text))))
            """, db, tx);
        evidence.Parameters.AddWithValue("id", id);
        evidence.Parameters.AddWithValue("source", source);
        evidence.Parameters.AddWithValue("revision", bindingRevision);
        evidence.Parameters.AddWithValue("server", server.Value);
        if (await evidence.ExecuteScalarAsync(ct) is not true) return "verify_source";
        if (AgentPolicyAssignments.FindCurrent(modules, FileAuditPolicy.ModuleId) is not null
            && await FileAudit.FileServerSpnControl.HasEnabledAsync(db, tx, id, ct)) return "review_spn";
        return "available";
    }

    internal static async Task<JsonElement> ConfirmAsync(NpgsqlConnection db, NpgsqlTransaction tx, Guid id,
        JsonElement input, IAgentControlAudit audit, string actor, CancellationToken ct)
    {
        // Intentionally omit machine_role in this request. Older servers must reject it.
        if (input.EnumerateObject().Count() != 4 || input.GetProperty("confirm_dc_role").ValueKind != JsonValueKind.True
            || AgentControlJson.Get(input, "expected_revision") is not { ValueKind: JsonValueKind.Number } revision
            || !revision.TryGetInt64(out long expected) || expected < 1
            || AgentControlJson.Get(input, "expected_server_id") is not { ValueKind: JsonValueKind.Number } target
            || !target.TryGetInt64(out long server) || server < 1)
            throw new AgentControlException("invalid_agent_machine_role");
        await AgentEnrollmentService.LockRegistrationAsync(db, tx, ct);
        await using var read = new NpgsqlCommand("select to_jsonb(a)::text from sli_agents a where id=@id and status='active' for update", db, tx);
        read.Parameters.AddWithValue("id", id);
        if (await read.ExecuteScalarAsync(ct) is not string row) throw new AgentControlException("agent_not_found", 404);
        var agent = JsonNode.Parse(row)!.AsObject();
        if (agent["policy_revision"]!.GetValue<long>() != expected)
            throw new AgentControlException("agent_policy_revision_conflict", 409);
        var live = AgentPolicyAssignments.FindCurrent(agent["assigned_modules"]!.AsArray(), AdDcModule.ModuleId);
        if (live?["config"]?["source_name"]?.ToString() is not { } source
            || (await AgentEnrollmentService.ResolveDcAsync(db, tx, source, ct, id))?.Server != server
            || await AssessAsync(db, tx, agent, server, ct) != "available")
            throw new AgentControlException("agent_dc_confirmation_conflict", 409);
        await using var save = new NpgsqlCommand("""
            update sli_agents set machine_role='domain_controller',
                rights_probe=rights_probe || jsonb_build_object(@pending::text,'check_in'::text)
            where id=@id and machine_role is null and status='active' and policy_revision=@revision
            """, db, tx);
        save.Parameters.AddWithValue("pending", Pending);
        save.Parameters.AddWithValue("id", id);
        save.Parameters.AddWithValue("revision", expected);
        if (await save.ExecuteNonQueryAsync(ct) != 1) throw new AgentControlException("agent_dc_confirmation_conflict", 409);
        await audit.AppendAsync(db, tx, "module_assign", actor, id.ToString("D"),
            new { kind = "dc_role_confirmation", machine_role = "domain_controller", revision = expected }, ct);
        return JsonSerializer.SerializeToElement(new { agent_id = id, machine_role = "domain_controller", status = "pending" });
    }
}
