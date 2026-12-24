using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Access;
using Sli.Server.Agents.Ingress;
using Sli.Server.Auth;
using static Sli.Agent.Core.CertificateAuthorityAudit;

namespace Sli.Server.Agents.Control;

internal static partial class CertificateAuthorityControl
{
    internal const string PreviewPath = "/api/v1/admin/agents/certificate-authority";
    internal const string ApplyPath = PreviewPath + "/apply";
    private static AgentControlException Invalid() => new("agent_certificate_authority_invalid");
    private static AgentControlException Conflict() => new("agent_audit_plan_changed", 409);
    private static AgentControlException Denied() => new("agent_certificate_authority_denied", 403);
    private sealed record Target(Guid Id, string Source, long Revision, string Binding, int Age, string? Blocker);

    // Eligible for a probe only. Both server roles require a fresh signed CA check before opt-in.
    internal static bool Server(JsonObject agent)
    {
        if (agent["status"]?.ToString() != "active" || agent["rights_probe"] is not JsonObject probe
            || probe["identity_conflict"] is not null || probe["certificate_reissue_required"]?.GetValue<bool>() == true
            || agent["assigned_modules"] is not JsonArray modules) return false;

        static string? Module(JsonNode? item) => (item is JsonObject row ? row["module_id"] : item)?.ToString();
        if (modules.Any(item => Module(item) == WorkstationsModule.ModuleId)) return false;
        return (agent["machine_role"]?.ToString(), probe["windows_product_type"]?.ToString()) switch
        {
            ("file_server", "ServerNT") => !modules.Any(item => Module(item) is AdDcModule.ModuleId or FilePacketQueue.HistoryModuleId),
            ("domain_controller", "LanmanNT") => modules.Any(item => Module(item) == AdDcModule.ModuleId
                && (item is not JsonObject row || row["enabled"]?.GetValue<bool>() == true)),
            _ => false,
        };
    }

    // The CA sample has no verified domain scope. Require global access for both host roles.
    internal static bool CanRead(Principal principal, AccessDecision access)
    {
        if (principal.Type != "session" || principal.Id <= 0) return false;
        if (access.Capabilities.IsOwner) return true;
        // Null scope requires a single global report grant containing both categories and view.
        // Never combine separate field grants or infer a server ID from the CA name.
        return principal.Role == "admin" && access.CoarseRole == "admin"
            && new[] { "access.manage", "events.view", "field.technical", "field.security" }
                .All(key => access.Capabilities.Decide(key).Allowed)
            && ResourceAccessDecisions.ReportAction(access, "events.explorer", "view", null,
                new HashSet<string> { "security", "technical" }).Allowed;
    }

    private static async Task<bool> AvailableAsync(NpgsqlConnection db, NpgsqlTransaction tx, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("select to_regclass('public.sli_certificate_authority609') is not null", db, tx);
        return await command.ExecuteScalarAsync(ct) is true;
    }

    // A subscription never grants permission to change a DC. Ignore probes and stale registration bindings.
    internal static async Task<bool> SubscribedAsync(NpgsqlConnection db, NpgsqlTransaction tx, CancellationToken ct)
    {
        if (!await AvailableAsync(db, tx, ct)) return false;
        await using var cmd = new NpgsqlCommand("""
            select to_jsonb(a)::text, s.binding_sha256
            from public.sli_certificate_authority609 s join public.sli_agents a on a.id=s.agent_id
            where s.authority is not null and a.status='active'
            """, db, tx);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            var agent = JsonNode.Parse(reader.GetString(0))!.AsObject();
            if (Server(agent) && agent["collection_policy"]?["state"]?.ToString() == "active"
                && Resolve(agent).Binding == reader.GetString(1)) return true;
        }
        return false;
    }

    private static async Task<JsonObject> LoadAsync(NpgsqlConnection db, NpgsqlTransaction tx, Guid id, bool change, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("select to_jsonb(a)::text from public.sli_agents a where id=@id" +
            (change ? " for no key update" : ""), db, tx);
        cmd.Parameters.AddWithValue("id", id);
        return await cmd.ExecuteScalarAsync(ct) is string json ? JsonNode.Parse(json)!.AsObject() : throw Conflict();
    }

    // Opting in to template audit advances the policy on the CA itself when both roles share a DC.
    // Carry only a matching subscription across that transaction. Old challenges and samples expire.
    internal static async Task AdvanceTemplateSubscriptionAsync(NpgsqlConnection db, NpgsqlTransaction tx,
        JsonObject agent, long revision, CancellationToken ct)
    {
        if (!Server(agent) || agent["machine_role"]?.ToString() != "domain_controller"
            || agent["collection_policy"]?["state"]?.ToString() != "active") return;
        var current = Resolve(agent);
        if (current.Blocker is not null || revision <= current.Revision) return;
        var next = agent.DeepClone().AsObject();
        next["policy_revision"] = revision;
        await using var cmd = new NpgsqlCommand("""
            update public.sli_certificate_authority609
            set binding_sha256=@next,generation=generation+1,offered=null,received_at=null,observation=null
            where agent_id=@id and binding_sha256=@current and authority is not null and not probe
            """, db, tx);
        cmd.Parameters.AddWithValue("id", current.Id);
        cmd.Parameters.AddWithValue("current", current.Binding);
        cmd.Parameters.AddWithValue("next", Resolve(next).Binding);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private static Target Resolve(JsonObject agent)
    {
        if (!Server(agent) || !Guid.TryParseExact(agent["id"]?.ToString(), "D", out var id) || id == Guid.Empty
            || !Guid.TryParseExact((agent["source_host_id"] ?? agent["host_id"])?.ToString(), "D", out var host)
            || host == Guid.Empty) throw Conflict();
        long revision = agent["policy_revision"]!.GetValue<long>();
        var controls = agent["collection_policy"]!;
        int age = (int)Math.Clamp(3L * (controls["interval_seconds"]?.GetValue<int>() ?? 60), 900, 3600);
        var now = AgentControlJson.Now();
        var binding = AgentWorkstationAuditConsent.ProfileSha256(new JsonObject
        {
            ["agent_id"] = id.ToString(), ["source_id"] = host.ToString(), ["revision"] = revision,
            ["key"] = agent["key_fingerprint"]?.DeepClone(),
            ["role"] = agent["machine_role"]?.ToString() == "domain_controller" ? Capability + ":domain_controller" : Capability,
        });
        string? blocker = agent["rights_probe"]?[Capability]?.GetValue<bool>() != true ? "upgrade"
            : controls["state"]?.ToString() != "active" ? "paused"
            : agent["applied_policy_revision"]?.GetValue<long>() != revision || agent["applied_collection_state"]?.ToString() != "active" ? "pending"
            : !DateTimeOffset.TryParse(agent["last_seen"]?.ToString(), CultureInfo.InvariantCulture, DateTimeStyles.None, out var seen)
                || !InstallationSetup.SetupCollectionHealth.InContact(now, seen, age) ? "offline" : null;
        return new(id, host.ToString(), revision, binding, age, blocker);
    }

    internal static async Task<JsonElement> ExecuteAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonElement body,
        Principal principal, AccessDecision access, bool apply, IAgentControlAudit audit, CancellationToken ct)
    {
        if (!CanRead(principal, access)) throw Denied();
        string[] fields = apply ? ["agent_id", "expected_revision", "action", "plan_sha256"] : ["agent_id", "expected_revision", "action"];
        if (body.ValueKind != JsonValueKind.Object || body.EnumerateObject().Count() != fields.Length
            || !fields.All(field => body.TryGetProperty(field, out _))
            || body.GetProperty("expected_revision").ValueKind != JsonValueKind.Number
            || !body.GetProperty("expected_revision").TryGetInt64(out var revision) || revision < 1
            || AgentControlJson.String(body.GetProperty("action")) is not { } action
            || action is not ("inspect" or "probe" or "subscribe" or "stop") || apply && action == "inspect") throw Invalid();
        var id = AgentControlJson.Id(body.GetProperty("agent_id"));
        var agent = await LoadAsync(db, tx, id, apply, ct);
        if (!Server(agent) || !await AvailableAsync(db, tx, ct))
        {
            if (apply) throw Conflict();
            return JsonSerializer.SerializeToElement(new { state = "hidden" });
        }
        var target = Resolve(agent);
        if (revision != target.Revision) throw Conflict();
        bool subscribed = false, pending = false, bound = true, probing = false;
        long generation = 0;
        JsonObject? sample = null;
        DateTimeOffset? received = null;
        await using (var cmd = new NpgsqlCommand("""
            select generation,authority is not null,probe,binding_sha256=@binding,
                   probe and changed_at>=statement_timestamp()-interval '15 minutes',received_at,observation::text
            from public.sli_certificate_authority609 where agent_id=@id
            """, db, tx))
        {
            cmd.Parameters.AddWithValue("binding", target.Binding);
            cmd.Parameters.AddWithValue("id", id);
            await using var r = await cmd.ExecuteReaderAsync(ct);
            if (await r.ReadAsync(ct))
            {
                generation = r.GetInt64(0);
                subscribed = r.GetBoolean(1);
                probing = r.GetBoolean(2);
                bound = r.GetBoolean(3);
                pending = bound && r.GetBoolean(4);
                if (bound && !r.IsDBNull(5)) received = new DateTimeOffset(r.GetDateTime(5));
                if (bound && !r.IsDBNull(6)) sample = JsonNode.Parse(r.GetString(6))!.AsObject();
            }
        }
        int? age = received is null ? null : (int)Math.Clamp((AgentControlJson.Now() - received.Value).TotalSeconds, -1, int.MaxValue);
        bool fresh = age is >= 0 && age < target.Age && sample is not null && target.Blocker is null;
        var authority = sample?["authority"]?.ToString();
        bool dc = agent["machine_role"]?.ToString() == "domain_controller";
        var dcConfig = dc ? AgentPolicyAssignments.FindCurrent(agent["assigned_modules"]!.AsArray(),
            AdDcModule.ModuleId)?["config"] as JsonObject : null;
        bool canProbe = !subscribed && !pending && target.Blocker is null;
        bool canSubscribe = canProbe && fresh && sample?["status"]?.ToString() == "available" && Fingerprint(sample?["authority"])
            && (!dc || dcConfig?["channels"]?[Channel]?.GetValue<bool>() == true);
        bool permitted = action switch
        {
            "probe" => canProbe, "subscribe" => canSubscribe, "stop" => subscribed || pending, _ => false,
        };
        var actor = $"session:{principal.Id}";
        string digest = AgentWorkstationAuditConsent.ProfileSha256(new JsonObject
        {
            ["binding"] = target.Binding, ["actor"] = actor, ["action"] = action, ["generation"] = generation,
            ["permitted"] = permitted, ["probe"] = action == "subscribe" ? sample?.DeepClone() : null,
            ["collection"] = dc && action == "subscribe" ? JsonSerializer.SerializeToNode(AgentDcAuditPlanService.CaEventIds) : null,
        });
        if (!apply)
        {
            string state = target.Blocker ?? (!bound ? "changed" : pending ? "probing" : probing ? "expired"
                : fresh ? sample!["status"]!.ToString() : received is not null ? "stale" : subscribed ? "waiting" : "off");
            return JsonSerializer.SerializeToElement(new
            {
                // The signed 24-hour sample is separate from the DC's continuous Security collection.
                state, subscribed, revision, channel = Channel, provider = Provider, event_ids = new[] { 4882, 4885 },
                collection_event_ids = dc ? AgentDcAuditPlanService.CaEventIds : new[] { 4882, 4885 },
                window_hours = 24, limit = Limit, can_probe = canProbe, can_subscribe = canSubscribe,
                can_stop = subscribed || pending, can_apply = permitted, plan_sha256 = digest,
                received_at = received, age_seconds = age, fresh_seconds = fresh ? target.Age - age : null,
                from_utc = fresh ? sample!["from_utc"] : null, observed_at = fresh ? sample!["observed_at"] : null,
                events = fresh ? sample!["events"]!.AsArray() : new JsonArray(),
            });
        }
        if (!permitted || AgentControlJson.String(body.GetProperty("plan_sha256")) != digest) throw Conflict();
        if (dcConfig is not null && (action == "subscribe" || action == "stop" && subscribed)
            && AgentDcAuditPlanService.CaCollection(dcConfig, action == "subscribe") is { } config)
        {
            var result = await new AgentModuleAssignmentService(audit).AssignAsync(db, tx, JsonSerializer.SerializeToElement(new
            {
                agent_id = id, expected_revision = revision, module_id = AdDcModule.ModuleId, enabled = true, config,
            }), actor, ct);
            revision = result.GetProperty("policy_revision").GetInt64();
            agent["policy_revision"] = revision;
            target = Resolve(agent);
        }
        await using var save = new NpgsqlCommand("""
            insert into public.sli_certificate_authority609 as s(agent_id,binding_sha256,generation,authority,probe,changed_at)
            values(@id,@binding,@generation+1,@authority,@probe,clock_timestamp())
            on conflict(agent_id) do update set binding_sha256=excluded.binding_sha256,generation=excluded.generation,
                authority=excluded.authority,probe=excluded.probe,changed_at=excluded.changed_at,
                offered=null,received_at=null,observation=null where s.generation=@generation
            """, db, tx);
        save.Parameters.AddWithValue("id", id);
        save.Parameters.AddWithValue("binding", target.Binding);
        save.Parameters.AddWithValue("generation", generation);
        save.Parameters.AddWithValue("authority", NpgsqlDbType.Text, action == "subscribe" ? authority! : DBNull.Value);
        save.Parameters.AddWithValue("probe", action == "probe");
        if (await save.ExecuteNonQueryAsync(ct) != 1) throw Conflict();
        await audit.AppendAsync(db, tx, "policy_update", actor, id.ToString(),
            new { kind = "certificate_authority", revision, action, generation = generation + 1 }, ct);
        return JsonSerializer.SerializeToElement(new { status = "saved", subscribed = action == "subscribe", revision });
    }
}
