using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Access;
using Sli.Server.Agents.Ingress;
using Sli.Server.Auth;
using Sli.Server.Workstations;
using static Sli.Agent.Core.WorkstationSysmon;

namespace Sli.Server.Agents.Control;

internal static partial class WorkstationSysmonControl
{
    private sealed record Target(Guid Id, Guid Source, long Revision, long Domain, long Server, WorkstationPolicy Policy,
        string Binding, int MaxAge, string? Blocker);
    private static AgentControlException Invalid() => new("agent_workstation_sysmon_invalid");
    private static AgentControlException Conflict() => new("agent_audit_plan_changed", 409);

    private static async Task<bool> AvailableAsync(NpgsqlConnection db, NpgsqlTransaction tx, CancellationToken ct)
    {
        await using var check = new NpgsqlCommand("select to_regclass('public.sli_workstation_sysmon610') is not null", db, tx);
        return await check.ExecuteScalarAsync(ct) is true;
    }

    private static async Task<JsonObject> LoadAsync(NpgsqlConnection db, NpgsqlTransaction tx, Guid id, bool change, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("select to_jsonb(a)::text from public.sli_agents a where id=@id" +
            (change ? " for no key update" : ""), db, tx);
        cmd.Parameters.AddWithValue("id", id);
        return JsonNode.Parse((string?)await cmd.ExecuteScalarAsync(ct) ?? throw Conflict())!.AsObject();
    }

    private static async Task<Target?> ResolveAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonObject agent,
        CancellationToken ct, Func<WorkstationJournalScope, bool>? allowed = null)
    {
        if (agent["status"]?.ToString() != "active" || agent["machine_role"]?.ToString() != "workstation"
            || !Guid.TryParseExact(agent["id"]?.ToString(), "D", out var id) || id == Guid.Empty
            || !Guid.TryParseExact((agent["source_host_id"] ?? agent["host_id"])?.ToString(), "D", out var source)
            || source == Guid.Empty) return null;
        var scope = await WorkstationJournalAdmission.ReadAsync(db, tx, id, source.ToString(), null, ct);
        if (scope is null || allowed is not null && !allowed(scope)) return null;
        var revision = agent["policy_revision"]!.GetValue<long>();
        var profile = WorkstationPolicy.Parse(scope.Config);
        var controls = agent["collection_policy"]!;
        var rights = agent["rights_probe"]!;
        var binding = AgentWorkstationAuditConsent.ProfileSha256(new JsonObject
        {
            ["agent"] = id.ToString(), ["source"] = source.ToString(), ["revision"] = revision,
            ["server"] = scope.ServerId, ["domain"] = scope.DomainId, ["profile"] = scope.Config.DeepClone(),
            ["key"] = agent["key_fingerprint"]?.DeepClone(), ["capability"] = Capability,
        });
        int age = (int)Math.Clamp(3L * (controls["interval_seconds"]?.GetValue<int>() ?? 60), 900, 3600);
        var now = AgentControlJson.Now();
        bool dc = agent["assigned_modules"]!.AsArray().OfType<JsonObject>().Any(m =>
            m["module_id"]?.ToString() is "sli.windows.ad-dc" or "sli.windows.ad-dc-history" && m["enabled"]?.GetValue<bool>() == true);
        string? blocker = dc || rights["windows_product_type"]?.ToString() != "WinNT" || rights["identity_conflict"] is not null
                || rights["certificate_reissue_required"]?.GetValue<bool>() == true ? "unconfirmed"
            : Limit(profile) == 0 ? "excluded"
            : rights[Capability]?.GetValue<bool>() != true ? "upgrade"
            : controls["state"]?.ToString() != "active" ? "paused"
            : agent["applied_policy_revision"]?.GetValue<long>() != revision || agent["applied_collection_state"]?.ToString() != "active" ? "pending"
            : !DateTimeOffset.TryParse(agent["last_seen"]?.ToString(), CultureInfo.InvariantCulture, DateTimeStyles.None, out var seen)
                || !InstallationSetup.SetupCollectionHealth.InContact(now, seen, age) ? "offline" : null;
        return new(id, source, revision, scope.DomainId, scope.ServerId, profile, binding, age, blocker);
    }

    internal static async Task<JsonElement> ExecuteAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonElement body,
        Principal principal, AccessFacts facts, bool apply, IAgentControlAudit audit, CancellationToken ct)
    {
        string[] keys = apply ? ["agent_id", "expected_revision", Key, "plan_sha256"] : ["agent_id", "expected_revision", Key];
        if (body.ValueKind != JsonValueKind.Object || body.EnumerateObject().Count() != keys.Length
            || !keys.All(key => body.TryGetProperty(key, out _)) || body.GetProperty("expected_revision").ValueKind != JsonValueKind.Number
            || !body.GetProperty("expected_revision").TryGetInt64(out var revision) || revision < 1
            || AgentControlJson.String(body.GetProperty(Key)) is not { } action
            || action is not ("inspect" or "recent" or "probe" or "subscribe" or "stop")
            || apply && action is "inspect" or "recent") throw Invalid();
        var id = AgentControlJson.Id(body.GetProperty("agent_id"));
        var agent = await LoadAsync(db, tx, id, apply, ct);
        var access = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
        // A path can contain a user's profile name. Require identity fields as well.
        var target = await ResolveAsync(db, tx, agent, ct, scope =>
            WorkstationDefenderControl.CanRead(access, principal, scope, Channel) && (access.Capabilities.IsOwner
                || !access.Capabilities.Policies.Any(p => p.Effect == "deny" && p.CapabilityKey == "field.identity_basic")
                && WorkstationWorkspaceReader.CanReadChannel(access,
                    new JsonObject { ["domain_id"] = scope.DomainId, ["server_id"] = scope.ServerId }, Channel, identities: true)));
        if (target is null || !await AvailableAsync(db, tx, ct))
        {
            if (apply) throw new AgentControlException("agent_workstation_sysmon_denied", 403);
            return JsonSerializer.SerializeToElement(new { state = "hidden" });
        }
        if (target.Revision != revision) throw Conflict();
        if (action == "recent")
        {
            if (target.Blocker is "excluded" or "unconfirmed") return JsonSerializer.SerializeToElement(new { state = "hidden" });
            return await RecentAsync(db, tx, target, ct);
        }

        bool enabled = false, pending = false, bound = true, probe = false;
        long generation = 0;
        JsonObject? summary = null;
        DateTimeOffset? received = null;
        await using (var cmd = new NpgsqlCommand("""
            select generation,enabled,probe,binding_sha256=@binding,probe and changed_at>=statement_timestamp()-interval '15 minutes',
                received_at, case when received_at>statement_timestamp()-interval '24 hours' then summary::text end
            from public.sli_workstation_sysmon610 where agent_id=@id
            """, db, tx))
        {
            cmd.Parameters.AddWithValue("binding", target.Binding);
            cmd.Parameters.AddWithValue("id", id);
            await using var reader = await cmd.ExecuteReaderAsync(ct);
            if (await reader.ReadAsync(ct))
            {
                generation = reader.GetInt64(0);
                enabled = reader.GetBoolean(1);
                probe = reader.GetBoolean(2);
                bound = reader.GetBoolean(3);
                pending = bound && reader.GetBoolean(4);
                if (bound && !reader.IsDBNull(6))
                {
                    received = new DateTimeOffset(reader.GetDateTime(5));
                    summary = JsonNode.Parse(reader.GetString(6))!.AsObject();
                }
            }
        }
        int? age = received is null ? null : (int)Math.Clamp((AgentControlJson.Now() - received.Value).TotalSeconds, -1, int.MaxValue);
        bool fresh = age is >= 0 && age < target.MaxAge && target.Blocker is null;
        bool canProbe = !enabled && !pending && target.Blocker is null;
        bool canSubscribe = canProbe && fresh && summary?["status"]?.ToString() == "available";
        bool canStop = enabled || probe;
        bool permitted = action switch { "probe" => canProbe, "subscribe" => canSubscribe, "stop" => canStop, _ => false };
        var actor = $"session:{principal.Id}";
        string digest = AgentWorkstationAuditConsent.ProfileSha256(new JsonObject
        {
            ["binding"] = target.Binding, ["actor"] = actor, ["action"] = action, ["generation"] = generation,
            ["permitted"] = permitted, ["probe"] = action == "subscribe" ? summary?.DeepClone() : null,
        });
        if (!apply)
        {
            string state = target.Blocker ?? (!bound ? "changed" : pending ? "probing" : probe ? "expired"
                : fresh ? summary!["status"]!.ToString() : received is not null ? "stale" : enabled ? "waiting" : "off");
            return JsonSerializer.SerializeToElement(new
            {
                state, enabled, revision, channel = Channel, provider = Provider, event_id = WorkstationSysmon.EventId, version = WorkstationSysmon.Version,
                limit = Limit(target.Policy), can_probe = canProbe, can_subscribe = canSubscribe, can_stop = canStop,
                can_apply = permitted, plan_sha256 = digest, received_at = received, summary,
                can_read = target.Blocker is not ("excluded" or "unconfirmed"),
            });
        }
        if (!permitted || AgentControlJson.String(body.GetProperty("plan_sha256")) != digest) throw Conflict();
        await using var save = new NpgsqlCommand("""
            insert into public.sli_workstation_sysmon610 as s(agent_id,binding_sha256,generation,enabled,probe,changed_at)
            values(@id,@binding,@generation+1,@enabled,@probe,clock_timestamp())
            on conflict(agent_id) do update set binding_sha256=excluded.binding_sha256,generation=excluded.generation,
                enabled=excluded.enabled,probe=excluded.probe,changed_at=excluded.changed_at,after_record=0,anchor=null,
                offered=null,received_at=null,summary=null where s.generation=@generation
            """, db, tx);
        save.Parameters.AddWithValue("id", id);
        save.Parameters.AddWithValue("binding", target.Binding);
        save.Parameters.AddWithValue("generation", generation);
        save.Parameters.AddWithValue("enabled", action == "subscribe");
        save.Parameters.AddWithValue("probe", action == "probe");
        if (await save.ExecuteNonQueryAsync(ct) != 1) throw Conflict();
        await audit.AppendAsync(db, tx, "policy_update", actor, id.ToString(),
            new { kind = "workstation_sysmon", revision, action, generation = generation + 1 }, ct);
        return JsonSerializer.SerializeToElement(new { status = "saved", enabled = action == "subscribe" });
    }

    // Only this explicit, scoped admin operation can return paths and file hashes.
    private static async Task<JsonElement> RecentAsync(NpgsqlConnection db, NpgsqlTransaction tx, Target target, CancellationToken ct)
    {
        var events = new JsonArray();
        await using var cmd = new NpgsqlCommand("""
            select occurred_at,record_id::text,image,hash_status,encode(file_sha256,'hex')
            from public.workstation_sysmon_events610
            where agent_id=@id and source_id=@source and domain_id=@domain and server_id=@server
            order by occurred_at desc,record_id desc limit 32
            """, db, tx);
        cmd.Parameters.AddWithValue("id", target.Id);
        cmd.Parameters.AddWithValue("source", target.Source);
        cmd.Parameters.AddWithValue("domain", target.Domain);
        cmd.Parameters.AddWithValue("server", target.Server);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            var image = reader.GetString(2);
            if (!Allowed(target.Policy, image)) continue;
            events.Add(new JsonObject
            {
                ["at"] = Iso8601.Format(reader.GetDateTime(0)), ["record"] = reader.GetString(1), ["image"] = image,
                ["hash_status"] = reader.GetString(3), ["sha256"] = reader.IsDBNull(4) ? null : reader.GetString(4),
            });
        }
        return JsonSerializer.SerializeToElement(new { state = "recent", channel = Channel, event_id = WorkstationSysmon.EventId, events });
    }
}
