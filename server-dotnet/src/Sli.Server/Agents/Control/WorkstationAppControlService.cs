using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Access;
using Sli.Server.Agents.Ingress;
using Sli.Server.Auth;

namespace Sli.Server.Agents.Control;

internal static partial class WorkstationAppControlService
{
    private static AgentControlException Invalid() => new("agent_workstation_app_control_invalid");
    private static AgentControlException Conflict() => new("agent_audit_plan_changed", 409);

    private sealed record Target(Guid Id, string Source, long Revision, string Binding, WorkstationPolicy Profile,
        WorkstationJournalScope Scope, int MaxAge, string? Blocker);
    private sealed record State(long Generation, bool Subscribed, string? Command, Guid? Lease, bool Bound,
        bool Pending, JsonObject? Observation, int FreshSeconds);

    private static async Task<JsonObject> LoadAsync(NpgsqlConnection db, NpgsqlTransaction tx, Guid id, bool change, CancellationToken ct)
    {
        await using var select = new NpgsqlCommand("select to_jsonb(a)::text from public.sli_agents a where id=@id" +
            (change ? " for no key update" : ""), db, tx);
        select.Parameters.AddWithValue("id", id);
        return await select.ExecuteScalarAsync(ct) is string json ? JsonNode.Parse(json)!.AsObject() : throw Conflict();
    }

    private static async Task<bool> AvailableAsync(NpgsqlConnection db, NpgsqlTransaction tx, CancellationToken ct,
        string? log = null)
    {
        if (log is not (WorkstationOutlookNtlm.Key or WorkstationSmbClient.Key))
        {
            await using var table = new NpgsqlCommand("select to_regclass('public.sli_workstation_app_control604') is not null", db, tx);
            return await table.ExecuteScalarAsync(ct) is true;
        }
        await using var check = new NpgsqlCommand("""
            select exists(select 1 from pg_catalog.pg_constraint
                where conrelid=to_regclass('public.sli_workstation_app_control604')
                  and convalidated and (conname='sli_workstation_app_control606_log_key_check'
                      or @outlook and conname='sli_workstation_app_control605_log_key_check'))
            """, db, tx);
        check.Parameters.AddWithValue("outlook", log == WorkstationOutlookNtlm.Key);
        return await check.ExecuteScalarAsync(ct) is true;
    }

    private static async Task<Target?> ResolveAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonObject agent,
        CancellationToken ct, bool checkingIn = false, string? log = null)
    {
        if (agent["machine_role"]?.ToString() != "workstation" || agent["status"]?.ToString() != "active"
            || !WorkstationAppControl.Uuid(agent["id"], out var id)
            || !WorkstationAppControl.Uuid(agent["source_host_id"] ?? agent["host_id"], out var host)
            || !checkingIn && !await AvailableAsync(db, tx, ct, log)) return null;
        var source = host.ToString("D");
        var scope = await WorkstationJournalAdmission.ReadAsync(db, tx, id, source, null, ct);
        if (scope is null || !WorkstationJournalAdmission.SupportsConfig(scope.Config, WorkstationJournalAdmission.FirewallEventIds)) return null;
        var profile = WorkstationPolicy.Parse(scope.Config);
        var controls = agent["collection_policy"]!;
        long revision = agent["policy_revision"]!.GetValue<long>();
        var binding = AgentWorkstationAuditConsent.ProfileSha256(new JsonObject
        {
            ["agent"] = id.ToString("D"), ["source"] = source, ["server"] = scope.ServerId,
            ["domain"] = scope.DomainId, ["revision"] = revision, ["config"] = scope.Config.DeepClone(),
        });
        int age = (int)Math.Clamp(3L * (controls["interval_seconds"]?.GetValue<int>() ?? 60), 900, 3600);
        var now = AgentControlJson.Now();
        string? blocker = agent["rights_probe"]?["windows_product_type"]?.ToString() != "WinNT" ? "unconfirmed"
            : !checkingIn && agent["rights_probe"]?[WorkstationAppControl.Capability]?.GetValue<bool>() != true ? "upgrade"
            : log == WorkstationOutlookNtlm.Key && agent["rights_probe"]?[WorkstationOutlookNtlm.Capability]?.GetValue<bool>() != true ? "upgrade"
            : log == WorkstationSmbClient.Key && agent["rights_probe"]?[WorkstationSmbClient.Capability]?.GetValue<bool>() != true ? "upgrade"
            : controls["state"]?.ToString() != "active" ? "paused"
            : agent["applied_policy_revision"]?.GetValue<long>() != revision || agent["applied_collection_state"]?.ToString() != "active" ? "pending"
            : !DateTimeOffset.TryParse(agent["last_seen"]?.ToString(), CultureInfo.InvariantCulture, DateTimeStyles.None, out var seen)
                || !InstallationSetup.SetupCollectionHealth.InContact(now, seen, age) ? "offline" : null;
        return new(id, source, revision, binding, profile, scope, age, blocker);
    }

    private static async Task<State> CurrentAsync(NpgsqlConnection db, NpgsqlTransaction tx, Target target, string name, CancellationToken ct)
    {
        await using var read = new NpgsqlCommand("""
            select generation,subscribed,command,lease,binding_sha256=@binding,
                   command is not null and changed_at>=statement_timestamp()-interval '15 minutes',
                   case when binding_sha256=@binding and @ready
                        and received_at between statement_timestamp()-make_interval(secs=>@age) and statement_timestamp()
                        then observation::text end,received_at
            from public.sli_workstation_app_control604 where agent_id=@id and log_key=@name
            """, db, tx);
        read.Parameters.AddWithValue("id", target.Id);
        read.Parameters.AddWithValue("name", name);
        read.Parameters.AddWithValue("binding", target.Binding);
        read.Parameters.AddWithValue("ready", target.Blocker is null);
        read.Parameters.AddWithValue("age", target.MaxAge);
        await using var r = await read.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct)) return new(0, false, null, null, true, false, null, 0);
        JsonObject? observation = r.IsDBNull(6) ? null : JsonNode.Parse(r.GetString(6))!.AsObject();
        int remaining = observation is not null && !r.IsDBNull(7)
            ? (int)Math.Floor((new DateTimeOffset(r.GetDateTime(7)).AddSeconds(target.MaxAge) - AgentControlJson.Now()).TotalSeconds) : 0;
        if (remaining <= 0 || remaining > target.MaxAge) { observation = null; remaining = 0; }
        return new(r.GetInt64(0), r.GetBoolean(1), r.IsDBNull(2) ? null : r.GetString(2),
            r.IsDBNull(3) ? null : r.GetGuid(3), r.GetBoolean(4), r.GetBoolean(5), observation, remaining);
    }

    internal static async Task<JsonElement> ExecuteAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonElement body,
        Principal principal, AccessFacts facts, bool apply, IAgentControlAudit audit, CancellationToken ct)
    {
        string[] required = apply ? ["agent_id", "expected_revision", "app_control", "action", "plan_sha256"]
            : ["agent_id", "expected_revision", "app_control", "action"];
        if (body.ValueKind != JsonValueKind.Object || body.EnumerateObject().Count() != required.Length
            || !required.All(name => body.TryGetProperty(name, out _))
            || body.GetProperty("expected_revision").ValueKind != JsonValueKind.Number
            || !body.GetProperty("expected_revision").TryGetInt64(out long revision) || revision < 1
            || AgentControlJson.String(body.GetProperty("app_control")) is not { } name
            || WorkstationAppControl.Logs.SingleOrDefault(row => row.Key == name) is not { } log) throw Invalid();
        var action = AgentControlJson.String(body.GetProperty("action"));
        if (action is not ("inspect" or "probe" or "subscribe" or "stop" or "enable" or "restore")
            || apply && action == "inspect") throw Invalid();

        var id = AgentControlJson.Id(body.GetProperty("agent_id"));
        var agent = await LoadAsync(db, tx, id, apply, ct);
        var target = await ResolveAsync(db, tx, agent, ct, log: name);
        var access = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
        if (target is null || !WorkstationDefenderControl.CanRead(access, principal, target.Scope, log.Channel))
        {
            if (apply) throw new AgentControlException("agent_workstation_app_control_denied", 403);
            return JsonSerializer.SerializeToElement(new { state = "hidden" });
        }
        if (target.Revision != revision) throw Conflict();
        var state = await CurrentAsync(db, tx, target, name, ct);
        var observed = state.Observation;
        var supported = observed?["supported"]?.AsArray().Select(item => item!.GetValue<int>()).ToArray() ?? [];
        bool smb = name == WorkstationSmbClient.Key;
        int? version = null;
        bool allowed = WorkstationAppControl.Allowed(target.Profile, log);
        bool confirmed = !smb || WorkstationSmbClient.Version(observed?["event_version"], out version)
            && version.HasValue && supported.SequenceEqual(log.Ids);
        string? owner = observed?["owner"]?.ToString(), management = observed?["management"]?.ToString();
        bool canProbe = target.Blocker is null && !state.Subscribed && (!state.Pending || !state.Bound);
        bool canSubscribe = canProbe && allowed && confirmed && supported.Length > 0 && observed?["status"]?.ToString() == "available";
        bool canEnable = canProbe && allowed && confirmed && supported.Length > 0 && observed?["status"]?.ToString() == "disabled"
            && owner == "ok" && state.Lease is null && management is "none" or "restored";
        bool canRestore = canProbe && state.Lease is not null && owner == "ok" && management == "applied"
            && observed?["enabled"]?.GetValue<bool>() == true
            && observed["status"]?.ToString() is "available" or "unsupported" or "policy_disabled" or "policy_unknown";
        bool permitted = action switch
        {
            "probe" => canProbe, "subscribe" => canSubscribe, "stop" => state.Subscribed,
            "enable" => canEnable, "restore" => canRestore, _ => false,
        };
        string status = target.Blocker ?? (!state.Bound ? "changed" : state.Pending ? "pending"
            : state.Command is not null ? "expired" : observed is not null ? "observed"
            : state.Subscribed ? "no_current_report" : "off");
        var actor = $"{principal.Type}:{principal.Id}";
        string digest = AgentWorkstationAuditConsent.ProfileSha256(new JsonObject
        {
            ["actor"] = actor, ["binding"] = target.Binding, ["log"] = name, ["action"] = action,
            ["generation"] = state.Generation, ["lease"] = state.Lease?.ToString("D"),
            ["subscribed"] = state.Subscribed, ["command"] = state.Command, ["permitted"] = permitted,
            ["observation"] = action is "enable" or "restore" or "subscribe" ? observed?.DeepClone() : null,
        });
        if (!apply) return JsonSerializer.SerializeToElement(new
        {
            state = status, revision, channel = log.Channel, provider = log.Provider, event_ids = log.Ids,
            subscribed = state.Subscribed, restore_required = state.Lease is not null, excluded = !allowed,
            can_probe = canProbe, can_enable = canEnable, can_subscribe = canSubscribe, can_restore = canRestore,
            observation = observed, fresh_seconds = state.FreshSeconds, can_apply = permitted, plan_sha256 = digest,
        });
        if (!permitted || AgentControlJson.String(body.GetProperty("plan_sha256")) != digest) throw Conflict();

        bool subscribed = action == "subscribe";
        string? command = action is "probe" or "enable" or "restore" ? action : null;
        Guid? lease = action == "enable" ? Guid.NewGuid() : state.Lease;
        // Older schemas have no version column. A version is pinned only for explicitly approved SMB reads and writes.
        await using var write = new NpgsqlCommand($"""
            insert into public.sli_workstation_app_control604 as s
               (agent_id,log_key,binding_sha256,generation,subscribed,command,lease,event_ids,changed_at{(smb ? ",smb_version" : "")})
            values (@id,@log,@binding,@generation+1,@subscribed,@command,@lease,@ids,clock_timestamp(){(smb ? ",@version" : "")})
            on conflict(agent_id,log_key) do update set binding_sha256=excluded.binding_sha256,
                generation=excluded.generation,subscribed=excluded.subscribed,command=excluded.command,
                lease=excluded.lease,event_ids=excluded.event_ids,changed_at=excluded.changed_at,
                {(smb ? "smb_version=excluded.smb_version," : "")}
                received_at=null,offered=null,observation=null where s.generation=@generation
            """, db, tx);
        write.Parameters.AddWithValue("id", id);
        write.Parameters.AddWithValue("log", name);
        write.Parameters.AddWithValue("binding", target.Binding);
        write.Parameters.AddWithValue("generation", state.Generation);
        write.Parameters.AddWithValue("subscribed", subscribed);
        write.Parameters.AddWithValue("command", NpgsqlDbType.Text, (object?)command ?? DBNull.Value);
        write.Parameters.AddWithValue("lease", NpgsqlDbType.Uuid, (object?)lease ?? DBNull.Value);
        int[] ids = action is "subscribe" or "enable" ? supported : [];
        if (smb) write.Parameters.AddWithValue("version", NpgsqlDbType.Integer,
            ids.Length == 1 && version.HasValue ? version.Value : DBNull.Value);
        write.Parameters.AddWithValue("ids", ids);
        if (await write.ExecuteNonQueryAsync(ct) != 1) throw Conflict();
        await audit.AppendAsync(db, tx, "policy_update", actor, id.ToString("D"),
            new { revision, kind = "workstation_app_control", action, log = name, event_ids = ids, generation = state.Generation + 1 }, ct);
        return JsonSerializer.SerializeToElement(new { status = "saved", subscribed });
    }
}
