using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Access;
using Sli.Server.Agents.Ingress;
using Sli.Server.Auth;
using Sli.Server.Workstations;

namespace Sli.Server.Agents.Control;

internal static class WorkstationDefenderControl
{
    private static AgentControlException Invalid() => new("agent_workstation_defender_invalid");
    private static AgentControlException Conflict() => new("agent_audit_plan_changed", 409);
    internal sealed record Target(Guid Id, string Source, long Revision, string Binding, int MaxAge, string? Blocker);

    private static async Task<JsonObject> LoadAgent(NpgsqlConnection db, NpgsqlTransaction tx, Guid id, bool change, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("select to_jsonb(a)::text from public.sli_agents a where id=@id" +
            (change ? " for no key update" : ""), db, tx);
        cmd.Parameters.AddWithValue("id", id);
        return await cmd.ExecuteScalarAsync(ct) is string json ? JsonNode.Parse(json)!.AsObject() : throw Conflict();
    }

    internal static bool CanRead(AccessDecision access, Principal principal, WorkstationJournalScope scope, string channel = WorkstationDefender.Channel)
    {
        if (principal.Type != "session" || principal.Id <= 0) return false;
        var caps = access.Capabilities;
        if (caps.IsOwner) return true;
        // Missing or unrelated device grants cannot authorize a machine-wide snapshot.
        string[] required = ["workstations.read","events.view","field.technical","field.security","access.manage"];
        if (principal.Role != "admin" || !caps.Decide("access.manage").Allowed
            || caps.Policies.Any(p => p.Effect == "deny" && required.Contains(p.CapabilityKey))) return false;
        IReadOnlyList<IReadOnlyList<AccessResource>> station = [[new("domain",scope.DomainId),new("server",scope.ServerId)]];
        return ResourceAccessDecisions.Capability(caps,"workstations.read",station).Allowed
            && ResourceAccessDecisions.Capability(caps,"events.view",[[..station[0],new("channel",Value:channel)]]).Allowed
            && ResourceAccessDecisions.ReportAction(access,"workstations.overview","view",station,
                new HashSet<string>{"technical","security"}).Allowed
            && WorkstationWorkspaceReader.CanReadChannel(access,
                new JsonObject { ["domain_id"] = scope.DomainId, ["server_id"] = scope.ServerId }, channel);
    }

    private static async Task<Target?> Resolve(NpgsqlConnection db, NpgsqlTransaction tx, JsonObject agent, CancellationToken ct,
        Func<WorkstationJournalScope,bool>? allowed = null, bool? supported = null)
    {
        if (agent["machine_role"]?.ToString() != "workstation" || agent["status"]?.ToString() != "active") return null;
        await using var check = new NpgsqlCommand("select to_regclass('public.sli_workstation_defender597') is not null",db,tx);
        if (await check.ExecuteScalarAsync(ct) is not true) return null;
        var id = Guid.Parse(agent["id"]!.ToString());
        string source = (agent["source_host_id"] ?? agent["host_id"])!.ToString();
        var scope = await WorkstationJournalAdmission.ReadAsync(db, tx, id, source, null, ct);
        if (scope is null || allowed is not null && !allowed(scope)) return null;
        return EvaluateTarget(agent, id, source, scope, AgentControlJson.Now(), supported);
    }

    internal static int MaxAge(JsonNode controls) =>
        (int)Math.Clamp(3L * (controls["interval_seconds"]?.GetValue<int>() ?? 60), 900, 3600);

    internal static Target EvaluateTarget(JsonObject agent, Guid id, string source, WorkstationJournalScope scope,
        DateTimeOffset now, bool? supported = null)
    {
        var profile = WorkstationPolicy.Parse(scope.Config);
        var controls = agent["collection_policy"]!;
        int age = MaxAge(controls);
        long revision = agent["policy_revision"]!.GetValue<long>();
        var binding = AgentWorkstationAuditConsent.ProfileSha256(new JsonObject
        {
            ["agent"] = id.ToString("D"), ["source"] = source, ["server"] = scope.ServerId, ["domain"] = scope.DomainId,
            ["config"] = scope.Config.DeepClone(),
        });
        bool capable = supported ?? agent["rights_probe"]?[WorkstationDefender.Capability]?.GetValue<bool>() == true;
        string? blocked = controls["state"]?.ToString() != "active" || !WorkstationDefender.ProfileAllows(profile) ? "paused"
            : agent["rights_probe"]?["windows_product_type"]?.ToString() != "WinNT" ? "unconfirmed"
            : !capable ? "upgrade"
            : agent["applied_policy_revision"]?.GetValue<long>() != revision ? "pending"
            : !DateTimeOffset.TryParse(agent["last_seen"]?.ToString(), CultureInfo.InvariantCulture, DateTimeStyles.None, out var seen)
                || !InstallationSetup.SetupCollectionHealth.InContact(now, seen, age) ? "offline" : null;
        return new(id, source, revision, binding, age, blocked);
    }

    internal static async Task OfferAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonObject agent, JsonObject result,
        CancellationToken ct, bool firewallState = false)
    {
        if (await Resolve(db, tx, agent, ct, supported:true) is not { Blocker:null } target) return;
        await using var cmd = new NpgsqlCommand("""
            select challenge,changed_at from public.sli_workstation_defender597
            where agent_id=@id and enabled and binding_sha256=@binding
              and (received_at is null or received_at<=statement_timestamp()-interval '5 minutes'
                   or observation is null or observation->>'revision'<>@revision)
            """,db,tx);
        cmd.Parameters.AddWithValue("id",target.Id);
        cmd.Parameters.AddWithValue("binding",target.Binding);
        cmd.Parameters.AddWithValue("revision",target.Revision.ToString(CultureInfo.InvariantCulture));
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (await r.ReadAsync(ct)) result[WorkstationDefender.Request] = new JsonObject
        {
            ["challenge"] = r.GetGuid(0).ToString("D"), ["from_utc"] = Iso8601.Format(r.GetDateTime(1)),
            ["source_id"] = target.Source, ["revision"] = target.Revision,
        };
        if (firewallState && result[WorkstationDefender.Request] is JsonObject request)
            request[WorkstationDefender.FirewallOffer] = true;
    }

    // Independent preview/apply on the existing workstation admin routes. No OS audit plan or command is written.
    internal static async Task<JsonElement> ExecuteAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonElement body,
        Principal principal, AccessFacts facts, bool apply, IAgentControlAudit audit, CancellationToken ct)
    {
        string[] required = apply ? ["agent_id","expected_revision","defender_observation","plan_sha256"]
            : ["agent_id","expected_revision","defender_observation"];
        if (body.EnumerateObject().Count()!=required.Length || !required.All(name=>body.TryGetProperty(name,out _))
            || body.GetProperty("expected_revision").ValueKind!=JsonValueKind.Number
            || !body.GetProperty("expected_revision").TryGetInt64(out long revision) || revision<1
            || body.GetProperty("defender_observation").ValueKind is not (JsonValueKind.True or JsonValueKind.False or JsonValueKind.Null)) throw Invalid();
        bool? requested = body.GetProperty("defender_observation").ValueKind==JsonValueKind.Null ? null : body.GetProperty("defender_observation").GetBoolean();
        var id = AgentControlJson.Id(body.GetProperty("agent_id"));
        var agent = await LoadAgent(db,tx,id,apply,ct);
        var access = new ReportEligibility().Compose(facts,new CapabilityComposer().Compose(facts));
        var target = await Resolve(db,tx,agent,ct,scope=>CanRead(access,principal,scope));
        if (target is null)
        {
            if (apply) throw new AgentControlException("agent_workstation_defender_denied",403);
            return JsonSerializer.SerializeToElement(new { state = "hidden" });
        }
        if (target.Revision!=revision) throw Conflict();
        await using var read = new NpgsqlCommand("""
            select generation,enabled,binding_sha256,
                case when enabled and binding_sha256=@binding and @current
                           and received_at between statement_timestamp()-make_interval(secs=>@age) and statement_timestamp()
                           and observation->>'revision'=@revision then observation::text end
            from public.sli_workstation_defender597 where agent_id=@id
            """,db,tx);
        read.Parameters.AddWithValue("id",id);
        read.Parameters.AddWithValue("binding",target.Binding);
        read.Parameters.AddWithValue("age",target.MaxAge);
        read.Parameters.AddWithValue("current",target.Blocker is null);
        read.Parameters.AddWithValue("revision",revision.ToString(CultureInfo.InvariantCulture));
        long generation = 0;
        bool enabled = false, changed = false;
        JsonObject? observed = null;
        await using (var r = await read.ExecuteReaderAsync(ct))
            if (await r.ReadAsync(ct))
            {
                generation = r.GetInt64(0);
                enabled = r.GetBoolean(1);
                changed = enabled && r.GetString(2)!=target.Binding;
                if (!r.IsDBNull(3)) observed = JsonNode.Parse(r.GetString(3))!.AsObject();
            }
        observed?.Remove("firewall");
        int remaining = Iso8601.TryParseUtc(observed?["observed_at"]?.ToString(),out var at)
            ? (int)Math.Floor((at.AddSeconds(target.MaxAge)-AgentControlJson.Now()).TotalSeconds) : 0;
        if (remaining<=0 || remaining>target.MaxAge) observed = null;
        string state = target.Blocker ?? (changed ? "changed" : !enabled ? "off" : observed is null ? "no_current_report" : "observed");
        bool canApply = requested.HasValue && requested!=enabled && (requested==false || state=="off");
        string digest = Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new
            { id, revision, target.Binding, generation, requested, enabled })));
        if (!apply)
            return JsonSerializer.SerializeToElement(new { state, enabled, can_apply=canApply, plan_sha256=digest,
                fresh_seconds=observed is null ? 0 : remaining, observation=observed, event_ids=WorkstationDefender.Events });
        if (!canApply || body.GetProperty("plan_sha256").ValueKind!=JsonValueKind.String || body.GetProperty("plan_sha256").GetString()!=digest) throw Conflict();
        await using var write = new NpgsqlCommand("""
            insert into public.sli_workstation_defender597 as s
                (agent_id,binding_sha256,enabled,generation,challenge,changed_at)
            values (@id,@binding,@enabled,@generation+1,@challenge,clock_timestamp())
            on conflict(agent_id) do update set
                binding_sha256=excluded.binding_sha256,enabled=excluded.enabled,generation=excluded.generation,
                challenge=excluded.challenge,changed_at=excluded.changed_at,received_at=null,observation=null
            where s.generation=@generation
            """,db,tx);
        write.Parameters.AddWithValue("id",id);
        write.Parameters.AddWithValue("binding",target.Binding);
        write.Parameters.AddWithValue("enabled",requested!.Value);
        write.Parameters.AddWithValue("generation",generation);
        write.Parameters.AddWithValue("challenge",Guid.NewGuid());
        if (await write.ExecuteNonQueryAsync(ct)!=1) throw Conflict();
        await audit.AppendAsync(db,tx,"policy_update",$"{principal.Type}:{principal.Id}",id.ToString("D"),
            new { revision,kind="workstation_defender_observation",enabled=requested,generation=generation+1 },ct);
        return JsonSerializer.SerializeToElement(new { status="saved",enabled=requested });
    }

    internal static async Task<JsonObject> ReceiveAsync(NpgsqlConnection db,NpgsqlTransaction tx, Guid id,
        JsonObject body, ECDsa? key, CancellationToken ct)
    {
        var now = AgentControlJson.Now();
        string[] keys = ["agent_id","source_id","revision","challenge","observed_at","from_utc","snapshot","engine_version","journal","counts"];
        if (!JsonRead.HasExactly(body,WorkstationDefender.Report,"signature") || body[WorkstationDefender.Report] is not JsonObject s
            || !(JsonRead.HasExactly(s, keys) || JsonRead.HasExactly(s, [..keys, "firewall"]) && WorkstationDefender.ValidFirewall(s["firewall"]))
            || s["agent_id"]?.ToString()!=id.ToString("D") || !Guid.TryParseExact(s["challenge"]?.ToString(),"D",out var challenge)
            || !JsonRead.TryInteger(s["revision"],out var revision) || revision<1 || revision>long.MaxValue
            || !Iso8601.TryParseUtc(s["observed_at"]?.ToString(),out var observed)
            || observed>now || now-observed>TimeSpan.FromMinutes(2)
            || !Iso8601.TryParseUtc(s["from_utc"]?.ToString(),out var from)
            || from>observed || observed-from>TimeSpan.FromHours(24)
            || s["snapshot"] is not JsonObject snapshot
            || s["engine_version"] is not null && (!JsonRead.TryString(s["engine_version"],out var version)
                || !WorkstationDefender.IsVersion(version) || snapshot["state"]?.ToString()!="available")
            || !JsonRead.TryString(s["journal"],out var journal)
            || journal is not ("read" or "partial" or "unavailable" or "disabled" or "denied")
            || s["counts"] is not JsonObject counts || journal is not ("read" or "partial") && counts.Count!=0
            || key is null || !JsonRead.TryString(body["signature"],out var signature) || signature.Length>128) throw Invalid();
        var total=0;
        foreach (var pair in counts)
        {
            if (!WorkstationDefender.Events.Any(e=>e.ToString(CultureInfo.InvariantCulture)==pair.Key)
                || !JsonRead.TryInteger(pair.Value,out var n) || n<1 || n>WorkstationDefender.Limit
                || (total+=(int)n)>WorkstationDefender.Limit) throw Invalid();
        }
        try
        {
            ProtectionSnapshot.Validate(snapshot);
            if (!key.VerifyData(CanonicalJson.ToBytes(s),Convert.FromBase64String(signature),HashAlgorithmName.SHA256,
                DSASignatureFormat.Rfc3279DerSequence)) throw Invalid();
        }
        catch (Exception e) when (e is FormatException or CryptographicException or ProtocolException or AgentException) { throw Invalid(); }
        var agent=await LoadAgent(db,tx,id,true,ct);
        var target=await Resolve(db,tx,agent,ct);
        if (target is not { Blocker:null } || target.Revision!=revision || s["source_id"]?.ToString()!=target.Source) throw Conflict();

        // Replace the snapshot. Overlapping windows and repeated deliveries are never summed.
        var safe = new JsonObject
        {
            ["observed_at"]=Iso8601.Format(observed), ["from_utc"]=Iso8601.Format(from), ["revision"]=(long)revision,
            ["snapshot"]=snapshot.DeepClone(), ["engine_version"]=s["engine_version"]?.DeepClone(),
            ["journal"]=journal, ["counts"]=counts.DeepClone(),
        };
        if (s["firewall"] is JsonObject firewall) safe["firewall"] = firewall.DeepClone();
        await using var save = new NpgsqlCommand("""
            update public.sli_workstation_defender597 set observation=@value::jsonb,
                received_at=clock_timestamp(),challenge=@next
            where agent_id=@id and enabled and challenge=@challenge and binding_sha256=@binding
              and date_trunc('milliseconds',changed_at)<=@from and (received_at is null or received_at<=@observed)
            """,db,tx);
        save.Parameters.AddWithValue("id",id);
        save.Parameters.AddWithValue("challenge",challenge);
        save.Parameters.AddWithValue("next",Guid.NewGuid());
        save.Parameters.AddWithValue("binding",target.Binding);
        save.Parameters.AddWithValue("from",from);
        save.Parameters.AddWithValue("observed",observed);
        save.Parameters.AddWithValue("value",safe.ToJsonString());
        if(await save.ExecuteNonQueryAsync(ct)!=1) throw Conflict();
        return new JsonObject{["accepted"]=true};
    }
}
