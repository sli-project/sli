using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Access;
using Sli.Server.Agents.Ingress;
using Sli.Server.Auth;

namespace Sli.Server.Agents.Control;

internal static class WorkstationSigmaControl
{
    private sealed record Target(Guid Agent, Guid Source, long Revision, long Server, long Domain, string Binding,
        string? Blocker, int Rules);
    private static AgentControlException Conflict() => new("agent_audit_plan_changed", 409);

    private static string GrantDigest(Guid agent, Guid source, long domain, long server, string binding, string challenge) =>
        AgentWorkstationAuditConsent.ProfileSha256(new JsonObject
        {
            ["agent"] = agent.ToString("D"), ["source"] = source.ToString("D"), ["domain"] = domain,
            ["server"] = server, ["profile"] = binding, ["challenge"] = challenge,
        });

    // An already signed packet can be delivered after a withdrawal. Verify
    // the original grant here, then require a *current* grant at import and
    // evaluation. The posted text must never be copied to the audit log.
    internal static async Task<bool> WasGrantedAsync(NpgsqlConnection db, NpgsqlTransaction tx, Envelope envelope,
        WorkstationJournalScope scope, JsonObject extension, JsonArray rows, CancellationToken ct)
    {
        if (!Guid.TryParseExact(envelope.AgentId, "D", out var agent) || !Guid.TryParseExact(envelope.SourceInstanceId, "D", out var source)
            || !Iso8601.TryParseUtc(envelope.ObservedAtUtc, out var observed)) return false;
        await using var check = new NpgsqlCommand("""
            select details->>'from_utc' from public.sli_agent_audit
            where action='policy_update' and target=@agent and details->>'kind'='workstation_sigma_4688'
              and details->'enabled'='true'::jsonb and details->>'grant_digest'=@digest
            order by id desc limit 1
            """, db, tx);
        check.Parameters.AddWithValue("agent", envelope.AgentId);
        check.Parameters.AddWithValue("digest", GrantDigest(agent, source, scope.DomainId, scope.ServerId,
            AgentWorkstationAuditConsent.ProfileSha256(scope.Config), extension["challenge"]!.GetValue<string>()));
        if (!Iso8601.TryParseUtc(await check.ExecuteScalarAsync(ct) as string, out var start)
            || observed < start || observed >= start.AddHours(24)) return false;
        var commands = extension["commands"]!.AsObject();
        return rows.OfType<JsonObject>().Where(r => commands.ContainsKey(r["record_id"]!.ToJsonString()))
            .All(r => Iso8601.TryParseUtc(r["time_created"]?.ToString(), out var at) && at >= start && at <= observed);
    }

    private static async Task<Target?> ResolveAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonObject agent,
        CancellationToken ct, Func<WorkstationJournalScope, bool>? allowed = null)
    {
        if (agent["status"]?.ToString() != "active" || agent["machine_role"]?.ToString() != "workstation"
            || !Guid.TryParse(agent["id"]?.ToString(), out var id)
            || !Guid.TryParse((agent["source_host_id"] ?? agent["host_id"])?.ToString(), out var source)) return null;
        await using var check = new NpgsqlCommand("select to_regprocedure('public.workstation_sigma_rules608()') is not null", db, tx);
        if (await check.ExecuteScalarAsync(ct) is not true) return null;
        var scope = await WorkstationJournalAdmission.ReadAsync(db, tx, id, source.ToString("D"), null, ct);
        if (scope is null || allowed is not null && !allowed(scope)) return null;
        var controls = agent["collection_policy"]!;
        var revision = agent["policy_revision"]!.GetValue<long>();
        var binding = AgentWorkstationAuditConsent.ProfileSha256(scope.Config);
        var profile = WorkstationPolicy.Parse(scope.Config);
        var age = Math.Clamp(3L * (controls["interval_seconds"]?.GetValue<int>() ?? 60), 900, 3600);
        var now = AgentControlJson.Now();
        await using var enabled = new NpgsqlCommand("select public.workstation_sigma_rules608()", db, tx);
        int rules = (int)(await enabled.ExecuteScalarAsync(ct))!;
        bool dc = agent["assigned_modules"]!.AsArray().OfType<JsonObject>().Any(m =>
            m["module_id"]?.ToString() is "sli.windows.ad-dc" or "sli.windows.ad-dc-history" && m["enabled"]?.GetValue<bool>() == true);
        string? blocker = dc || agent["rights_probe"]?["windows_product_type"]?.ToString() != "WinNT" ? "unconfirmed"
            : !WorkstationAuditPlan.Allows(profile, "processes") || profile.Value["allow_event_ids"] is not JsonArray
                || profile.Value["rate_limits"]?["4688"]?.ToString() == "0" ? "excluded"
            : agent["rights_probe"]?[WorkstationSigma.Capability]?.GetValue<bool>() != true ? "upgrade"
            : controls["state"]?.ToString() != "active" ? "paused"
            : agent["applied_policy_revision"]?.GetValue<long>() != revision || agent["applied_collection_state"]?.ToString() != "active" ? "pending"
            : !DateTimeOffset.TryParse(agent["last_seen"]?.ToString(), CultureInfo.InvariantCulture, DateTimeStyles.None, out var seen)
                || !InstallationSetup.SetupCollectionHealth.InContact(now, seen, age) ? "offline"
            : rules == 0 ? "rules" : null;
        return new(id, source, revision, scope.ServerId, scope.DomainId, binding, blocker, rules);
    }

    internal static async Task OfferAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonObject agent, JsonObject result, CancellationToken ct)
    {
        if (await ResolveAsync(db, tx, agent, ct) is not { Blocker: null } target) return;
        await using var query = new NpgsqlCommand("""
            select challenge,changed_at,changed_at+interval '24 hours' from public.sli_workstation_sigma608
            where agent_id=@agent and enabled and binding_sha256=@binding and revision=@revision
              and source_id=@source and server_id=@server and domain_id=@domain
              and changed_at between statement_timestamp()-interval '24 hours' and statement_timestamp()
            """, db, tx);
        query.Parameters.AddWithValue("agent", target.Agent);
        query.Parameters.AddWithValue("binding", target.Binding);
        query.Parameters.AddWithValue("revision", target.Revision);
        query.Parameters.AddWithValue("source", target.Source);
        query.Parameters.AddWithValue("server", target.Server);
        query.Parameters.AddWithValue("domain", target.Domain);
        await using var reader = await query.ExecuteReaderAsync(ct);
        if (await reader.ReadAsync(ct)) result[WorkstationSigma.Key] = new JsonObject
        {
            ["agent_id"] = target.Agent.ToString("D"), ["source_id"] = target.Source.ToString("D"), ["revision"] = target.Revision,
            ["challenge"] = reader.GetGuid(0).ToString("D"), ["from_utc"] = Iso8601.Format(reader.GetDateTime(1)),
            ["until_utc"] = Iso8601.Format(reader.GetDateTime(2)),
        };
    }

    internal static async Task<JsonElement> ExecuteAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonElement body,
        Principal principal, AccessFacts facts, bool apply, IAgentControlAudit audit, CancellationToken ct)
    {
        string[] keys = apply ? ["agent_id", "expected_revision", WorkstationSigma.Key, "plan_sha256"]
            : ["agent_id", "expected_revision", WorkstationSigma.Key];
        if (body.ValueKind != JsonValueKind.Object || body.EnumerateObject().Count() != keys.Length
            || !keys.All(key => body.TryGetProperty(key, out _)) || body.GetProperty("expected_revision").ValueKind != JsonValueKind.Number
            || !body.GetProperty("expected_revision").TryGetInt64(out var revision) || revision < 1
            || body.GetProperty(WorkstationSigma.Key).ValueKind is not (JsonValueKind.True or JsonValueKind.False or JsonValueKind.Null))
            throw new AgentControlException("agent_workstation_sigma_invalid");
        var id = AgentControlJson.Id(body.GetProperty("agent_id"));
        bool? requested = body.GetProperty(WorkstationSigma.Key).ValueKind == JsonValueKind.Null ? null : body.GetProperty(WorkstationSigma.Key).GetBoolean();
        // The worker claims pointers before locking consent rows. Serialize
        // replacement and withdrawal with it before acquiring the agent lock.
        if (apply)
        {
            await using var gate = new NpgsqlCommand("select pg_advisory_xact_lock(hashtext('sli_sigma_live433_worker'))", db, tx);
            await gate.ExecuteNonQueryAsync(ct);
        }
        await using var select = new NpgsqlCommand("select to_jsonb(a)::text from public.sli_agents a where id=@id" +
            (apply ? " for no key update" : ""), db, tx);
        select.Parameters.AddWithValue("id", id);
        var agent = JsonNode.Parse((string?)await select.ExecuteScalarAsync(ct) ?? throw Conflict())!.AsObject();
        var access = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
        var target = await ResolveAsync(db, tx, agent, ct, scope => WorkstationDefenderControl.CanRead(access, principal, scope, "Security"));
        if (target is null)
        {
            if (apply) throw new AgentControlException("agent_workstation_sigma_denied", 403);
            return JsonSerializer.SerializeToElement(new { state = "hidden" });
        }
        if (target.Revision != revision) throw Conflict();
        await using var read = new NpgsqlCommand("""
            select generation,enabled,binding_sha256=@binding and revision=@revision
                and source_id=@source and server_id=@server and domain_id=@domain,changed_at+interval '24 hours',
                jsonb_build_object('observed',observed,'image',image,'unavailable',unavailable,'too_long',too_long,
                                  'evaluated',evaluated,'matches',matches,'last_seen',last_observed)::text
            from public.sli_workstation_sigma608 where agent_id=@agent
            """, db, tx);
        read.Parameters.AddWithValue("agent", id);
        read.Parameters.AddWithValue("binding", target.Binding);
        read.Parameters.AddWithValue("revision", target.Revision);
        read.Parameters.AddWithValue("source", target.Source);
        read.Parameters.AddWithValue("server", target.Server);
        read.Parameters.AddWithValue("domain", target.Domain);
        long generation = 0;
        bool enabled = false, changed = false;
        DateTimeOffset? until = null;
        JsonNode? counters = null;
        await using (var row = await read.ExecuteReaderAsync(ct))
            if (await row.ReadAsync(ct))
            {
                generation = row.GetInt64(0);
                changed = !row.GetBoolean(2);
                enabled = row.GetBoolean(1);
                if (enabled && !changed)
                {
                    until = new DateTimeOffset(row.GetDateTime(3));
                    counters = JsonNode.Parse(row.GetString(4));
                }
            }
        bool expired = until.HasValue && until <= AgentControlJson.Now();
        bool active = enabled && !changed && !expired;
        string state = target.Blocker ?? (expired ? "expired" : changed && enabled ? "changed" : !active ? "off" : "active");
        bool permitted = requested == true ? target.Blocker is null && !active : requested == false && enabled;
        string actor = $"{principal.Type}:{principal.Id}";
        var digest = AgentWorkstationAuditConsent.ProfileSha256(new JsonObject
        {
            ["kind"] = WorkstationSigma.Key, ["actor"] = actor, ["binding"] = target.Binding, ["generation"] = generation,
            ["agent"] = id.ToString("D"), ["source"] = target.Source.ToString("D"), ["revision"] = revision,
            ["server"] = target.Server, ["domain"] = target.Domain,
            ["requested"] = requested, ["enabled"] = enabled, ["state"] = state, ["rules"] = target.Rules,
        });
        if (!apply) return JsonSerializer.SerializeToElement(new
        {
            state, enabled = active, can_apply = permitted, can_enable = !active && target.Blocker is null,
            can_stop = enabled, plan_sha256 = digest, rules = target.Rules, until_utc = until, counters,
        });
        if (!permitted || AgentControlJson.String(body.GetProperty("plan_sha256")) != digest) throw Conflict();
        var challenge = Guid.NewGuid();
        var approved = AgentControlJson.Now();
        await using var update = new NpgsqlCommand("""
            insert into public.sli_workstation_sigma608 as s
              (agent_id,source_id,server_id,domain_id,revision,binding_sha256,enabled,generation,challenge,changed_at)
            values (@agent,@source,@server,@domain,@revision,@binding,@enabled,@generation+1,@challenge,@approved)
            on conflict(agent_id) do update set source_id=excluded.source_id,server_id=excluded.server_id,domain_id=excluded.domain_id,
              revision=excluded.revision,binding_sha256=excluded.binding_sha256,enabled=excluded.enabled,generation=excluded.generation,
              challenge=excluded.challenge,changed_at=excluded.changed_at,observed=0,image=0,unavailable=0,too_long=0,
              evaluated=0,matches=0,last_observed=null where s.generation=@generation
            """, db, tx);
        update.Parameters.AddWithValue("agent", id);
        update.Parameters.AddWithValue("source", target.Source);
        update.Parameters.AddWithValue("server", target.Server);
        update.Parameters.AddWithValue("domain", target.Domain);
        update.Parameters.AddWithValue("revision", revision);
        update.Parameters.AddWithValue("binding", target.Binding);
        update.Parameters.AddWithValue("enabled", requested!.Value);
        update.Parameters.AddWithValue("generation", generation);
        update.Parameters.AddWithValue("challenge", challenge);
        update.Parameters.AddWithValue("approved", approved);
        if (await update.ExecuteNonQueryAsync(ct) != 1) throw Conflict();
        await audit.AppendAsync(db, tx, "policy_update", actor, id.ToString("D"),
            new { revision, kind = "workstation_sigma_4688", enabled = requested, generation = generation + 1,
                from_utc = Iso8601.Format(approved), grant_digest = requested.Value
                    ? GrantDigest(id, target.Source, target.Domain, target.Server, target.Binding, challenge.ToString("D")) : null }, ct);
        return JsonSerializer.SerializeToElement(new { status = "saved", enabled = requested });
    }
}
