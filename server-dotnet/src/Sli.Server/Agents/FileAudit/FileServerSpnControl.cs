using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Access;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Ingress;
using Sli.Server.Auth;

namespace Sli.Server.Agents.FileAudit;

internal static class FileServerSpnControl
{
    private static AgentControlException Conflict() => new("file_audit_resource_conflict", 409);
    private static AgentControlException Invalid() => new("file_audit_result_invalid");

    // An entire-server total must never be granted by a share, a partial event grant or
    // a field grant for a different server. Do not infer AD server IDs from host names.
    internal static bool Allowed(AccessDecision access, Principal principal, Guid agent, Guid source)
    {
        var caps = access.Capabilities;
        if (principal.Id <= 0 || principal.Type is not ("session" or "api_key")) return false;
        if (caps.IsOwner && principal.Type == "session") return true;
        string[] required = ["access.manage", "file-audit.audit.manage", "file-audit.view", "events.view",
            "field.security", "field.technical", "field.identity_basic", "field.privilege"];
        if (principal.Role != "admin" || !required.All(caps.Capabilities.Contains)
            || caps.Policies.Any(p => p.Effect == "deny" && required.Contains(p.CapabilityKey))) return false;
        IReadOnlyList<IReadOnlyList<AccessResource>> target = [[new("plugin")
        {
            PluginId = FileAuditPolicy.ModuleId, DeviceId = agent.ToString("D"), SourceInstanceId = source.ToString("D"),
        }]];
        return ResourceAccessDecisions.ReportAction(access, "file-audit.audit-state", "view", target,
                new HashSet<string> { "security", "technical", "identity_basic", "privilege" }).Allowed
            && ResourceAccessDecisions.ReportAction(access, "events.explorer", "view",
                [[new("channel", Value: "Security")]], new HashSet<string> { "security" }).Allowed;
    }

    internal static bool Server(JsonObject agent) =>
        agent["status"]?.ToString() == "active"
        && !AgentDcRoleConfirmation.Waiting(agent)
        && agent["machine_role"]?.ToString() is "file_server" or "domain_controller"
        && agent["rights_probe"]?["windows_product_type"]?.ToString() is "ServerNT" or "LanmanNT"
        && agent["assigned_modules"] is JsonArray assignments
        && AgentPolicyAssignments.FindCurrent(assignments, FileAuditPolicy.ModuleId)?["config"] is JsonObject config
        && config["source_kind"]?.ToString() is null or "server"
        && AgentDcAuditConsent.Effective(agent)["manage_windows_audit"]?.GetValue<bool>() == true;

    private static async Task<bool> Installed(NpgsqlConnection db, NpgsqlTransaction tx, CancellationToken ct)
    {
        await using var q = new NpgsqlCommand("select to_regclass('public.sli_file_server_spn') is not null", db, tx);
        return await q.ExecuteScalarAsync(ct) is true;
    }

    internal static async Task<bool> HasEnabledAsync(NpgsqlConnection db, NpgsqlTransaction tx, Guid id, CancellationToken ct)
    {
        if (!await Installed(db, tx, ct)) return false;
        await using var read = new NpgsqlCommand("select enabled from public.sli_file_server_spn where agent_id=@id", db, tx);
        read.Parameters.AddWithValue("id", id);
        return await read.ExecuteScalarAsync(ct) is true;
    }

    internal static async Task OfferAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonObject agent, JsonObject result, CancellationToken ct)
    {
        if (agent["collection_policy"]?["state"]?.ToString() is not (null or "active")
            || agent["policy_revision"]?.ToString() != agent["applied_policy_revision"]?.ToString()
            || !await Installed(db,tx,ct)) return;
        var config = AgentPolicyAssignments.FindCurrent(agent["assigned_modules"]!.AsArray(), FileAuditPolicy.ModuleId)!["config"]!;
        await using var q = new NpgsqlCommand("""
            select source_id,challenge,coalesce(record_id,0),changed_at
            from public.sli_file_server_spn where agent_id=@agent and source_id=@source
                and enabled and file_revision::text=@revision
            """, db, tx);
        q.Parameters.AddWithValue("agent", Guid.Parse(agent["id"]!.ToString()));
        q.Parameters.AddWithValue("source", Guid.Parse((agent["source_host_id"] ?? agent["host_id"])!.ToString()));
        q.Parameters.AddWithValue("revision", config["policy_revision"]!.ToString());
        await using var r = await q.ExecuteReaderAsync(ct);
        if (await r.ReadAsync(ct))
            result[FileServerSpn.Request] = new JsonObject
            {
                ["source_id"] = r.GetGuid(0).ToString("D"), ["challenge"] = r.GetGuid(1).ToString("D"),
                ["record_id"] = r.GetInt64(2), ["from_utc"] = Iso8601.Format(r.GetDateTime(3)),
            };
    }

    private static async Task<long> ActiveRevision(NpgsqlConnection db, NpgsqlTransaction tx, Guid agentId, Guid source,
        long revision, bool enabling, CancellationToken ct)
    {
        if (!await Installed(db,tx,ct)) throw Conflict();
        await using var q = new NpgsqlCommand("""
            select to_jsonb(a)::text from public.sli_agents a
            where id=@agent and coalesce(source_host_id,host_id)=@source and status='active' and policy_revision=@revision
            for no key update
            """, db, tx);
        q.Parameters.AddWithValue("agent", agentId);
        q.Parameters.AddWithValue("source", source);
        q.Parameters.AddWithValue("revision", revision);
        if (await q.ExecuteScalarAsync(ct) is not string raw) throw Conflict();
        if (!enabling) return 0;
        var agent = JsonNode.Parse(raw)!.AsObject();
        if (!Server(agent) || agent["rights_probe"]?[FileServerSpn.Capability]?.GetValue<bool>() != true
            || agent["applied_policy_revision"]?.GetValue<long>() != revision
            || agent["collection_policy"]?["state"]?.ToString() is not (null or "active")
            || !DateTimeOffset.TryParse(agent["last_seen"]?.ToString(), CultureInfo.InvariantCulture, DateTimeStyles.None, out var seen)
            || seen < AgentControlJson.Now().AddMinutes(-10)
            || !await AgentPolicyAssignments.FilePermissionsAllowedAsync(db,tx,agentId,null,true,ct)) throw Conflict();
        var config = AgentPolicyAssignments.FindCurrent(agent["assigned_modules"]!.AsArray(), FileAuditPolicy.ModuleId)!["config"]!;
        return long.Parse(config["policy_revision"]!.ToString(), CultureInfo.InvariantCulture);
    }

    internal static async Task<JsonElement> ChangeAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonObject body,
        Principal principal, AccessDecision access, IAgentControlAudit audit, CancellationToken ct)
    {
        if (!JsonRead.HasExactly(body,"action","agent_id","source_instance_id","expected_revision","spn_revision","enabled")
            || body["action"]?.ToString() != "file_server_spn"
            || !Guid.TryParseExact(body["agent_id"]?.ToString(),"D",out var agent)
            || !Guid.TryParseExact(body["source_instance_id"]?.ToString(),"D",out var source)
            || !JsonRead.TryInteger(body["expected_revision"],out var expected) || expected < 1 || expected > long.MaxValue
            || !JsonRead.TryInteger(body["spn_revision"],out var prior) || prior < 0 || prior >= long.MaxValue
            || body["enabled"] is not JsonValue flag || !flag.TryGetValue<bool>(out bool enabled))
            throw new AgentControlException("file_audit_request_invalid");
        if (!Allowed(access,principal,agent,source)) throw new AgentControlException("file_audit_request_denied",403);
        long file = await ActiveRevision(db, tx, agent, source, (long)expected, enabled, ct);
        await using var q = new NpgsqlCommand("""
            insert into public.sli_file_server_spn as s
                (agent_id,source_id,file_revision,revision,enabled,changed_at,challenge)
            select @agent,@source,greatest(@file,1),@prior+1,@enabled,clock_timestamp(),@challenge
            where (@enabled and @prior=0) or exists(select from public.sli_file_server_spn
                where agent_id=@agent and source_id=@source and revision=@prior)
            on conflict(agent_id) do update set
                source_id=@source, file_revision=case when @enabled then @file else s.file_revision end,
                revision=excluded.revision,enabled=@enabled,changed_at=excluded.changed_at,challenge=@challenge,
                record_id=null,received_at=null,policy_state=null,journal_state=null
            where s.source_id=@source and s.revision=@prior or s.source_id<>@source and @enabled and @prior=0
            returning revision
            """, db, tx);
        q.Parameters.AddWithValue("agent",agent);
        q.Parameters.AddWithValue("source",source);
        q.Parameters.AddWithValue("file",file);
        q.Parameters.AddWithValue("prior",(long)prior);
        q.Parameters.AddWithValue("enabled",enabled);
        q.Parameters.AddWithValue("challenge",Guid.NewGuid());
        if (await q.ExecuteScalarAsync(ct) is not long next) throw Conflict();
        await audit.AppendAsync(db,tx,"file_audit_command",$"{principal.Type}:{principal.Id}",agent.ToString(),
            new { command_action = "file_server_spn", enabled, revision = next, file_revision = file },ct);
        return JsonSerializer.SerializeToElement(new { enabled, spn_revision = next });
    }

    internal static async Task ReceiveAsync(NpgsqlConnection db, NpgsqlTransaction tx, Guid agent, JsonObject body,
        ECDsa? key, CancellationToken ct)
    {
        if (!JsonRead.HasExactly(body, FileServerSpn.Report, "signature") || body[FileServerSpn.Report] is not JsonObject s
            || !JsonRead.HasExactly(s,"contract","agent_id","source_id","policy_revision","challenge","after","through","policy_state","journal_state","days")
            || s["contract"]?.ToString() != FileServerSpn.Contract || s["agent_id"]?.ToString() != agent.ToString("D")
            || !Guid.TryParseExact(s["source_id"]?.ToString(),"D",out var source)
            || !Guid.TryParseExact(s["challenge"]?.ToString(),"D",out var challenge)
            || !JsonRead.TryInteger(s["policy_revision"],out var revision) || revision < 1 || revision > long.MaxValue
            || !JsonRead.TryInteger(s["after"],out var after) || after < 0 || after > long.MaxValue
            || !JsonRead.TryInteger(s["through"],out var through) || through < 0 || through > long.MaxValue
            || s["policy_state"]?.ToString() is not ("enabled" or "disabled" or "unknown")
            || !JsonRead.TryString(s["journal_state"],out var journal) || journal is not ("ok" or "partial" or "gap" or "denied" or "unavailable")
            || s["days"] is not JsonObject days || days.Count > FileServerSpn.Days
            || key is null || !JsonRead.TryString(body["signature"],out var signature) || signature.Length > 128) throw Invalid();
        try
        {
            if (!key.VerifyData(CanonicalJson.ToBytes(s), Convert.FromBase64String(signature), HashAlgorithmName.SHA256,
                DSASignatureFormat.Rfc3279DerSequence)) throw Invalid();
        }
        catch (Exception e) when (e is FormatException or CryptographicException or ProtocolException) { throw Invalid(); }
        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        var observed = new Dictionary<DateOnly,int>();
        foreach (var pair in days)
        {
            if (!DateOnly.TryParseExact(pair.Key,"yyyy-MM-dd",CultureInfo.InvariantCulture,DateTimeStyles.None,out var date)
                || date > today || date <= today.AddDays(-FileServerSpn.Days)
                || !JsonRead.TryInteger(pair.Value,out var count) || count < 1 || count > FileServerSpn.Limit) throw Invalid();
            observed.Add(date, (int)count);
        }
        int total = observed.Values.Sum();
        if (total > FileServerSpn.Limit || (journal is "denied" or "unavailable" && through != after)
            || (journal is "gap" or "denied" or "unavailable" ? total != 0 : through - after < total)) throw Invalid();
        long file = await ActiveRevision(db, tx, agent, source, (long)revision, true, ct);

        // The nonce, checkpoint and counts change in one transaction. Lost acknowledgements
        // cannot add the same batch twice. A fresh check-in always resumes from this row.
        await using var advance = new NpgsqlCommand("""
            update public.sli_file_server_spn set record_id=@through,policy_state=@policy,journal_state=@journal,
                received_at=clock_timestamp(),challenge=@next
            where agent_id=@agent and source_id=@source and file_revision=@file and enabled
                and challenge=@challenge and coalesce(record_id,0)=@after
                and (changed_at at time zone 'UTC')::date<=@first
            """,db,tx);
        advance.Parameters.AddWithValue("agent", agent);
        advance.Parameters.AddWithValue("source", source);
        advance.Parameters.AddWithValue("challenge", challenge);
        advance.Parameters.AddWithValue("next", Guid.NewGuid());
        advance.Parameters.AddWithValue("file", file);
        advance.Parameters.AddWithValue("through", (long)through);
        advance.Parameters.AddWithValue("after", (long)after);
        advance.Parameters.AddWithValue("policy", s["policy_state"]!.ToString());
        advance.Parameters.AddWithValue("journal", journal);
        advance.Parameters.AddWithValue("first", observed.Keys.DefaultIfEmpty(today).Min());
        if (await advance.ExecuteNonQueryAsync(ct) != 1) throw Conflict();
        foreach (var (date,count) in observed)
        {
            await using var add = new NpgsqlCommand("""
                insert into public.sli_file_server_spn_daily as d (agent_id,source_id,observed_day,failures)
                values(@agent,@source,@day,@n) on conflict(observed_day,agent_id,source_id)
                do update set failures=d.failures+excluded.failures
                """,db,tx);
            add.Parameters.AddWithValue("agent",agent);
            add.Parameters.AddWithValue("source",source);
            add.Parameters.AddWithValue("day",date);
            add.Parameters.AddWithValue("n",count);
            await add.ExecuteNonQueryAsync(ct);
        }
    }
}
