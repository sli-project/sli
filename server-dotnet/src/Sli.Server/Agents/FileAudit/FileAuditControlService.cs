using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Protocol;
using Sli.Agent.Core;
using Sli.Server.Access;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Ingress;
using Sli.Server.Auth;

namespace Sli.Server.Agents.FileAudit;

// Source management.py status/enqueue; caller owns the transaction.
internal sealed class FileAuditControlService(IAgentControlAudit audit)
{
    private static string S(JsonNode? n)=>n!.GetValue<string>();
    private static bool Flag(JsonNode? n)=>n is JsonValue v && v.TryGetValue<bool>(out var b) && b;
    private static bool IsBool(JsonNode? n)=>n is JsonValue v && v.TryGetValue<bool>(out _);
    private static AgentControlException Invalid()=>new("file_audit_request_invalid");
    private static string Source(JsonObject a)=>S(a["source_host_id"] ?? a["host_id"]);
    private static async Task<JsonObject> Lock(NpgsqlConnection db,NpgsqlTransaction tx,Guid id,CancellationToken ct)
    {
        await using var q=new NpgsqlCommand("select to_jsonb(a) from sli_agents a where id=@id for update",db,tx); q.Parameters.AddWithValue("id",id);
        if(await q.ExecuteScalarAsync(ct) is not string json) throw new AgentControlException("agent_not_found",404);
        var agent=JsonNode.Parse(json)!.AsObject(); if(S(agent["status"])!="active") throw new AgentControlException("agent_disabled",409); return agent;
    }
    private static long Revision(JsonObject agent,JsonNode? expected)
    {
        long current=agent["policy_revision"]!.GetValue<long>();
        if(!JsonRead.TryInteger(expected,out var value) || value!=current) throw new AgentControlException("agent_policy_revision_conflict",409);
        if(current>=9007199254740991) throw new AgentControlException("agent_policy_revision_exhausted",409); return current+1;
    }
    private static void RequireScopes(CapabilityDecisionSet access,Principal principal,Guid agent,string source,IEnumerable<string> scopes)
    {
        if(scopes.Any(scope=>!FileAuditAccess.Allowed(access,principal.Role,principal.Type,principal.Id,agent.ToString(),source,scope))) throw new AgentControlException("file_audit_request_denied",403);
    }
    public async Task<JsonElement> Status(NpgsqlConnection db,NpgsqlTransaction tx,string id,Principal principal,CapabilityDecisionSet access,CancellationToken ct)
    {
        Guid agentId=AgentControlJson.Id(id); var agent=await Lock(db,tx,agentId,ct); var state=agent["file_audit"] as JsonObject;
        if(state is null || state.Count==0) throw new AgentControlException("file_audit_not_configured",404);
        var request=(state["request"] ?? state["retired_apply"])!;
        var command=request["command"]!.AsObject();
        var scopeIds=command["collection_scope_ids"]!.AsArray().Select(S).ToHashSet(StringComparer.Ordinal);
        RequireScopes(access,principal,agentId,Source(agent),scopeIds);
        var folders=new JsonObject();
        if (request["config"]?["roots"] is JsonArray roots)
            foreach (var root in roots.OfType<JsonObject>())
                if (JsonRead.TryString(root["collection_scope_id"],out var scope) && scopeIds.Contains(scope))
                    folders[scope]=root["path"]?.DeepClone();
        var lastEvent=state["last_event"];
        var scopes = state["scopes"] as JsonObject ?? new JsonObject();
        bool serverCheck = command["action"]?.ToString() == "check" && request["config"]?["source_kind"]?.ToString() != "workstation";
        bool retryPending = serverCheck && FileAuditResult.NativeCheckFailed(state) && FileAuditResult.OfferCheck(agent, state);
        var incompatible = scopes.Select(scope => scope.Value).FirstOrDefault(FileAuditResult.NativeUnavailable);
        var failedVersion = FileAuditResult.ReportedAgentVersion(incompatible)
            ?? FileAuditResult.ReportedAgentVersion(agent["rights_probe"]);
        return AgentControlJson.Element(new JsonObject {
            ["command"]=command.DeepClone(),["state"]=retryPending ? JsonValue.Create("pending") : state["state"]!.DeepClone(),
            ["scopes"]=scopes.DeepClone(),["folders"]=folders,
            ["can_accept_current"]=CanAccept(state),
            ["check_agent_requirement"] = serverCheck && !retryPending && incompatible is not null
                ? FileAuditResult.CheckAgentRequirement(failedVersion) : null,
            ["reported_at"]=state["reported_at"]?.DeepClone(),["may_own_audit"]=state["may_own_audit"]!.DeepClone(),
            ["last_event"]=JsonRead.TryString(lastEvent?["collection_scope_id"],out var eventScope) && scopeIds.Contains(eventScope) ? lastEvent!.DeepClone() : null
        });
    }
    private static bool CanAccept(JsonObject state) =>
        state["request"]?["config"]?["source_kind"]?.ToString() != "workstation"
        && state["request"]?["command"]?["action"]?.ToString() is "apply" or "restore"
        && state["scopes"] is JsonObject scopes && scopes.Any(pair => pair.Value?["state"]?.ToString() == "blocked"
            && pair.Value["reason_code"]?.ToString() is "restore_conflict" or "policy_blocked");

    public async Task<JsonElement> AcceptCurrent(NpgsqlConnection db, NpgsqlTransaction tx, JsonObject body,
        Principal principal, CapabilityDecisionSet access, CancellationToken ct)
    {
        if (!JsonRead.HasExactly(body,"action","agent_id","expected_revision","command_id","confirm")
            || !Flag(body["confirm"]) || !JsonRead.TryString(body["command_id"],out var priorId)) throw Invalid();
        var id = AgentControlJson.Id(JsonSerializer.SerializeToElement(body["agent_id"]));
        var agent = await Lock(db,tx,id,ct);
        var revision = Revision(agent,body["expected_revision"]);
        if (agent["file_audit"] is not JsonObject state || !CanAccept(state)
            || state["request"]?["command"] is not JsonObject prior || S(prior["command_id"]) != priorId)
            throw new AgentControlException("file_audit_resource_conflict",409);

        // Retry only the locked request, including a restore whose assignment is already gone.
        var cmd = prior.DeepClone().AsObject();
        cmd["command_id"] = Guid.NewGuid().ToString("D");
        cmd["policy_revision"] = revision.ToString(System.Globalization.CultureInfo.InvariantCulture);
        var config = state["request"]!["config"]!;
        var retry = new JsonObject { ["agent_id"]=id.ToString(), ["expected_revision"]=revision-1,
            ["command"]=cmd, ["config"]=config.DeepClone() };
        if (S(cmd["action"]) == "apply")
        {
            var active = AgentPolicyAssignments.FindCurrent(agent["assigned_modules"]!.AsArray(),FileAuditPolicy.ModuleId);
            if (!Flag(active?["enabled"]) || !JsonNode.DeepEquals(active?["config"]?["roots"],config["roots"]))
                throw new AgentControlException("file_audit_resource_conflict",409);
            retry["enabled"] = true;
            retry["activate_collection"] = true;
        }
        JsonArray? remaining = null;
        if (S(cmd["action"]) == "restore" && state["permissions_retained"] is JsonObject)
        {
            var roots = config["roots"]!.AsArray();
            RequireScopes(access,principal,id,Source(agent),roots.OfType<JsonObject>().Select(root => S(root["collection_scope_id"])));
            var selected = cmd["collection_scope_ids"]!.AsArray();
            var others = new JsonArray(roots.Where(root => !selected.Any(scope => JsonNode.DeepEquals(scope,root!["collection_scope_id"])))
                .Select(root => root!.DeepClone()).ToArray());
            // The assignment of the other folders must carry the new command's revision.
            if (others.Count > 0) remaining = others;
        }
        var resource = state["permissions_retained"] is JsonObject retained
            ? new ResourceChange(remaining,retained) : null;
        return await Enqueue(db,tx,retry,principal,access,ct,resource,priorId);
    }

    public async Task<JsonElement> Batch(NpgsqlConnection db,NpgsqlTransaction tx,JsonObject body,Principal principal,CapabilityDecisionSet access,CancellationToken ct)
    {
        var keys=body.Select(p=>p.Key).ToHashSet(StringComparer.Ordinal); string[] required=["agents","config","action","enabled"];
        if(required.Any(k=>!keys.Contains(k)) || keys.Except(required.Concat(["activate_collection"])).Any() || body["agents"] is not JsonArray agents || agents.Count is < 1 or > 64
            || body["config"] is not JsonObject input || !JsonRead.TryString(input["source_kind"],out var sourceKind) || sourceKind!="workstation" || !IsBool(body["enabled"])
            || body.ContainsKey("activate_collection") && !IsBool(body["activate_collection"]) || !JsonRead.TryString(body["action"],out var action) || action is not ("check" or "apply" or "restore")
            || Flag(body["activate_collection"]) && (!Flag(body["enabled"]) || action!="apply")) throw Invalid();
        JsonObject config; try { config=AgentFileAuditPolicy.Parse(input).Value; } catch(Exception e) when(e is ArgumentException or InvalidOperationException or Sli.Agent.Core.AgentException or ProtocolException or FormatException or OverflowException) { throw Invalid(); }
        var selected=new SortedDictionary<string,(Guid Id,JsonNode? Expected)>(StringComparer.Ordinal);
        foreach(var item in agents)
        {
            if(item is not JsonObject row || !JsonRead.HasExactly(row,"agent_id","expected_revision")) throw Invalid();
            Guid id=AgentControlJson.Id(JsonSerializer.SerializeToElement(row["agent_id"])); if(!selected.TryAdd(id.ToString(),(id,row["expected_revision"]?.DeepClone()))) throw Invalid();
        }
        var configurations=new Dictionary<string,JsonObject>();
        foreach(var (key,selection) in selected)
        {
            var agent=await Lock(db,tx,selection.Id,ct); Revision(agent,selection.Expected);
            var retained=agent["file_audit"]?["request"]?["config"] as JsonObject;
            if(action=="restore" && retained?["source_kind"]?.GetValue<string>()!="workstation") throw new AgentControlException("file_audit_restore_required",409);
            configurations[key]=action=="restore"?(JsonObject)retained!.DeepClone():(JsonObject)config.DeepClone();
        }
        var output=new JsonArray();
        foreach(var (key,selection) in selected)
        {
            var candidate=configurations[key]; JsonRead.TryInteger(selection.Expected,out var expectedValue); long expected=(long)expectedValue;
            var command=new JsonObject { ["contract_id"]="sli.file-audit.audit-command.v1",["command_id"]=Guid.NewGuid().ToString(),["action"]=action,["policy_revision"]=(expected+1).ToString(System.Globalization.CultureInfo.InvariantCulture),["collection_scope_ids"]=new JsonArray(candidate["roots"]!.AsArray().OfType<JsonObject>().Select(x=>(JsonNode?)JsonValue.Create(S(x["collection_scope_id"]))).ToArray()) };
            var item=new JsonObject { ["agent_id"]=key,["expected_revision"]=expected,["config"]=candidate,["command"]=command,["enabled"]=action=="restore"?false:Flag(body["enabled"]) };
            if(body.ContainsKey("activate_collection")) item["activate_collection"]=Flag(body["activate_collection"]);
            var result=await Enqueue(db,tx,item,principal,access,ct); var row=JsonNode.Parse(result.GetRawText())!.AsObject(); row["agent_id"]=key;output.Add(row);
        }
        return AgentControlJson.Element(new JsonObject { ["items"]=output });
    }
    public async Task<JsonElement> CheckResource(NpgsqlConnection db,NpgsqlTransaction tx,JsonObject body,Principal principal,CapabilityDecisionSet access,CancellationToken ct)
    {
        if (!JsonRead.HasExactly(body,"agent_id","source_instance_id","collection_scope_id","expected_revision")
            || !JsonRead.TryString(body["source_instance_id"],out var source)
            || !JsonRead.TryString(body["collection_scope_id"],out var scope))
            throw Invalid();
        Guid id = AgentControlJson.Id(JsonSerializer.SerializeToElement(body["agent_id"]));
        var agent = await Lock(db,tx,id,ct);
        var currentSource = Source(agent);
        RequireScopes(access,principal,id,currentSource,[scope]);
        long revision = Revision(agent,body["expected_revision"]);
        var state = agent["file_audit"];
        var request = state?["request"];
        // Replacing an apply command would suspend file-event collection.
        var existing = request?["config"] as JsonObject;
        var roots = existing?["roots"] as JsonArray;
        var assigned = AgentPolicyAssignments.FindCurrent(agent["assigned_modules"]!.AsArray(), FileAuditPolicy.ModuleId);
        if (source != currentSource || state?["retired_apply"] is not null || Flag(state?["may_own_audit"])
            || assigned?["enabled"]?.GetValue<bool>() == true
            || state?["state"]?.ToString() == "pending"
            || request is not null && request["command"]?["action"]?.ToString() != "check"
            || existing?["source_kind"]?.ToString() == "workstation")
            throw new AgentControlException("file_audit_check_conflict",409);
        var config = existing?.DeepClone().AsObject() ?? new JsonObject { ["source_kind"] = "server" };
        if (roots is null || !roots.Any(root => root?["collection_scope_id"]?.ToString() == scope))
        {
            var catalog = await ReadResourceCatalog(db, tx, id, source, ct);
            if (!catalog.ContainsKey(scope)) throw new AgentControlException("file_audit_resource_conflict", 409);
            config["roots"] = MergeResourceRoots([], new JsonArray(scope), catalog, []);
        }
        return await Enqueue(db,tx,new JsonObject {
            ["agent_id"] = id.ToString(), ["expected_revision"] = revision - 1, ["config"] = config,
            ["command"] = new JsonObject {
                ["contract_id"] = "sli.file-audit.audit-command.v1", ["command_id"] = Guid.NewGuid().ToString("D"),
                ["action"] = "check", ["policy_revision"] = revision.ToString(System.Globalization.CultureInfo.InvariantCulture),
                ["collection_scope_ids"] = new JsonArray(scope)
            }
        },principal,access,ct);
    }

    private sealed record ResourceChange(JsonArray? Remaining, JsonObject RetainedReceipts);

    public async Task<JsonElement> ChangeResources(NpgsqlConnection db, NpgsqlTransaction tx, JsonObject body,
        Principal principal, CapabilityDecisionSet access, CancellationToken ct)
    {
        if (!JsonRead.HasExactly(body, "agent_id", "source_instance_id", "expected_revision", "action", "collection_scope_ids")
            || !JsonRead.TryString(body["source_instance_id"], out var source)
            || !JsonRead.TryString(body["action"], out var action) || action is not ("apply" or "restore")
            || body["collection_scope_ids"] is not JsonArray { Count: > 0 and <= 100 } selected
            || selected.Any(value => !JsonRead.TryString(value, out var scope) || scope.Length is < 1 or > 256)
            || selected.Select(S).Distinct(StringComparer.Ordinal).Count() != selected.Count)
            throw Invalid();
        Guid agentId = AgentControlJson.Id(JsonSerializer.SerializeToElement(body["agent_id"]));
        RequireScopes(access, principal, agentId, source, selected.Select(S));
        var agent = await Lock(db, tx, agentId, ct);
        long revision = Revision(agent, body["expected_revision"]);
        if (source != Source(agent)) throw new AgentControlException("file_audit_resource_conflict", 409);
        if (!Flag(AgentDcAuditConsent.Effective(agent)["manage_windows_audit"]))
            throw new AgentControlException("file_audit_management_disabled", 409);
        var state = agent["file_audit"];
        var previous = state?["request"];
        var requestConfig = previous?["config"] as JsonObject;
        var assignment = AgentPolicyAssignments.FindCurrent(agent["assigned_modules"]!.AsArray(), FileAuditPolicy.ModuleId);
        var active = assignment?["config"] as JsonObject;
        bool previousRestore = previous?["command"]?["action"]?.ToString() == "restore";
        // A check-in can switch the module off while SLI still owns the audit of its folders.
        if (active is null && Flag(state?["may_own_audit"]) && state?["retired_apply"] is null && (action == "restore" || previousRestore)
            && agent["assigned_modules"]!.AsArray().OfType<JsonObject>()
                .Where(module => module["module_id"]?.ToString() == FileAuditPolicy.ModuleId).ToArray() is [var off]
            && off["enabled"]?.ToJsonString() == "false" && off["config"] is JsonObject switchedOff
            && (switchedOff["source_kind"]?.ToString() ?? "server") == "server")
            active = switchedOff;
        if (requestConfig?["source_kind"]?.ToString() == "workstation" || active?["source_kind"]?.ToString() == "workstation"
            || state?["retired_apply"] is not null
            || Flag(state?["may_own_audit"]) && active is null && previous?["command"]?["action"]?.ToString() != "restore"
            || previous?["command"]?["action"]?.ToString() == "restore" && state?["state"]?.ToString() != "verified"
                && action != "restore")
            throw new AgentControlException("file_audit_restore_required", 409);
        var config = (active ?? requestConfig)?.DeepClone().AsObject() ?? new JsonObject { ["source_kind"] = "server" };
        var priorRoots = active?["roots"] as JsonArray ?? [];
        // An existing restore can be retried, including after the assignment has been removed.
        if (action == "restore" && previous?["command"]?["action"]?.ToString() == "restore"
            && state?["state"]?.ToString() != "verified" && requestConfig is not null)
        {
            if (!previous["command"]!["collection_scope_ids"]!.AsArray().Select(S).ToHashSet(StringComparer.Ordinal).SetEquals(selected.Select(S)))
                throw new AgentControlException("file_audit_resource_conflict", 409);
            config = requestConfig.DeepClone().AsObject();
            priorRoots = config["roots"]!.AsArray();
        }
        RequireScopes(access, principal, agentId, source, priorRoots.OfType<JsonObject>().Select(root => S(root["collection_scope_id"])));

        var known = (requestConfig?["roots"] as JsonArray ?? []).OfType<JsonObject>().Concat(priorRoots.OfType<JsonObject>());
        JsonArray roots;
        // A deleted or removed share must still be turned off, so only turning on asks the catalog.
        if (action == "restore") roots = priorRoots.DeepClone().AsArray();
        else
        {
            var available = await ReadResourceCatalog(db, tx, agentId, source, ct);
            foreach (var root in known)
            {
                string key = FileAuditCatalog.ScopeId(source, S(root["share_name"]), S(root["path"]));
                if (available.TryGetValue(key, out var value)) available[S(root["collection_scope_id"])] = value;
            }
            if (selected.Any(value => !available.ContainsKey(S(value))))
                throw new AgentControlException("file_audit_resource_conflict", 409);
            roots = MergeResourceRoots(priorRoots, selected, available, known);
        }
        var remaining = action == "restore" ? new JsonArray(roots.Where(root => !selected.Any(id =>
            JsonNode.DeepEquals(id, root!["collection_scope_id"]))).Select(root => root!.DeepClone()).ToArray()) : null;
        if (remaining is not null && roots.Count - remaining.Count != selected.Count)
            throw new AgentControlException("file_audit_resource_conflict", 409);
        var retained = new JsonObject();
        foreach (var root in (remaining ?? priorRoots).OfType<JsonObject>())
        {
            string scope = S(root["collection_scope_id"]);
            var receipt = state?["scopes"]?[scope] ?? state?["permissions_retained"]?[scope];
            string? status = receipt?["state"]?.ToString();
            if (status == "verified" && state?["request"]?["command"]?["action"]?.ToString() != "check")
                retained[scope] = new JsonObject { ["state"] = "verified",
                    ["observed_at_utc"] = (receipt!["observed_at_utc"] ?? state?["reported_at"])?.DeepClone() };
            else if (remaining is not null)
            {
                // A folder that is not verified must not hold the others. It stays listed as it is,
                // so ownership is not forgotten; a check's "verified" does not prove it is applied.
                var held = new JsonObject { ["state"] = status is null or "verified" ? "pending" : status };
                if (status is not (null or "verified"))
                {
                    if (receipt!["reason_code"] is JsonNode reason) held["reason_code"] = reason.DeepClone();
                    if ((receipt["observed_at_utc"] ?? state?["reported_at"]) is JsonNode observed)
                        held["observed_at_utc"] = observed.DeepClone();
                }
                retained[scope] = held;
            }
        }
        config["roots"] = roots;
        var commandScopes = new JsonArray(roots.Select(root => root!["collection_scope_id"]!)
            .Where(scope => action == "apply" || selected.Any(id => JsonNode.DeepEquals(id, scope)))
            .Select(scope => scope.DeepClone()).ToArray());
        var request = new JsonObject {
            ["agent_id"] = agentId.ToString("D"), ["expected_revision"] = revision - 1, ["config"] = config,
            ["command"] = new JsonObject {
                ["contract_id"] = "sli.file-audit.audit-command.v1", ["command_id"] = Guid.NewGuid().ToString("D"),
                ["action"] = action, ["policy_revision"] = revision.ToString(System.Globalization.CultureInfo.InvariantCulture),
                ["collection_scope_ids"] = commandScopes,
            },
        };
        if (action == "apply") { request["enabled"] = true; request["activate_collection"] = true; }
        return await Enqueue(db, tx, request, principal, access, ct, new ResourceChange(remaining, retained));
    }

    private static async Task<Dictionary<string, JsonObject>> ReadResourceCatalog(NpgsqlConnection db,
        NpgsqlTransaction tx, Guid agentId, string source, CancellationToken ct)
    {
        await using var catalog = new NpgsqlCommand("""
            select cached_shares::text from public.sli_file_audit_smb_catalog
            where agent_id=@agent and source_id=@source and supported_until>clock_timestamp() and cached_at is not null
            """, db, tx);
        catalog.Parameters.AddWithValue("agent", agentId);
        catalog.Parameters.AddWithValue("source", source);
        if (await catalog.ExecuteScalarAsync(ct) is not string shares)
            throw new AgentControlException("file_audit_resource_conflict", 409);
        return JsonNode.Parse(shares)!.AsArray().OfType<JsonObject>()
            .Where(row => !FileAuditCatalog.IsAdministrativeShare(S(row["Name"]), S(row["Path"])))
            .ToDictionary(row => FileAuditCatalog.ScopeId(source, S(row["Name"]), S(row["Path"])), StringComparer.Ordinal);
    }

    internal static JsonArray MergeResourceRoots(JsonArray prior, JsonArray selected,
        IReadOnlyDictionary<string, JsonObject> catalog, IEnumerable<JsonObject> known)
    {
        var roots = prior.DeepClone().AsArray();
        foreach (string scope in selected.Select(S))
        {
            if (roots.Any(root => S(root!["collection_scope_id"]) == scope)) continue;
            var share = catalog[scope];
            string path = S(share["Path"]);
            if (roots.Any(root => FileAuditPolicy.InRoot(path, S(root!["path"])) || FileAuditPolicy.InRoot(S(root!["path"]), path)))
                throw new AgentControlException("file_audit_resource_overlap", 409);
            var previous = known.FirstOrDefault(root => S(root["collection_scope_id"]) == scope);
            roots.Add(previous?.DeepClone() ?? new JsonObject
            {
                ["collection_scope_id"] = scope, ["share_name"] = S(share["Name"]), ["path"] = path, ["important"] = false,
                ["sacl"] = new JsonObject { ["trustee_sids"] = new JsonArray("S-1-5-11"), ["inherit_files"] = true, ["inherit_directories"] = true },
            });
        }
        return roots;
    }

    public Task<JsonElement> Enqueue(NpgsqlConnection db,NpgsqlTransaction tx,JsonObject body,Principal principal,
        CapabilityDecisionSet access,CancellationToken ct) => Enqueue(db,tx,body,principal,access,ct,null);

    private async Task<JsonElement> Enqueue(NpgsqlConnection db,NpgsqlTransaction tx,JsonObject body,Principal principal,
        CapabilityDecisionSet access,CancellationToken ct, ResourceChange? resource, string? acceptAfter = null)
    {
        if(JsonRead.HasExactly(body,"agent_id","expected_revision","enabled") && IsBool(body["enabled"]) && !Flag(body["enabled"]))
            return await DisablePermissions(db,tx,body,principal,access,ct);
        var keys=body.Select(p=>p.Key).ToHashSet(StringComparer.Ordinal); string[] required=["agent_id","expected_revision","config","command"];
        if(required.Any(k=>!keys.Contains(k)) || keys.Except(required.Concat(["enabled","activate_collection","remove_assignment"])).Any() || body["config"] is not JsonObject input || body["command"] is not JsonObject cmd
            || body.ContainsKey("activate_collection") && !IsBool(body["activate_collection"]) || body.ContainsKey("enabled") && !IsBool(body["enabled"])
            || body.ContainsKey("remove_assignment") && (!Flag(body["remove_assignment"]) || body.ContainsKey("enabled")
                || body.ContainsKey("activate_collection") || cmd["action"]?.ToString()!="restore")) throw Invalid();
        bool activate=Flag(body["activate_collection"]),enabled=Flag(body["enabled"]),removeAssignment=Flag(body["remove_assignment"]);
        if(activate && (!enabled || !JsonRead.TryString(cmd["action"],out var requestedAction) || requestedAction!="apply") || body.ContainsKey("enabled") && !activate && (!JsonRead.TryString(input["source_kind"],out var requestedKind) || requestedKind!="workstation")) throw Invalid();
        Guid id=AgentControlJson.Id(JsonSerializer.SerializeToElement(body["agent_id"])); var agent=await Lock(db,tx,id,ct); long revision=Revision(agent,body["expected_revision"]);
        JsonObject config; JsonArray modules; JsonObject request; string? permissionsScope=null;
        try
        {
            var candidate=(JsonObject)input.DeepClone(); candidate["policy_revision"]=revision.ToString(System.Globalization.CultureInfo.InvariantCulture);
            config=AgentFileAuditPolicy.Parse(candidate).Value;
            if(!FileAuditCommand.Valid(cmd,config)) throw new ArgumentException();
            modules=(JsonArray)agent["assigned_modules"]!.DeepClone(); string kind=config["source_kind"]?.GetValue<string>() ?? "server";
            if(kind=="workstation" && S(cmd["action"])!="restore" && !modules.OfType<JsonObject>().Any(x=>x["module_id"]?.GetValue<string>()=="sli.workstations" && Flag(x["enabled"]))) throw new ArgumentException();
            if(activate || removeAssignment || resource?.Remaining is not null || kind=="workstation" && body.ContainsKey("enabled"))
            {
                if (removeAssignment)
                {
                    var stored = agent["file_audit"];
                    var applied = stored?["request"] ?? stored?["retired_apply"];
                    // A check-in can disable event intake before the owned SACL is restored.
                    var matches = modules.OfType<JsonObject>().Where(module => module["module_id"]?.ToString()=="sli.file-audit").ToArray();
                    var scope = stored?["permissions_scope"] ?? stored?["permissions_restore_scope"];
                    if (kind!="server" || applied?["config"] is not JsonObject appliedConfig || !JsonRead.TryString(scope,out var scopeId)
                        || !JsonNode.DeepEquals(cmd["collection_scope_ids"],new JsonArray(scopeId))
                        || !JsonNode.DeepEquals(config["roots"],appliedConfig["roots"])
                        || matches.Length!=1 || !JsonNode.DeepEquals(config["roots"],matches[0]["config"]?["roots"]))
                        throw new AgentControlException("file_audit_restore_required",409);
                    config=appliedConfig.DeepClone().AsObject();
                    config["policy_revision"]=cmd["policy_revision"]!.DeepClone();
                }
                var replaced=new JsonArray(); foreach(var item in modules) if(!(item is JsonValue v && v.TryGetValue<string>(out var s) && s=="sli.file-audit") && !(item is JsonObject o && o["module_id"]?.GetValue<string>()=="sli.file-audit")) replaced.Add(item?.DeepClone());
                if (resource?.Remaining is JsonArray { Count: > 0 } remaining)
                {
                    var retained = config.DeepClone().AsObject();
                    retained["roots"] = remaining.DeepClone();
                    replaced.Add(new JsonObject { ["module_id"]=FileAuditPolicy.ModuleId,["enabled"]=true,["config"]=retained });
                }
                else if (!removeAssignment && resource?.Remaining is null)
                    replaced.Add(new JsonObject { ["module_id"]="sli.file-audit",["enabled"]=enabled,["config"]=config.DeepClone() });
                modules=replaced;
                if(modules.Count>64) throw new ArgumentException();
                try { AgentModuleAssignmentRules.ValidateChannelOwnership(modules); } catch(AgentControlException) { throw new ArgumentException(); }
            }
            if(activate && kind=="server" && await AgentPolicyAssignments.FilePermissionsAvailableAsync(db,tx,ct))
            {
                var roots=config["roots"]!.AsArray();
                if (resource is null)
                {
                    if(roots.Count!=1 || cmd["collection_scope_ids"] is not JsonArray activeScopes || activeScopes.Count!=1
                        || S(activeScopes[0])!=S(roots[0]!["collection_scope_id"])) throw new ArgumentException();
                    permissionsScope=S(activeScopes[0]);
                }
            }
            request=new JsonObject { ["config"]=config.DeepClone(),["command"]=cmd.DeepClone() };
            if (acceptAfter is not null) request["accept_after"]=acceptAfter;
            if(CanonicalJson.Length(request)>48*1024) throw new ArgumentException();
            var proposed=(JsonObject)agent.DeepClone(); proposed["file_audit"]=new JsonObject { ["request"]=request.DeepClone() };
            if(CanonicalJson.Length(AgentModuleAssignmentService.CheckIn(proposed,modules,revision))>60*1024-1024) throw new ArgumentException();
            var scopes=activate ? config["roots"]!.AsArray().OfType<JsonObject>().Select(x=>S(x["collection_scope_id"])) : cmd["collection_scope_ids"]!.AsArray().Select(S);
            RequireScopes(access,principal,id,Source(agent),scopes);
        }
        catch(Exception ex) when(ex is ArgumentException or InvalidOperationException or FormatException or Sli.Agent.Core.AgentException or ProtocolException or OverflowException)
        { throw new AgentControlException("file_audit_request_denied",403); }
        string action=S(cmd["action"]); if(action!="check" && !Flag(AgentDcAuditConsent.Effective(agent)["manage_windows_audit"])) throw new AgentControlException("file_audit_management_disabled",409);
        var prior=agent["file_audit"] as JsonObject ?? new JsonObject(); bool owned=Flag(prior["may_own_audit"]);
        var priorRequest=prior["request"] ?? prior["retired_apply"];
        if(owned && resource is null && (!JsonNode.DeepEquals(config["roots"],priorRequest?["config"]?["roots"])
            || prior["retired_apply"] is not null && action!="restore"))
            throw new AgentControlException("file_audit_restore_required",409);
        await using(var insert=new NpgsqlCommand("select sli_plugin_file_audit.enqueue_audit(@agent,@source,@config::jsonb,@command::jsonb,@kind,@actor)",db,tx))
        { insert.Parameters.AddWithValue("agent",id);insert.Parameters.AddWithValue("source",Source(agent));insert.Parameters.AddWithValue("config",config.ToJsonString());insert.Parameters.AddWithValue("command",cmd.ToJsonString());insert.Parameters.AddWithValue("kind",principal.Type);insert.Parameters.AddWithValue("actor",principal.Id);await insert.ExecuteNonQueryAsync(ct); }
        var state=new JsonObject { ["request"]=request,["state"]="pending",["scopes"]=new JsonObject(),["may_own_audit"]=owned || removeAssignment || action=="apply" };
        if (prior["last_recovery"] is JsonObject recovery) state["last_recovery"]=recovery.DeepClone();
        if (acceptAfter is not null) state["previous_resource_command"]=CommandReference(priorRequest!["command"]!.AsObject());
        if (prior["last_event"] is JsonObject lastEvent && JsonNode.DeepEquals(config["roots"],priorRequest?["config"]?["roots"]))
            state["last_event"]=lastEvent.DeepClone();
        // Applying folders again while collection runs does not restart the time the rules have been blocked.
        if (action=="apply" && prior["request"]?["command"]?["action"]?.ToString()=="apply"
            && prior["rules_blocked_since"] is JsonNode blockedSince)
            state["rules_blocked_since"]=blockedSince.DeepClone();
        if (permissionsScope is not null)
        {
            state["permissions_scope"] = permissionsScope;
            state["permissions_restore_origin"] = CommandReference(cmd);
        }
        if (resource is not null)
        {
            string key = action == "apply" ? "permissions_scopes" : "permissions_restore_scopes";
            state[key] = cmd["collection_scope_ids"]!.DeepClone();
            state["permissions_retained"] = resource.RetainedReceipts.DeepClone();
            if (priorRequest?["command"] is JsonObject previous && previous["action"]?.ToString() is "apply" or "restore")
                state["previous_resource_command"] = CommandReference(previous);
        }
        if (action is "check" or "restore" && (owned || removeAssignment)
            && JsonRead.TryString(prior["permissions_scope"] ?? prior["permissions_restore_scope"],out var previousScope)
            && cmd["collection_scope_ids"] is JsonArray restoreScopes && restoreScopes.Count==1 && S(restoreScopes[0])==previousScope)
        {
            state["permissions_restore_scope"] = previousScope;
            var origin = prior["permissions_restore_origin"]?.DeepClone();
            if (origin is null && prior["permissions_scope"] is not null
                && priorRequest?["command"] is JsonObject priorApply && priorApply["action"]?.ToString() == "apply")
                origin = CommandReference(priorApply);
            if (origin is not null)
                state["permissions_restore_origin"] = origin;
        }
        if(action=="restore" && prior["retired_apply"] is JsonObject retired)
            state["retired_apply"]=retired.DeepClone();
        var oldModules=AgentControlJson.Element(agent["assigned_modules"]!); var control=AgentControlJson.Element(agent["collection_policy"]!);
        await AgentPolicyStore.SnapshotAsync(db,tx,id,revision-1,oldModules,control,ct);await AgentPolicyStore.SnapshotAsync(db,tx,id,revision,AgentControlJson.Element(modules),control,ct);
        await using(var update=new NpgsqlCommand("update sli_agents set file_audit=@state::jsonb,policy_revision=@revision,assigned_modules=@modules::jsonb where id=@id",db,tx))
        { update.Parameters.AddWithValue("state",state.ToJsonString());update.Parameters.AddWithValue("revision",revision);update.Parameters.AddWithValue("modules",modules.ToJsonString());update.Parameters.AddWithValue("id",id);await update.ExecuteNonQueryAsync(ct); }
        var details=new JsonObject { ["command_id"]=S(cmd["command_id"]),["command_action"]=action,["policy_sha256"]=Packets.Digest(config),["revision"]=revision }; if(activate) details["activate_collection"]=true;
        if(removeAssignment) details["remove_assignment"]=true;
        if (acceptAfter is not null)
        {
            details["accept_current"]=true;
            details["previous_command_id"]=acceptAfter;
        }
        await audit.AppendAsync(db,tx,"file_audit_command",$"{principal.Type}:{principal.Id}",id.ToString(),details,ct);
        return JsonSerializer.SerializeToElement(new { policy_revision=revision,command_id=S(cmd["command_id"]),state="pending" });
    }

    private static JsonObject CommandReference(JsonObject command) => new()
    {
        ["command_id"] = command["command_id"]!.DeepClone(),
        ["policy_revision"] = command["policy_revision"]!.DeepClone()
    };

    private async Task<JsonElement> DisablePermissions(NpgsqlConnection db,NpgsqlTransaction tx,JsonObject body,
        Principal principal,CapabilityDecisionSet access,CancellationToken ct)
    {
        Guid id=AgentControlJson.Id(JsonSerializer.SerializeToElement(body["agent_id"]));
        var agent=await Lock(db,tx,id,ct);
        long revision=Revision(agent,body["expected_revision"]);
        var state=agent["file_audit"]?.DeepClone().AsObject();
        if(state is null || !JsonRead.TryString(state["permissions_scope"],out var scope))
            throw new AgentControlException("file_audit_not_configured",404);
        RequireScopes(access,principal,id,Source(agent),[scope]);
        var modules=agent["assigned_modules"]!.DeepClone().AsArray();
        var assignment=AgentPolicyAssignments.FindCurrent(modules,"sli.file-audit")
            ?? throw new AgentControlException("file_audit_not_configured",404);
        assignment["enabled"]=false;
        assignment["config"]!["policy_revision"]=revision.ToString(System.Globalization.CultureInfo.InvariantCulture);
        state["state"]="disabled";
        if(state["request"]?["command"]?["action"]?.ToString()=="apply")
        {
            state["retired_apply"]=state["request"]!.DeepClone();
            state.Remove("request");
        }
        var control=AgentControlJson.Element(agent["collection_policy"]!);
        await AgentPolicyStore.SnapshotAsync(db,tx,id,revision-1,AgentControlJson.Element(agent["assigned_modules"]!),control,ct);
        await AgentPolicyStore.SnapshotAsync(db,tx,id,revision,AgentControlJson.Element(modules),control,ct);
        // Inbox cleanup is owned by the poller, which locks inbox rows before the agent.
        await using var update=new NpgsqlCommand("""
            update public.sli_agents set file_audit=@state::jsonb,policy_revision=@revision,assigned_modules=@modules::jsonb where id=@id
            """,db,tx);
        update.Parameters.AddWithValue("id",id);update.Parameters.AddWithValue("state",state.ToJsonString());
        update.Parameters.AddWithValue("revision",revision);update.Parameters.AddWithValue("modules",modules.ToJsonString());
        await update.ExecuteNonQueryAsync(ct);
        await audit.AppendAsync(db,tx,"file_audit_command",$"{principal.Type}:{principal.Id}",id.ToString(),
            new { revision, command_action="disable" },ct);
        return JsonSerializer.SerializeToElement(new { policy_revision=revision,state="disabled" });
    }
}





