using System.Globalization;
using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;
using Sli.Agent.Protocol;
using Sli.Agent.Protocol.Compatibility;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Ingress;
using Sli.Server.Auth.Lifecycle.Security;

namespace Sli.Server.Agents.FileAudit;

internal sealed class FileAuditIngestService
{
    public FileAuditIngestService(FileAuditAdEnrichment enrichment) { }

    // The endpoint holds the mTLS identity lock for this transaction.
    public async Task<JsonObject> Ingest(NpgsqlConnection db,NpgsqlTransaction tx,AgentIdentity identity,JsonNode? input,
        CancellationToken ct,Func<IDisposable>? admit=null)
    {
        if(admit is null || input is not JsonObject report || !JsonRead.TryString(report["policy_revision"],out var revision)
            || !await AgentPolicyAssignments.FilePermissionsAvailableAsync(db,tx,ct))
            throw new AgentControlException("module_disabled",503);
        await using var read=new NpgsqlCommand("select file_audit::text,rights_probe::text,coalesce(source_host_id,host_id)::text from public.sli_agents where id=@agent for update",db,tx);
        read.Parameters.AddWithValue("agent",identity.Id);
        JsonObject? state = null;
        Version? agentVersion = null;
        string? source = null;
        await using (var row = await read.ExecuteReaderAsync(ct))
            if (await row.ReadAsync(ct))
            {
                state = JsonNode.Parse(row.GetString(0)) as JsonObject;
                agentVersion = FileAuditResult.ReportedAgentVersion(JsonNode.Parse(row.GetString(1)));
                source = row.GetString(2);
            }
        if (state is null)
            throw new AgentControlException("module_disabled",503);
        bool retired=state["retired_apply"]?["command"]?["policy_revision"]?.ToString()==revision;
        var request=state[retired ? "retired_apply" : "request"];
        if (!retired && state["previous_resource_command"] is JsonObject previous
            && previous["policy_revision"]?.ToString() == revision)
        {
            string commandId = previous["command_id"]!.GetValue<string>();
            if (report["command_id"]?.ToString() != commandId)
                throw new AgentControlException("file_audit_result_invalid");
            request = await ReadRequestAsync(db, tx, identity.Id, commandId, ct);
            retired = true;
        }
        if (!retired && await ReadSupersededPermissionsRequestAsync(db, tx, identity.Id, state, request, report, revision, ct)
            is { } superseded)
        {
            request = superseded;
            retired = true;
        }
        if(request?["config"] is not JsonObject config
            || request?["command"] is not JsonObject command)
            throw new AgentControlException("module_disabled",503);
        bool check = !retired && command["action"]?.ToString() == "check"
            && command["policy_revision"]?.ToString() == revision;
        bool restore=JsonRead.TryString(state["permissions_restore_scope"],out var restoreScope)
            && command["action"]?.ToString()=="restore" && command["policy_revision"]?.ToString()==revision
            && command["collection_scope_ids"] is JsonArray restoreScopes && restoreScopes.Count==1
            && restoreScopes[0]?.ToString()==restoreScope;
        bool resourceRestore = !retired && state["permissions_restore_scopes"] is JsonArray { Count: > 0 } target
            && command["action"]?.ToString() == "restore" && command["policy_revision"]?.ToString() == revision
            && JsonNode.DeepEquals(target, command["collection_scope_ids"]);
        restore |= resourceRestore;
        // A read-only check report proves only the current management command.
        if(!retired && !restore && !check && !await AgentPolicyAssignments.FilePermissionsAllowedAsync(db,tx,identity.Id,revision,false,ct))
            throw new AgentControlException("module_disabled",503);
        using var lease=admit();
        if(!FileAuditResult.Valid(report,config,command)) throw new AgentControlException("file_audit_result_invalid");
        // Let the agent clear its pending report without changing the current command or its evidence.
        if(retired) return new JsonObject { ["status"]="accepted", ["superseded"]=true };
        var observation=(JsonObject)report.DeepClone();
        var receipts = observation["scopes"]!.AsArray().OfType<JsonObject>().ToArray();
        var roots = config["roots"]!.AsArray().OfType<JsonObject>()
            .ToDictionary(root => root["collection_scope_id"]!.GetValue<string>(), root => root["path"]!.GetValue<string>());
        var snapshots = report["snapshots"]!.AsArray().OfType<JsonObject>()
            .ToDictionary(snapshot => snapshot["collection_scope_id"]!.GetValue<string>());
        foreach (var receipt in receipts)
        {
            var scope = receipt["collection_scope_id"]!.GetValue<string>();
            if (receipt["state"]!.GetValue<string>() != "verified" || restore)
                continue;
            var snapshot = snapshots[scope];
            var page = snapshot["page_number"]!.GetValue<int>();
            var root = UnicodeLower.Lower(AgentFileAuditPolicy.NormalizePath(roots[scope]));
            bool rootPresent = snapshot["objects"]!.AsArray().OfType<JsonObject>().Any(item =>
                item["object_type"]?.ToString() == "directory"
                && UnicodeLower.Lower(AgentFileAuditPolicy.NormalizePath(item["path"]!.GetValue<string>())) == root);
            if (page == 0 && rootPresent
                || page > 0 && await HasScanPrefixAsync(db,tx,identity.Id,scope,snapshot,page,ct))
                continue;
            receipt["state"] = "partial";
            receipt["reason_code"] = "coverage_incomplete";
        }
        var observedAt = report["observed_at_utc"]!.GetValue<string>();
        if (check && observation["snapshots"]!.AsArray().Count == 0)
        {
            // The identity row lock serializes reports and the policy reports that
            // carry the version. A replay must preserve the first attempt's time.
            receipts = receipts.Where(receipt => !DuplicateCheckFailure(state, receipt, agentVersion, observedAt)).ToArray();
            if (receipts.Length == 0)
                return new JsonObject { ["status"] = "accepted" };
        }
        string digest=Packets.Digest(observation);
        var storedScopes = new JsonArray();
        foreach (var receipt in receipts)
        {
            var scopeSuffix = observation["scopes"]!.AsArray().Count == 1 ? "" : ":" + receipt["collection_scope_id"]!.GetValue<string>();
            receipt["receipt_id"] = AuthAudit.Uuid5(command["command_id"]!.GetValue<string>() + digest + scopeSuffix).ToString();
            receipt["result_sha256"] = digest;
            storedScopes.Add(receipt.DeepClone());
            if (check && receipt["state"]?.ToString() == "failed" && agentVersion is not null)
                receipt["agent_version"] = agentVersion.ToString();
        }
        observation["scopes"] = storedScopes;
        await using var store=new NpgsqlCommand("select sli_plugin_file_audit.store_audit_result(@agent,@result)",db,tx);
        store.Parameters.AddWithValue("agent",identity.Id);
        store.Parameters.AddWithValue("result",NpgsqlDbType.Jsonb,observation.ToJsonString());
        await store.ExecuteNonQueryAsync(ct);
        foreach (var snapshot in snapshots.Values)
        {
            var copy = snapshot.DeepClone().AsObject();
            copy["agent_id"] = identity.Id.ToString();
            copy["source_instance_id"] = source;
            var grants = FileAuditPermissionRules.BroadWriteGrants(copy, config);
            if (grants.Count == 0) continue;

            await using var publish = new NpgsqlCommand(
                "select sli_plugin_file_audit.publish_rules(@agent, null, @command, @results)", db, tx);
            publish.Parameters.AddWithValue("agent", identity.Id);
            publish.Parameters.AddWithValue("command", command["command_id"]!.GetValue<string>());
            publish.Parameters.AddWithValue("results", NpgsqlDbType.Jsonb, grants.ToJsonString());
            await publish.ExecuteNonQueryAsync(ct);
        }

        if (MergeReceipts(state, command, receipts, observedAt, check))
        {
            if (report["recovered_object_id"] is JsonValue recovered)
                state["last_recovery"] = new JsonObject { ["object_id"]=recovered.DeepClone(), ["observed_at_utc"]=observedAt };
            if (!check)
                state["may_own_audit"] = resourceRestore && state["permissions_retained"] is JsonObject { Count: > 0 }
                    ? JsonValue.Create(true) : report["ownership_remaining"]!.DeepClone();
            if (!check)
                foreach (var receipt in receipts)
                {
                    var scope = receipt["collection_scope_id"]!.GetValue<string>();
                    if (state["scopes"]?[scope] is JsonObject stored)
                        stored["inventory_pending"] = snapshots.TryGetValue(scope, out var snapshot)
                            && snapshot["has_more"]?.GetValue<bool>() == true;
                }
            if (restore && state["state"]?.ToString() == "verified" && state["may_own_audit"]?.GetValue<bool>() == false)
                state.Remove("permissions_restore_origin");
            await using var write=new NpgsqlCommand("update public.sli_agents set file_audit=@state where id=@agent",db,tx);
            write.Parameters.AddWithValue("agent",identity.Id);
            write.Parameters.AddWithValue("state",NpgsqlDbType.Jsonb,state.ToJsonString());
            await write.ExecuteNonQueryAsync(ct);
        }
        return new JsonObject { ["status"]="accepted" };
    }

    private static async Task<bool> HasScanPrefixAsync(NpgsqlConnection db, NpgsqlTransaction tx, Guid agent,
        string scope, JsonObject snapshot, int page, CancellationToken ct)
    {
        if (!await AgentPolicyAssignments.FileActivityAvailableAsync(db,tx,ct)) return false;
        await using var command = new NpgsqlCommand("select public.file_audit_scan_prefix458(@agent,@scope,@scan,@page,@observed)",db,tx);
        command.Parameters.AddWithValue("agent",agent);
        command.Parameters.AddWithValue("scope",scope);
        command.Parameters.AddWithValue("scan",Guid.Parse(snapshot["scan_id"]!.GetValue<string>()));
        command.Parameters.AddWithValue("page",page);
        command.Parameters.AddWithValue("observed",Iso8601.ParseUtc(snapshot["observed_at_utc"]!.GetValue<string>()));
        return await command.ExecuteScalarAsync(ct) is true;
    }

    private static bool DuplicateCheckFailure(JsonObject state, JsonObject receipt, Version? agentVersion, string observedAt)
    {
        if (receipt["state"]?.ToString() != "failed"
            || state["scopes"]?[receipt["collection_scope_id"]!.GetValue<string>()] is not JsonObject previous)
            return false;
        var lastSeen = (previous["observed_at_utc"] ?? state["reported_at"])?.ToString();
        if (lastSeen is not null && Iso8601.ParseUtc(observedAt) <= Iso8601.ParseUtc(lastSeen))
            return true;

        var previousVersion = FileAuditResult.ReportedAgentVersion(previous);
        bool sameAttempt = previousVersion == agentVersion
            || FileAuditResult.NativeUnavailable(previous) && !(previousVersion >= FileAuditResult.MinimumNativeCheckVersion)
                && !(agentVersion >= FileAuditResult.MinimumNativeCheckVersion);
        return sameAttempt && (FileAuditResult.NativeUnavailable(previous) && FileAuditResult.NativeUnavailable(receipt)
            || receipt.All(field => JsonNode.DeepEquals(previous[field.Key], field.Value))
                && JsonNode.DeepEquals(previous["read_error"], receipt["read_error"]));
    }

    private static async Task<JsonObject?> ReadRequestAsync(NpgsqlConnection db, NpgsqlTransaction tx, Guid agent,
        string id, CancellationToken ct)
    {
        await using var read = new NpgsqlCommand("select sli_plugin_file_audit.audit_request(@agent,@command)::text", db, tx);
        read.Parameters.AddWithValue("agent", agent);
        read.Parameters.AddWithValue("command", id);
        return await read.ExecuteScalarAsync(ct) is string value ? JsonNode.Parse(value) as JsonObject : null;
    }

    private static async Task<JsonObject?> ReadSupersededPermissionsRequestAsync(NpgsqlConnection db, NpgsqlTransaction tx,
        Guid agent, JsonObject state, JsonNode? current, JsonObject report, string revision, CancellationToken ct)
    {
        if (current?["command"] is not JsonObject command
            || (current["config"]?["source_kind"]?.ToString() ?? "server") != "server"
            || !long.TryParse(command["policy_revision"]?.ToString(), NumberStyles.None, CultureInfo.InvariantCulture, out var currentRevision)
            || !long.TryParse(revision, NumberStyles.None, CultureInfo.InvariantCulture, out var receivedRevision)
            || receivedRevision <= 0 || receivedRevision >= currentRevision)
            return null;
        if (!JsonRead.TryString(report["command_id"], out var id) || id.Length is < 1 or > 128)
            throw new AgentControlException("file_audit_result_invalid");

        // A lost acknowledgement can outlive the entire assignment, including its root.
        // Validate against this agent's original request, never against the new folder.
        var retained = await ReadRequestAsync(db, tx, agent, id, ct);
        if (retained?["config"] is not JsonObject config || (config["source_kind"]?.ToString() ?? "server") != "server"
            || retained["command"]?["policy_revision"]?.ToString() != revision)
            throw new AgentControlException("file_audit_result_invalid");
        // A rollback can outlive its assignment. Standalone checks are current-revision only.
        bool isRestore = retained["command"]?["action"]?.ToString() == "restore";
        if (state["permissions_restore_origin"] is not JsonObject origin)
            return isRestore ? retained : null;
        if (!long.TryParse(origin["policy_revision"]?.ToString(), NumberStyles.None, CultureInfo.InvariantCulture, out var originalRevision))
            return null;
        if (receivedRevision < originalRevision || isRestore)
            return retained;

        if (command["action"]?.ToString() is not ("check" or "restore")
            || state["may_own_audit"]?.GetValue<bool>() != true
            || !JsonRead.TryString(state["permissions_restore_scope"], out var scope))
            return null;

        // Only the original apply and checks issued under it can precede this restore.
        var allowedScopes = new JsonArray(scope);
        bool originalApply = receivedRevision == originalRevision;
        string action = originalApply ? "apply" : "check";
        if (!JsonNode.DeepEquals(command["collection_scope_ids"], allowedScopes)
            || originalApply && origin["command_id"]?.ToString() != id
            || retained["command"]?["action"]?.ToString() != action
            || !JsonNode.DeepEquals(retained["command"]?["collection_scope_ids"], allowedScopes)
            || !JsonNode.DeepEquals(config["roots"], current["config"]?["roots"]))
            throw new AgentControlException("file_audit_result_invalid");
        return retained;
    }

    private static bool MergeReceipts(JsonObject state, JsonObject command, JsonObject[] receipts, string observedAt, bool check)
    {
        var previousReportAt = state["reported_at"]?.GetValue<string>();
        var observed = Iso8601.ParseUtc(observedAt);
        bool newest = previousReportAt is null || observed > Iso8601.ParseUtc(previousReportAt);
        if (!check && !newest)
            return false;

        var scopes = (JsonObject?)state["scopes"] ?? new JsonObject();
        bool changed = false;
        foreach (var receipt in receipts)
        {
            var scope = receipt["collection_scope_id"]!.GetValue<string>();
            if (!newest && scopes[scope] is JsonObject current)
            {
                var lastSeen = current["observed_at_utc"]?.GetValue<string>() ?? previousReportAt!;
                if (observed <= Iso8601.ParseUtc(lastSeen))
                    continue;
            }
            var next = (JsonObject)receipt.DeepClone();
            next["observed_at_utc"] = observedAt;
            scopes[scope] = next;
            changed = true;
        }
        if (!changed)
            return false;

        if (state["scopes"] is null)
            state["scopes"] = scopes;
        var reportedStates = scopes.Select(scope => scope.Value!["state"]!.GetValue<string>()).ToHashSet();
        state["state"] = command["collection_scope_ids"]!.AsArray().Count != scopes.Count ? "pending"
            : new[] { "failed", "blocked", "partial" }.FirstOrDefault(reportedStates.Contains) ?? "verified";
        if (newest)
            state["reported_at"] = observedAt;
        return true;
    }
}
