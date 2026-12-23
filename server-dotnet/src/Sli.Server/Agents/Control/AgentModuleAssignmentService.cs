using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Access.Administration;
using Sli.Server.Agents.Ingress;
using Sli.Server.Agents.Registry;
using PythonJsonCompatibility = Sli.Server.Compatibility.PythonJson;

namespace Sli.Server.Agents.Control;

// Source policies.assign_module; transaction is owned by caller.
internal sealed class AgentModuleAssignmentService(IAgentControlAudit audit)
{
    internal async Task<JsonElement> UpdateCollectionAsync(NpgsqlConnection db, NpgsqlTransaction tx, IAgentPolicyService policy,
        JsonElement body, string actor, CancellationToken ct)
    {
        var settings = body.GetProperty("collection_editor");
        if (!body.EnumerateObject().Select(field => field.Name).ToHashSet().SetEquals(["agent_id", "expected_revision", "collection_editor"])
            || body.GetProperty("expected_revision").ValueKind != JsonValueKind.Number
            || !body.GetProperty("expected_revision").TryGetInt64(out long revision) || revision < 1
            || settings.ValueKind != JsonValueKind.Object
            || settings.EnumerateObject().Any(field => field.Name is not ("limits" or "modules" or "password_detection_domain")))
            throw new AgentControlException("invalid_agent_collection_policy");
        var id = AgentControlJson.Id(body.GetProperty("agent_id"));
        var limits = AgentControlJson.Get(settings, "limits");
        var modules = AgentControlJson.Get(settings, "modules");
        var domain = AgentControlJson.Get(settings, "password_detection_domain");
        if (limits.ValueKind != JsonValueKind.Undefined && (limits.ValueKind != JsonValueKind.Object
            || limits.EnumerateObject().Any(field => field.Name is not ("interval_seconds" or "batch_size" or "rate_limit_per_minute" or "spool_max_bytes"))))
            throw new AgentControlException("invalid_agent_collection_policy");
        if (modules.ValueKind != JsonValueKind.Undefined && (modules.ValueKind != JsonValueKind.Array || modules.GetArrayLength() > 5))
            throw new AgentControlException("invalid_agent_collection_policy");
        var moduleIds = new HashSet<string>(StringComparer.Ordinal);
        var assignments = modules.ValueKind == JsonValueKind.Array ? modules.EnumerateArray().ToArray() : [];
        foreach (var assignment in assignments)
        {
            if (assignment.ValueKind != JsonValueKind.Object
                || !assignment.EnumerateObject().Select(field => field.Name).ToHashSet().SetEquals(["module_id", "enabled", "config"])
                || AgentControlJson.String(assignment.GetProperty("module_id")) is not (SnapshotPolicy.Ad or SnapshotPolicy.Gpo or "sli.workstations" or "sli.windows.ad-dc" or "sli.windows.ad-dc-history")
                || !moduleIds.Add(assignment.GetProperty("module_id").GetString()!))
                throw new AgentControlException("invalid_agent_module_assignment");
        }
        if (limits.ValueKind == JsonValueKind.Undefined && assignments.Length == 0 && domain.ValueKind == JsonValueKind.Undefined)
            throw new AgentControlException("invalid_agent_collection_policy");

        if (limits.ValueKind == JsonValueKind.Object)
        {
            var result = await policy.UpdateControlAsync(db, tx, JsonSerializer.SerializeToElement(new
                { agent_id = id, expected_revision = revision, collection_policy = limits }), actor, ct);
            revision = result.GetProperty("policy_revision").GetInt64();
        }
        foreach (var assignment in assignments)
        {
            var result = await AssignAsync(db, tx, JsonSerializer.SerializeToElement(new
            {
                agent_id = id, expected_revision = revision, module_id = assignment.GetProperty("module_id"),
                enabled = assignment.GetProperty("enabled"), config = assignment.GetProperty("config")
            }), actor, ct);
            revision = result.GetProperty("policy_revision").GetInt64();
        }
        if (domain.ValueKind != JsonValueKind.Undefined)
        {
            var result = await PasswordDomainAsync(db, tx, JsonSerializer.SerializeToElement(new
                { agent_id = id, expected_revision = revision, module_id = "sli.windows.ad-dc", password_detection_domain = domain }), actor, ct);
            if (AgentControlJson.String(AgentControlJson.Get(result.GetProperty("password_detection_domain"), "status")) is not ("configured" or "unchanged"))
                throw new AgentControlException("password_detection_domain_unavailable", 503);
            revision = result.GetProperty("policy_revision").GetInt64();
        }
        return JsonSerializer.SerializeToElement(new { agent_id = id, policy_revision = revision });
    }

    internal async Task<JsonElement> AssignAsync(NpgsqlConnection db,NpgsqlTransaction tx,JsonElement body,string actor,CancellationToken ct,
        bool optionalPlan = false, bool dpapiPlan = false, bool hostIntegrityPlan = false, bool firewallPlan = false, bool adwsPlan = false, bool upgradeDefault = false)
    {
        if (body.ValueKind==JsonValueKind.Object && body.TryGetProperty("password_detection_domain",out _)) return await PasswordDomainAsync(db,tx,body,actor,ct);
        if (body.ValueKind!=JsonValueKind.Object || body.EnumerateObject().Any(p=>p.Name is not ("agent_id" or "module_id" or "enabled" or "config" or "expected_revision"))
            || !body.TryGetProperty("module_id",out var moduleValue) || AgentControlJson.String(moduleValue) is not string module || module is not (SnapshotPolicy.Ad or SnapshotPolicy.Gpo or "sli.workstations" or "sli.windows.ad-dc" or "sli.windows.ad-dc-history" or "sli.file-audit" or NpsPolicy.Nps or NpsPolicy.Accounting)
            || !body.TryGetProperty("enabled",out var flag) || flag.ValueKind is not (JsonValueKind.True or JsonValueKind.False)
            || (body.TryGetProperty("config",out var settings) && settings.ValueKind!=JsonValueKind.Object)
            || (module is SnapshotPolicy.Ad or SnapshotPolicy.Gpo && settings.ValueKind!=JsonValueKind.Object))
            throw new AgentControlException("invalid_agent_module_assignment");
        if (module=="sli.file-audit") throw new AgentControlException("module_disabled",503);
        Guid id=AgentControlJson.Id(AgentControlJson.Get(body,"agent_id"));
        bool workstation=module==WorkstationsModule.ModuleId && await WorkstationJournalAdmission.AvailableAsync(db,tx,ct);
        bool installerApprovalAvailable = workstation && await WorkstationJournalAdmission.ExpandedAsync(db, tx, ct);
        bool adminEvents = installerApprovalAvailable && await WorkstationJournalAdmission.AdminAsync(db, tx, ct);
        var workstationEvents = adminEvents ? WorkstationJournalAdmission.EventIds
            : installerApprovalAvailable ? WorkstationJournalAdmission.LegacyEventIds : WorkstationJournalAdmission.PreviousEventIds;
        if (flag.GetBoolean() && !(workstation ? await WorkstationJournalAdmission.PluginEnabledAsync(db,tx,ct)
            : await AgentPolicyAssignments.ModuleEnabledAsync(db,tx,module,ct)))
            throw new AgentControlException("module_disabled",503);
        bool snapshot=module is SnapshotPolicy.Ad or SnapshotPolicy.Gpo;
        JsonObject agent;
        await using (var read=new NpgsqlCommand("select to_jsonb(a) from sli_agents a where id=@id for update",db,tx))
        {
            read.Parameters.AddWithValue("id",id);
            if (await read.ExecuteScalarAsync(ct) is not string raw) throw new AgentControlException("agent_not_found",404);
            agent=JsonNode.Parse(raw)!.AsObject();
        }
        await AgentManagementService.LockImportAsync(db,tx,id,ct);
        if (agent["status"]!.GetValue<string>()!="active") throw new AgentControlException("agent_disabled",409);
        long current=agent["policy_revision"]!.GetValue<long>();
        long expected=current;
        if (body.TryGetProperty("expected_revision",out var e) && (e.ValueKind!=JsonValueKind.Number || !e.TryGetInt64(out expected)))
            throw new AgentControlException("agent_policy_revision_conflict",409);
        long revision=AgentModuleAssignmentRules.NextRevision(current,expected);
        if (flag.GetBoolean()) AgentModuleAssignmentRules.ValidateCapability(agent, module);
        var oldModules=agent["assigned_modules"]!.AsArray(); var modules=new JsonArray();
        foreach (var item in oldModules)
            if (!(item is JsonValue value && value.TryGetValue<string>(out var text) && text==module)
                && !(item is JsonObject obj && obj["module_id"] is JsonValue key && key.TryGetValue<string>(out var name) && name==module)) modules.Add(item?.DeepClone());
        JsonObject config;
        string? plugin=module switch { "sli.file-audit"=>"sli.file-audit", NpsPolicy.Nps or NpsPolicy.Accounting=>"sli.remote-access", "sli.windows.ad-dc" or "sli.windows.ad-dc-history"=>"sli.ad", _=>null };
        using (var guard=plugin is null ? null : AgentAssignmentPluginAdmission.Enter(plugin,Environment.GetEnvironmentVariable("SLI_PLUGIN_RUNTIME_DIR"),Environment.GetEnvironmentVariable("SLI_PLUGIN_LOCK_DIR")))
        try
        {
            var input=ReadConfig(settings,revision);
            bool useWorkstationBaseline = flag.GetBoolean() && oldModules.Count == modules.Count;
            if (module == WorkstationsModule.ModuleId && flag.GetBoolean() && input.Count == 1)
            {
                var previous = oldModules.OfType<JsonObject>()
                    .FirstOrDefault(item => item["module_id"]?.ToString() == module)?["config"] as JsonObject;
                if (previous is not null && previous.Any(entry => entry.Key != "policy_revision"))
                {
                    useWorkstationBaseline = workstation && await HasUnchangedWorkstationEnrollmentAsync(db, tx, id, previous, ct);
                    if (!useWorkstationBaseline)
                    {
                        var nextRevision = input["policy_revision"]!.DeepClone();
                        input = previous.DeepClone().AsObject();
                        input["policy_revision"] = nextRevision;
                    }
                }
                else if (workstation) useWorkstationBaseline = true;
            }
            config=module switch {
                SnapshotPolicy.Ad or SnapshotPolicy.Gpo => SnapshotIngressPolicy.Parse(module,input).Config,
                "sli.workstations" => AgentModuleAssignmentRules.NormalizeWorkstation(input,
                    useCollectionBaseline: useWorkstationBaseline, baselineEvents: workstationEvents),
                "sli.windows.ad-dc" or "sli.windows.ad-dc-history" => AgentModuleAssignmentRules.NormalizeAd(input,module=="sli.windows.ad-dc-history"),
                "sli.file-audit" => AgentFileAuditPolicy.Parse(input).Value,
                NpsPolicy.Nps or NpsPolicy.Accounting => AgentModuleAssignmentRules.NormalizeNps(module,input).Value,
                _ => throw new InvalidOperationException()
            };
        }
        catch (Exception ex) when (ex is AgentException or ProtocolException or InvalidOperationException or ArgumentException or FormatException or OverflowException)
        { throw new AgentControlException("invalid_agent_module_config"); }
        var priorAssignment = AgentPolicyAssignments.FindCurrent(oldModules, module);
        if (module == WorkstationsModule.ModuleId)
        {
            var previous = oldModules.OfType<JsonObject>().FirstOrDefault(item =>
                item["module_id"]?.ToString() == WorkstationsModule.ModuleId)?["config"] as JsonObject;
            bool hadBookmark = WorkstationFirewall.HasOperationalBookmark(previous);
            if (hadBookmark) config[WorkstationFirewall.Extension] = true;
            bool bookmark = WorkstationFirewall.HasOperationalBookmark(config);
            int[] requested = WorkstationFirewall.RequestedIds(config);
            // A retained bookmark may already be in a signed on-disk cursor. Never
            // drop it, even when all operational events have been deselected.
            if (!firewallPlan && bookmark && !hadBookmark
                || !workstation && (requested.Length > 0 || bookmark) && flag.GetBoolean())
                throw new AgentControlException("invalid_agent_module_config");
            if (!firewallPlan && requested.Length > 0)
            {
                var prior = priorAssignment?["enabled"]?.GetValue<bool>() == true && previous is not null
                    ? WorkstationPolicy.Parse(previous) : null;
                var next = WorkstationPolicy.Parse(config);
                if (requested.Except(WorkstationFirewall.RequestedIds(previous)).Any()
                    || flag.GetBoolean() && requested.Any(id => next.FirewallEventEnabled(id) && prior?.FirewallEventEnabled(id) != true))
                    throw new AgentControlException("invalid_agent_module_config");
            }
        }
        // A numeric allow-list in the ordinary editor cannot opt a machine into DPAPI collection.
        if (module is AgentAdDcValidator.Live or AgentAdDcValidator.History && flag.GetBoolean()
            && config["allow_event_ids"] is JsonArray requestedIds
            && requestedIds.Any(id => id is JsonValue v && v.TryGetValue<int>(out var code)
                && (!adwsPlan && code == 5156 || !dpapiPlan && DcDpapiAudit.EventIds.Contains(code) || !hostIntegrityPlan && HostIntegrityAudit.EventIds.Contains(code)
                    || !firewallPlan && DcFirewallAudit.EventIds.Contains(code))
                && (priorAssignment?["enabled"]?.GetValue<bool>() != true
                    || (priorAssignment?["config"]?["allow_event_ids"] as JsonArray)?.Any(previous => JsonNode.DeepEquals(previous, id)) != true)))
            throw new AgentControlException("invalid_agent_module_config");
        var old = priorAssignment?["config"]?["channels"] as JsonObject;
        // A disabled key can still own a durable cursor. Keep it in the signed
        // shape to withhold incompatible assignments from earlier clients.
        if (module == AdDcModule.ModuleId && old is not null && old.Any(p => DcCursor.FixedPositionLog(p.Key)
            && config["channels"]?[p.Key] is null))
            throw new AgentControlException("invalid_agent_module_config");
        // Only a verified audit-plan preview can activate an optional log.
        // The ordinary editor may retain or disable an existing subscription.
        if (module == AdDcModule.ModuleId && flag.GetBoolean() && config["channels"] is JsonObject channels
            && channels.Any(p => DcCursor.Optional(p.Key)))
        {
            if (!AgentDcAuditPlanService.SupportsOptionalLogs(agent))
                throw new AgentControlException("agent_audit_plan_agent_upgrade", 409);
            if (!optionalPlan && (old is null || channels.Any(p => DcCursor.Optional(p.Key) && !old.ContainsKey(p.Key))
                || channels.Any(p => DcCursor.Optional(p.Key) && p.Value?.GetValue<bool>() == true
                    && (priorAssignment?["enabled"]?.GetValue<bool>() != true || old[p.Key]?.GetValue<bool>() != true))))
                throw new AgentControlException("invalid_agent_module_config");
        }
        if (module is AgentAdDcValidator.Live or AgentAdDcValidator.History && flag.GetBoolean()
            && (AgentDcAuditConsent.NeedsUpgrade(config, agent["rights_probe"]?["dc_audit_client_v1"]?.GetValue<bool>() == true,
                AgentDcAuditPlanService.SupportsOptionalLogs(agent), AgentDcAuditPlanService.SupportsNtlm(agent), AgentDcAuditPlanService.SupportsAuthSmb(agent),
                AgentDcFirewallSupport.Supported(agent), agent["rights_probe"]?[DcAuditPlan.PrintCapability]?.GetValue<bool>() == true)
                || config["allow_event_ids"] is JsonArray allowed
                    && AgentDcAuditConsent.UnavailableExplicitIds(agent) is { Length: > 0 } unavailable
                    && allowed.Any(id => id is JsonValue value && value.TryGetValue<int>(out var code) && unavailable.Contains(code)
                        && (priorAssignment?["config"]?["allow_event_ids"] as JsonArray)?.Any(previous => JsonNode.DeepEquals(previous, id)) != true)))
            throw new AgentControlException("agent_audit_plan_agent_upgrade", 409);
        if (workstation && flag.GetBoolean())
        {
            bool integrity = await WorkstationJournalAdmission.IntegrityAsync(db, tx, ct);
            bool sessions = integrity && await WorkstationJournalAdmission.SessionsAsync(db,tx,ct);
            var admitted = sessions ? WorkstationJournalAdmission.SessionEventIds
                : integrity ? WorkstationJournalAdmission.IntegrityEventIds : workstationEvents;
            if (WorkstationFirewall.RequestedIds(config).Length > 0 || WorkstationFirewall.HasOperationalBookmark(config))
            {
                if (!await WorkstationJournalAdmission.FirewallAsync(db, tx, ct)
                    || firewallPlan && !AgentFirewallAuditConsent.Supported(agent))
                    throw new AgentControlException("agent_audit_plan_agent_upgrade", 409);
                admitted = [.. admitted, .. DcFirewallAudit.EventIds];
            }
            bool protection = await WorkstationJournalAdmission.ProtectionAsync(db, tx, ct);
            if (adminEvents) admitted = [.. admitted, .. WorkstationJournalAdmission.AdminEventIds];
            if (protection) admitted = [.. admitted, .. WorkstationPolicy.AdditionalIds];
            bool supportsIntegrity = integrity && AgentDcAuditConsent.SupportsHostIntegrity(agent);
            bool supportsSessions = sessions && WorkstationSessions.Supported(agent);
            // The schema admits retained assignments, but the editor may only
            // advertise additional event IDs the current MSI can receive.
            if (!WorkstationJournalAdmission.SupportsConfig(config, admitted))
                throw new AgentControlException("workstation_journal_profile_unsupported")
                {
                    AllowedEventIds = [.. workstationEvents,
                        .. protection ? WorkstationPolicy.AdditionalIds.Except(workstationEvents) : Array.Empty<int>(),
                        .. supportsIntegrity ? HostIntegrityAudit.EventIds : Array.Empty<int>(),
                        .. supportsSessions ? WorkstationSessions.EventIds : Array.Empty<int>()],
                };
            if (!supportsSessions && config["allow_event_ids"] is JsonArray sessionIds
                && sessionIds.Any(node => node is JsonValue value && value.TryGetValue<int>(out int code)
                    && WorkstationSessions.EventIds.Contains(code)
                    && (priorAssignment?["config"]?["allow_event_ids"] as JsonArray)?.Any(previous => JsonNode.DeepEquals(previous,node)) != true))
                throw new AgentControlException("agent_audit_plan_agent_upgrade",409);
            if (!supportsIntegrity && config["allow_event_ids"] is JsonArray requested
                && requested.Any(node => node is JsonValue value && value.TryGetValue<int>(out int code) && HostIntegrityAudit.EventIds.Contains(code)
                    && (priorAssignment?["config"]?["allow_event_ids"] as JsonArray)?.Any(previous => JsonNode.DeepEquals(previous, node)) != true))
                throw new AgentControlException("agent_audit_plan_agent_upgrade", 409);
        }
        if (workstation && flag.GetBoolean() && !await WorkstationGroupSource.PrepareAsync(db, tx, id, installerApprovalAvailable, ct))
            throw new AgentControlException("agent_source_not_bound", 409);
        if (module == NpsPolicy.Accounting && flag.GetBoolean())
        {
            var policy=NpsPolicy.Parse(module,config);
            if (!await AgentPolicyAssignments.AccountingSourceEnabledAsync(db,tx,policy,policy,ct))
                throw new AgentControlException("agent_source_not_bound",409);
        }
        if (snapshot) await AgentSnapshotAssignment.ValidateAsync(db,tx,id,module,config,flag.GetBoolean(),ct);
        modules.Add(new JsonObject { ["module_id"]=module,["enabled"]=flag.GetBoolean(),["config"]=config.DeepClone() });
        if (modules.Count>64) throw new AgentControlException("agent_module_limit");
        var check=CheckIn(agent,modules,revision);
        if (CanonicalJson.Length(check)>60*1024-1024) throw new AgentControlException("agent_policy_size_limit");
        if (!snapshot) AgentModuleAssignmentRules.ValidateChannelOwnership(modules);
        var control=AgentControlJson.Element(agent["collection_policy"]!);
        await AgentPolicyStore.SnapshotAsync(db,tx,id,current,AgentControlJson.Element(oldModules),control,ct);
        if (workstation && (firewallPlan || upgradeDefault) && AgentWorkstationAuditConsent.IsBound(agent["collection_policy"]!.AsObject(), agent))
        {
            var bound = agent["collection_policy"]!.DeepClone().AsObject();
            if (upgradeDefault)
            {
                if (!WorkstationDefaultAssignment.LegacyDefault(priorAssignment!["config"]!.AsObject())
                    || !JsonNode.DeepEquals(config, AgentModuleAssignmentRules.NormalizeWorkstation(
                        new JsonObject { ["policy_revision"] = config["policy_revision"]!.DeepClone() }, true)))
                    throw new AgentControlException("agent_audit_plan_changed", 409);
                bound[AgentWorkstationAuditConsent.ProfileKey] = AgentWorkstationAuditConsent.ProfileSha256(config);
            }
            else AgentWorkstationAuditConsent.PreserveForFirewall(bound, priorAssignment!["config"]!.AsObject(), config);
            control = AgentControlJson.Element(bound);
            await using var rebind = new NpgsqlCommand("update sli_agents set collection_policy=@control::jsonb where id=@id", db, tx);
            rebind.Parameters.AddWithValue("id", id);
            rebind.Parameters.AddWithValue("control", control.GetRawText());
            await rebind.ExecuteNonQueryAsync(ct);
        }
        await AgentPolicyStore.SnapshotAsync(db,tx,id,revision,AgentControlJson.Element(modules),control,ct);
        if (snapshot) await AgentSnapshotAssignment.PublishAsync(db,tx,id,module,config,flag.GetBoolean(),ct);
        await using (var update=new NpgsqlCommand("update sli_agents set assigned_modules=@modules::jsonb,policy_revision=@revision where id=@id",db,tx))
        { update.Parameters.AddWithValue("modules",modules.ToJsonString());update.Parameters.AddWithValue("revision",revision);update.Parameters.AddWithValue("id",id);await update.ExecuteNonQueryAsync(ct); }
        if(workstation && !await WorkstationJournalAdmission.SetAsync(db,tx,id,flag.GetBoolean(),ct))
            throw new AgentControlException("agent_source_not_bound",409);
        if (module=="sli.windows.ad-dc") await ReconcilePasswordDomainAsync(db,tx,id,ct);
        if (module=="sli.file-audit")
        {
            var match=System.Text.RegularExpressions.Regex.Match(actor,@"\A(session|api_key):([1-9][0-9]{0,18})\z");
            if (!match.Success || !long.TryParse(match.Groups[2].Value,out long actorId)) throw new AgentControlException("file_audit_request_denied",403);
            using var guard=AgentAssignmentPluginAdmission.Enter("sli.file-audit",Environment.GetEnvironmentVariable("SLI_PLUGIN_RUNTIME_DIR"),Environment.GetEnvironmentVariable("SLI_PLUGIN_LOCK_DIR"));
            await using var retain=new NpgsqlCommand("select sli_plugin_file_audit.retain_assignment_policy(@agent,@type,@actor)",db,tx);
            retain.Parameters.AddWithValue("agent",id);retain.Parameters.AddWithValue("type",match.Groups[1].Value);retain.Parameters.AddWithValue("actor",actorId);
            await retain.ExecuteNonQueryAsync(ct);
        }
        string hash=Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(PythonJson(config))));
        var details=new JsonObject { ["module_id"]=module,["enabled"]=flag.GetBoolean(),["policy_sha256"]=hash,["revision"]=revision };
        if(workstation && flag.GetBoolean() && await WorkstationJournalAdmission.ReadAsync(db,tx,id,null,null,ct) is { } scope)
        {
            details["server_id"]=scope.ServerId;
            details["source"]=scope.Computer;
            details["domain_id"]=scope.DomainId;
            details["source_instance_id"]=(agent["source_host_id"] ?? agent["host_id"])?.DeepClone();
        }
        if (!snapshot)
        {
            if (module is "sli.workstations" or NpsPolicy.Nps or NpsPolicy.Accounting) details["families"]=config["families"]!.DeepClone();
            else if (module=="sli.file-audit") details["channels"]=new JsonArray("Security");
            else details["channels"]=config["channels"]!.DeepClone();
            details["changed_fields"]=ChangedFields(settings);
        }
        await audit.AppendAsync(db,tx,"module_assign",actor,id.ToString(),details,ct);
        if (module is SnapshotPolicy.Ad or SnapshotPolicy.Gpo or "sli.workstations" or "sli.windows.ad-dc" or "sli.windows.ad-dc-history")
        {
            var prior = oldModules.OfType<JsonObject>().FirstOrDefault(item => item["module_id"]?.ToString() == module);
            bool wasEnabled = prior?["enabled"]?.GetValue<bool>() ?? oldModules.Any(item =>
                item is JsonValue value && value.TryGetValue<string>(out string? name) && name == module);
            var previousConfig = prior?["config"] as JsonObject;
            var changes = AssignmentAudit.SettingsChanges(previousConfig, config, "channels", "initial_read_hours", "allow_event_ids",
                "families", "rate_limits", "rate_window_seconds", "schedule");
            if (!JsonNode.DeepEquals(previousConfig?["family_filters"], config["family_filters"]))
                changes.Add(new JsonObject { ["setting"] = "family_filters", ["redacted"] = true });
            if (wasEnabled != flag.GetBoolean())
                changes.Add(new JsonObject { ["setting"] = "enabled", ["previous"] = wasEnabled, ["value"] = flag.GetBoolean() });
            await AgentControlAudit.AppendSettingsAsync(audit, tx, actor, id, agent, changes, ct, module);
        }
        return JsonSerializer.SerializeToElement(new { agent_id=id,assigned_modules=modules,policy_revision=revision });
    }
    private static async Task<bool> HasUnchangedWorkstationEnrollmentAsync(NpgsqlConnection db, NpgsqlTransaction tx,
        Guid agent, JsonObject previous, CancellationToken ct)
    {
        var initial = AgentEnrollmentService.DefaultWorkstationConfig();
        // Check-in may advance the revision while keeping the enrollment settings.
        initial["policy_revision"] = previous["policy_revision"]?.DeepClone();
        if (!JsonNode.DeepEquals(previous, initial)) return false;

        await using var command = new NpgsqlCommand("""
            select actor like 'enrollment:%'
            from sli_agent_audit
            where target=@agent and action='module_assign' and details->>'module_id'='sli.workstations'
            order by id desc limit 1
            """, db, tx);
        command.Parameters.AddWithValue("agent", agent.ToString("D"));
        return await command.ExecuteScalarAsync(ct) is true;
    }

    internal static async Task ReconcilePasswordDomainAsync(NpgsqlConnection db,NpgsqlTransaction tx,Guid agent,CancellationToken ct)
    {
        await using var query=new NpgsqlCommand("select public.reconcile_password_detection_domain371(@agent)",db,tx);
        query.Parameters.AddWithValue("agent",agent);
        await query.ExecuteScalarAsync(ct);
    }
    internal static JsonObject ReadConfig(JsonElement settings,long revision)
    {
        var input=settings.ValueKind==JsonValueKind.Object ? PythonJsonCompatibility.FromElement(settings)!.AsObject() : new JsonObject();
        input["policy_revision"]=revision.ToString(System.Globalization.CultureInfo.InvariantCulture);
        return input;
    }
    internal static JsonArray ChangedFields(JsonElement settings) => new(
        (settings.ValueKind==JsonValueKind.Object ? settings.EnumerateObject().Select(x=>x.Name).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal) : Enumerable.Empty<string>())
            .Select(x=>(JsonNode?)JsonValue.Create(x)).ToArray());
    private static async Task<JsonElement> PasswordDomainAsync(NpgsqlConnection db,NpgsqlTransaction tx,JsonElement body,string actor,CancellationToken ct)
    {
        if (!body.EnumerateObject().Select(x=>x.Name).ToHashSet().SetEquals(["agent_id","module_id","expected_revision","password_detection_domain"])
            || AgentControlJson.String(body.GetProperty("module_id"))!="sli.windows.ad-dc"
            || body.GetProperty("expected_revision").ValueKind!=JsonValueKind.Number || !body.GetProperty("expected_revision").TryGetInt64(out long revision)
            || revision<1 || revision>9007199254740991 || body.GetProperty("password_detection_domain") is not { ValueKind:JsonValueKind.Object } metadata
            || !metadata.EnumerateObject().Select(x=>x.Name).ToHashSet().SetEquals(["fqdn","expected_domain_id"])
            || AgentControlJson.String(metadata.GetProperty("fqdn")) is not string name)
            throw new AgentControlException("invalid_password_domain_metadata");
        var expected=metadata.GetProperty("expected_domain_id"); long domainId=0;
        if (expected.ValueKind!=JsonValueKind.Null && (expected.ValueKind!=JsonValueKind.Number || !expected.TryGetInt64(out domainId) || domainId<1))
            throw new AgentControlException("invalid_password_domain_metadata");
        Guid agent=AgentControlJson.Id(body.GetProperty("agent_id"));string fqdn=AgentModuleAssignmentRules.NormalizeDomain(name);
        try
        {
            await using var query=new NpgsqlCommand("select public.provision_password_detection_domain_v2(@agent,@revision,@domain,@fqdn,@actor)::text",db,tx);
            query.Parameters.AddWithValue("agent",agent);query.Parameters.AddWithValue("revision",revision);
            query.Parameters.AddWithValue("domain",NpgsqlTypes.NpgsqlDbType.Bigint,expected.ValueKind==JsonValueKind.Null ? DBNull.Value : domainId);
            query.Parameters.AddWithValue("fqdn",fqdn);query.Parameters.AddWithValue("actor",actor);
            var result=JsonNode.Parse((string)(await query.ExecuteScalarAsync(ct))!)!;
            return JsonSerializer.SerializeToElement(new { agent_id=agent,policy_revision=revision,password_detection_domain=result });
        }
        catch(PostgresException ex) when (ex.SqlState is "40001" or "55000" or "22023")
        { throw ex.SqlState switch { "40001"=>new AgentControlException("password_domain_conflict",409),"55000"=>new AgentControlException("password_domain_immutable",409),_=>new AgentControlException("invalid_password_domain_metadata") }; }
    }
    internal static JsonObject CheckIn(JsonObject agent,JsonArray modules,long revision)
    {
        var effective = AgentDcAuditConsent.Effective(agent);
        AgentWorkstationAuditConsent.Limit(effective, agent, capable: true);
        var control=JsonNode.Parse(AgentPolicyStore.NormalizeCollectionPolicy(AgentControlJson.Element(effective)).GetRawText())!.AsObject();
        AgentFirewallAuditConsent.RemovePrivateKeys(control);
        control.Remove(FirewallAuditPlan.Selection);
        control.Remove(AgentDcAuditPlanService.JournalKey);
        control.Remove(AgentWorkstationAuditConsent.RemovedKey);
        if (!control["manage_windows_audit"]!.GetValue<bool>()) { control.Remove("manage_windows_audit");control.Remove("audit_process_command_line"); }
        var result=new JsonObject { ["agent_id"]=agent["id"]!.DeepClone(),["assigned_modules"]=modules.DeepClone(),["policy_revision"]=revision,
            ["rights_probe_request"]=agent["rights_probe"]?["pending"]?.DeepClone(),["collection_policy"]=control,
            ["eventlog_diagnostics_supported"]=true,["delivery_diagnostics_supported"]=true,
            [AgentPolicy.ModuleReportingSupported]=true };
        if (agent["source_host_id"] is not null) result["runtime_handoff"]=new JsonObject { ["source_host_id"]=agent["source_host_id"]!.DeepClone(),["cursors"]=agent["runtime_resume"]?.DeepClone() ?? new JsonObject() };
        if (agent["file_audit"]?["request"] is JsonNode request) result["file_audit"]=request.DeepClone();
        return result;
    }
    private static string PythonJson(JsonNode node)
    {
        string compact=CanonicalJson.Serialize(node);var result=new StringBuilder();bool quoted=false,escape=false;
        foreach(char c in compact)
        {
            result.Append(c);
            if (quoted) { if (escape) escape=false; else if (c=='\\') escape=true; else if (c=='"') quoted=false; }
            else if (c=='"') quoted=true; else if (c is ':' or ',') result.Append(' ');
        }
        return result.ToString();
    }
}

