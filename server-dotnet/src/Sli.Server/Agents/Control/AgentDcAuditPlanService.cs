using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Ingress;

namespace Sli.Server.Agents.Control;

internal sealed class AgentDcAuditPlanService(AgentModuleAssignmentService assignments, IAgentControlAudit audit)
{
    internal const string JournalKey = "dc_audit_collection_journal";
    internal const string AdwsThreshold = "adws_burst_threshold";
    internal const string PreviewPath = "/api/v1/admin/agents/audit-plan";
    internal const string ApplyPath = PreviewPath + "/apply";
    internal static bool IsPlanKey(string key) => key is JournalKey or AdwsThreshold or "dc_audit_groups" or "dc_audit_managed_event_channels" or AgentDcAuditConsent.RegistrationKey || OptionalPlanFlags.Contains(key);
    internal static readonly object Options = DcAuditPlan.Groups.Select(item => new
    {
        group = item.Key, managed_event_channels = DcAuditPlan.IsCollectionOnly(item.Key) ? []
            : item.Value.AuditChannels.Where(DcAuditPlan.CanEnableWindowsChannel).ToArray(),
    }).ToArray();

    internal async Task<JsonElement> ExecuteAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonElement body,
        string actor, bool apply, CancellationToken ct)
    {
        var keys = new HashSet<string> { "agent_id", "expected_revision", "groups", "windows" };
        if (apply) keys.Add("plan_sha256");
        bool explicitPlan = body.ValueKind == JsonValueKind.Object && body.TryGetProperty("remove_groups", out _);
        if (explicitPlan) keys.Add("remove_groups");
        if (body.ValueKind != JsonValueKind.Object || body.EnumerateObject().Count() != keys.Count
            || !keys.SetEquals(body.EnumerateObject().Select(item => item.Name))
            || body.GetProperty("expected_revision").ValueKind != JsonValueKind.Number
            || !body.GetProperty("expected_revision").TryGetInt64(out long expected) || expected < 1)
            throw Invalid();
        var id = AgentControlJson.Id(body.GetProperty("agent_id"));
        JsonObject agent;
        await using (var read = new NpgsqlCommand("select to_jsonb(a) from sli_agents a where id=@id" + (apply ? " for update" : ""), db, tx))
        {
            read.Parameters.AddWithValue("id", id);
            agent = await read.ExecuteScalarAsync(ct) is string row ? JsonNode.Parse(row)!.AsObject()
                : throw new AgentControlException("agent_not_found", 404);
        }
        if (agent["status"]!.GetValue<string>() != "active") throw new AgentControlException("agent_disabled", 409);
        if (agent["policy_revision"]!.GetValue<long>() != expected) throw new AgentControlException("agent_policy_revision_conflict", 409);
        var live = AgentPolicyAssignments.FindCurrent(agent["assigned_modules"]!.AsArray(), AdDcModule.ModuleId);
        if (agent["machine_role"]?.ToString() is not (null or "domain_controller") || live?["enabled"]?.GetValue<bool>() != true
            || live["config"] is not JsonObject config)
            throw new AgentControlException("agent_audit_plan_dc_required", 409);
        var report = agent["windows_audit"] as JsonObject;
        var control = AgentDcAuditConsent.Effective(agent);
        var additions = ReadGroups(body.GetProperty("groups"));
        string[] removed = explicitPlan ? ReadGroups(body.GetProperty("remove_groups")) : [];
        bool remove = removed.Length != 0;
        if (remove && (additions.Length != 0 || body.GetProperty("windows").ValueKind != JsonValueKind.Null)) throw Invalid();
        var requested = remove ? removed : additions;
        bool canRemove = agent["rights_probe"]?["dc_audit_client_v1"]?.GetValue<bool>() == true &&
            agent["rights_probe"]?[WindowsAuditManager.GroupOffCapability]?.GetValue<bool>() == true && report?["windows_audit_v2"]?.GetValue<bool>() == true;
        if (explicitPlan && (agent["machine_role"]?.ToString() != "domain_controller"
            || AgentDcRoleConfirmation.Waiting(agent) || AgentDcAuditConsent.Suspended(agent)
            || control["state"]?.ToString() != "active"))
            throw new AgentControlException("agent_audit_plan_agent_check_pending", 409);
        if (requested.Any(AgentDcRoleConfirmation.RequiresRole))
        {
            if (agent["machine_role"]?.ToString() != "domain_controller")
                throw new AgentControlException("agent_audit_plan_dc_required", 409);
            if (AgentDcRoleConfirmation.Waiting(agent))
                throw new AgentControlException("agent_audit_plan_agent_check_pending", 409);
        }
        bool ldap = requested.Contains(DcLdapAudit.Group);
        bool supported = agent["rights_probe"]?["dc_audit_client_v1"]?.GetValue<bool>() == true;
        supported &= !remove || canRemove;
        supported &= !ldap || agent["rights_probe"]?["dc_ldap_audit_client_v1"]?.GetValue<bool>() == true;
        supported &= !requested.Contains(DcKerberosCertificateAudit.Group)
            || agent["rights_probe"]?[DcKerberosCertificateAudit.CapabilityKey]?.GetValue<bool>() == true;
        supported &= !requested.Contains(DcAuditPlan.Shares) || agent["rights_probe"]?[WorkstationAuditPlan.AdminCapability]?.GetValue<bool>() == true;
        supported &= !requested.Contains(DcAuditPlan.Adws) || agent["rights_probe"]?[DcAuditPlan.AdwsCapability]?.GetValue<bool>() == true;
        supported &= !requested.Contains(DcDpapiAudit.Group) || AgentDcAuditConsent.SupportsDpapi(agent);
        supported &= !requested.Contains(DcAuditPlan.CertificateTemplates)
            || agent["rights_probe"]?[DcAuditPlan.TemplateCapability]?.GetValue<bool>() == true;
        supported &= !requested.Contains(DcAuditPlan.DpapiBackupKey)
            || agent["rights_probe"]?[DcAuditPlan.BackupKeyCapability]?.GetValue<bool>() == true;
        bool firewall = requested.Any(DcFirewallAudit.Group);
        supported &= !firewall || AgentDcFirewallSupport.Supported(agent) && await AgentDcFirewallSupport.AvailableAsync(db, tx, ct);
        supported &= !requested.Any(HostIntegrityAudit.Groups.Contains)
            || agent["machine_role"]?.ToString() == "domain_controller" && agent["rights_probe"]?[HostIntegrityAudit.CapabilityKey]?.GetValue<bool>() == true;
        bool current = HasCurrentObservation(report, expected, agent["applied_policy_revision"]?.GetValue<long>(),
            agent["collection_policy"]?["interval_seconds"]?.GetValue<int>() ?? 60, AgentControlJson.Now())
            && (!ldap || report?[DcLdapAudit.ReportKey] is JsonObject);
        var windows = body.GetProperty("windows");
        var authSmbConsents = windows.ValueKind == JsonValueKind.Object
            ? windows.EnumerateObject().Where(item => DcAuthSmbSettings.Consents.ContainsKey(item.Name)).ToArray() : [];
        if (authSmbConsents.Length > 0) supported &= SupportsAuthSmbManagement(agent);
        var optional = DcAuditPlan.Channels(requested).Where(DcCursor.Optional).ToArray();
        var revoking = RevokedOptionalLogs(control, windows);
        if (optional.Length != 0)
            supported &= SupportsOptionalLogs(agent)
                && (!optional.Contains(DcCursor.Ntlm) || SupportsNtlm(agent))
                && (!optional.Any(DcCursor.AuthSmbLog) || SupportsAuthSmb(agent));
        current &= supported;
        // The last report may predate a capability change at the same revision.
        if (optional.Any(DcCursor.AuthSmbLog))
        {
            var settings = (report?["dc_settings"] as JsonArray ?? []).OfType<JsonObject>()
                .Select(row => row["name"]?.ToString()).ToHashSet(StringComparer.Ordinal);
            current &= DcAuditPlan.AuthSmbSettingNames.All(settings.Contains)
                && (!SupportsAuthSmbManagement(agent) || DcAuthSmbSettings.ReportNames.All(settings.Contains));
        }
        bool unavailable = false;
        if (!remove && current && optional.Length != 0)
        {
            var observations = (report?["dc_settings"] as JsonArray ?? []).OfType<JsonObject>();
            bool Observed(string name, Func<JsonObject, bool> valid) =>
                observations.Any(row => row["name"]?.ToString() == name && valid(row));
            bool Manageable(string name) => Observed(name, row => row["enabled"] is not null
                && row["state"]?.ToString() is ("ok" or "missing" or "restored"));
            bool RequestedEnable(string name) => authSmbConsents.Any(item => item.Value.ValueKind == JsonValueKind.True
                && DcAuthSmbSettings.Consents[item.Name].Setting == name);
            unavailable = optional.Any(name => !revoking.Contains(name) && (DcCursor.FixedPositionLog(name)
                ? !(Observed(name, row => row["enabled"]?.GetValue<bool>() == true) || RequestedEnable(name) && Manageable(name))
                : !Manageable(name)));
            unavailable |= authSmbConsents.Any(item => item.Value.ValueKind == JsonValueKind.True
                && (item.Name == DcAuthSmbSettings.NtlmConsent
                    ? !DcAuthSmbSettings.NtlmNames.All(Manageable)
                    : !Manageable(DcAuthSmbSettings.Consents[item.Name].Setting)));
        }
        bool ready = current && !unavailable;
        if (apply && !supported) throw new AgentControlException("agent_audit_plan_agent_upgrade", 409);
        if (apply && unavailable) throw new AgentControlException("agent_audit_channel_unavailable", 409);
        if (apply && !ready) throw new AgentControlException("agent_audit_plan_agent_check_pending", 409);
        // Include the read-only Admin log in the signed processes preview on capable DCs only.
        bool printService = requested.Contains("processes") && agent["machine_role"]?.ToString() == "domain_controller"
            && !AgentDcRoleConfirmation.Waiting(agent) && SupportsOptionalLogs(agent)
            && agent["rights_probe"]?[DcAuditPlan.PrintCapability]?.GetValue<bool>() == true;
        var change = Plan(config, control, body.GetProperty("groups"), windows, printService, removed,
            canRemove || remove);
        if (windows.ValueKind == JsonValueKind.Object && windows.TryGetProperty(DcAuditPlan.TemplateConsent, out var templates)
            && templates.ValueKind == JsonValueKind.True && !await CertificateAuthorityControl.SubscribedAsync(db, tx, ct))
            throw new AgentControlException("agent_audit_plan_ca_required", 409);
        var plannedPolicy = control.DeepClone().AsObject();
        foreach (var (key, value) in change.Policy) plannedPolicy[key] = value?.DeepClone();
        var tasks = ObserveTasks(change.Groups, current ? report : null, remove ? control : plannedPolicy);
        var definition = new JsonObject
        {
            ["agent_id"] = id.ToString("D"), ["policy_revision"] = expected,
            ["groups"] = JsonSerializer.SerializeToNode(change.Groups), ["collection"] = change.Collection.DeepClone(),
            ["windows"] = change.Windows.DeepClone(),
        };
        if (explicitPlan)
        {
            definition["remove_groups"] = JsonSerializer.SerializeToNode(removed);
            definition["resulting_groups"] = (change.Policy[JournalKey]?["groups"] ?? control[JournalKey]?["groups"]
                ?? control["dc_audit_groups"])?.DeepClone() ?? new JsonArray();
            definition["role"] = agent["machine_role"]?.DeepClone();
        }
        string digest = PlanDigest(definition, tasks);
        if (!apply)
        {
            definition["plan_sha256"] = digest;
            definition["supports_group_removal"] = canRemove && current;
            definition["can_apply"] = ready && change.HasChanges;
            definition["requires_agent_update"] = !supported;
            definition["awaiting_current_report"] = supported && !ready && !unavailable;
            if (supported && unavailable) definition["channel_unavailable"] = true;
            definition["tasks"] = JsonSerializer.SerializeToNode(tasks);
            return AgentControlJson.Element(definition);
        }
        if (AgentControlJson.String(body.GetProperty("plan_sha256")) != digest)
            throw new AgentControlException("agent_audit_plan_changed", 409);
        if (!change.HasChanges) throw new AgentControlException("agent_audit_plan_unchanged", 409);

        long revision = expected;
        if (change.Config is not null)
        {
            var result = await assignments.AssignAsync(db, tx, JsonSerializer.SerializeToElement(new
            {
                agent_id = id, expected_revision = revision, module_id = AdDcModule.ModuleId,
                enabled = true, config = change.Config,
            }), actor, ct, optionalPlan: optional.Length > 0 || printService, dpapiPlan: requested.Contains(DcDpapiAudit.Group),
                hostIntegrityPlan: requested.Any(HostIntegrityAudit.Groups.Contains), firewallPlan: firewall, adwsPlan: requested.Contains(DcAuditPlan.Adws));
            revision = result.GetProperty("policy_revision").GetInt64();
        }
        if (change.Policy.Count != 0)
        {
            var result = await new AgentPolicyService(audit).UpdateAuditPlanAsync(db, tx, JsonSerializer.SerializeToElement(new
            {
                agent_id = id, expected_revision = revision, collection_policy = change.Policy,
            }), actor, ct);
            revision = result.GetProperty("policy_revision").GetInt64();
            if (change.Policy[DcAuditPlan.TemplateConsent]?.GetValue<bool>() == true)
                await CertificateAuthorityControl.AdvanceTemplateSubscriptionAsync(db, tx, agent, revision, ct);
        }
        if (change.Config is not null || change.Policy.Any(field => field.Key != JournalKey))
            await audit.AppendAsync(db, tx, "policy_update", actor, id.ToString("D"),
                new { revision, base_revision = expected, kind = "windows_audit_plan", groups = change.Groups, remove_groups = removed, plan_sha256 = digest,
                    collection = change.Collection, windows = change.Windows }, ct);
        return JsonSerializer.SerializeToElement(new { agent_id = id, policy_revision = revision, status = "saved" });
    }

    internal static string[] ReadGroups(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.Array || value.GetArrayLength() > DcAuditPlan.Groups.Count) throw Invalid();
        var selected = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in value.EnumerateArray())
        {
            if (AgentControlJson.String(item) is not string name || !DcAuditPlan.Groups.ContainsKey(name) || !selected.Add(name)) throw Invalid();
        }
        return DcAuditPlan.Groups.Keys.Where(selected.Contains).ToArray();
    }

    internal static bool SupportsNtlm(JsonObject agent) =>
        SupportsOptionalLogs(agent) && agent["rights_probe"]?["dc_ntlm_v1"]?.GetValue<bool>() == true;

    internal static bool SupportsAuthSmb(JsonObject agent) =>
        SupportsOptionalLogs(agent) && agent["machine_role"]?.ToString() == "domain_controller"
        && agent["rights_probe"]?[DcAuditPlan.AuthSmbCapability]?.GetValue<bool>() == true;

    internal static bool SupportsAuthSmbManagement(JsonObject agent) =>
        SupportsAuthSmb(agent) && agent["rights_probe"]?[DcAuthSmbSettings.Capability]?.GetValue<bool>() == true;

    internal static bool SupportsOptionalLogs(JsonObject agent) =>
        agent["rights_probe"]?["dc_audit_client_v1"]?.GetValue<bool>() == true &&
        agent["rights_probe"]?["dc_optional_logs"]?.GetValue<bool>() == true;

    internal static bool HasSupport(JsonObject? report) => report?["dc_audit_support"]?.ToString() == "v1";

    internal static string PlanDigest(JsonObject definition, TaskObservation[] tasks) => Convert.ToHexStringLower(SHA256.HashData(
        JsonSerializer.SerializeToUtf8Bytes(new
        {
            definition,
            tasks = tasks.Select(task => new { task.group, checks = task.checks.Select(check => new
                { check.name, check.state, check.policy_name, check.confirmed, check.audit_level }) }),
        })));

    internal static bool HasCurrentObservation(JsonObject? report, long revision, long? applied, int intervalSeconds, DateTimeOffset now)
    {
        var maxAge = TimeSpan.FromSeconds(Math.Clamp(intervalSeconds * 3L, 900, 3600));
        return applied == revision && HasSupport(report) && report!["policy_revision"]?.GetValue<long>() == revision
            && Iso8601.TryParseUtc(report["reported_at"]?.ToString(), out var reported) && reported <= now
            && Iso8601.TryParseUtc(report["checked_at"]?.ToString(), out var checkedAt) && checkedAt <= reported && now - checkedAt <= maxAge;
    }

    internal static IEnumerable<string> AssignedTasks(JsonObject agent, JsonObject policy)
    {
        var managed = (policy["dc_audit_groups"] as JsonArray ?? []).Select(node => node?.ToString() ?? "");
        if (agent["assigned_modules"] is not JsonArray modules
            || AgentPolicyAssignments.FindCurrent(modules, AdDcModule.ModuleId) is not JsonObject live
            || live["enabled"]?.GetValue<bool>() != true || live["config"]?["channels"] is not JsonObject channels)
            return managed;
        var allowed = live["config"]?["allow_event_ids"] as JsonArray ?? [];
        var ids = allowed.OfType<JsonValue>().Where(value => value.TryGetValue<int>(out _)).Select(value => value.GetValue<int>()).ToHashSet();
        return managed.Concat(DcAuditPlan.Groups.Where(item => (item.Value.Channels.Any(DcCursor.AuthSmbLog)
            || DcFirewallAudit.Group(item.Key) && AgentDcFirewallSupport.Supported(agent) && item.Value.EventIds.All(ids.Contains))
            && item.Value.Channels.All(name => channels[name]?.GetValue<bool>() == true)).Select(item => item.Key));
    }

    internal static TaskObservation[] ObserveTasks(IEnumerable<string> tasks, JsonObject? report, JsonObject policy)
    {
        var settings = (report?["dc_settings"] as JsonArray ?? new JsonArray()).OfType<JsonObject>()
            .ToDictionary(item => item["name"]!.GetValue<string>(), StringComparer.Ordinal);
        var requirements = (report?["families"]?["domain_controller"]?["required"] as JsonArray ?? new JsonArray()).OfType<JsonObject>()
            .ToDictionary(item => item["guid"]!.GetValue<string>(), StringComparer.Ordinal);
        return tasks.Where(DcAuditPlan.Groups.ContainsKey).Distinct(StringComparer.Ordinal).Select(task =>
        {
            var group = DcAuditPlan.Groups[task];
            var rows = group.AuditChannels.Select(Setting)
                .Concat(group.Requirements.Select(Requirement)).ToList();
            if (task == "ntlm_dc")
                rows.AddRange(DcAuthSmbSettings.NtlmNames.Where(settings.ContainsKey).Select(Setting));
            if (task == DcAuthSmbSettings.SmbGroup)
                rows.AddRange(DcAuthSmbSettings.ReportNames.Where(settings.ContainsKey).Select(Setting));
            if (task == "powershell")
            {
                if (Flag("audit_powershell_script_block")) rows.Add(Setting(DcAuditPlan.ScriptBlock));
                if (Flag("audit_powershell_modules")) rows.Add(Setting("powershell_module_logging"));
            }
            if (task is "directory_changes" or "group_policy")
            {
                if (Flag("manage_domain_root_sacl")) rows.Add(Requirement(WindowsAuditManager.DomainRootRequirement));
                if (Flag("audit_gpo_children_sacl")) rows.Add(Setting("gpo_children_sacl"));
            }
            if (task is DcAuditPlan.DpapiBackupKey or DcAuditPlan.CertificateTemplates) rows.Add(Setting(task));
            if (task == "directory_changes" && Flag("audit_replication_rights_sacl")) rows.Add(Setting("replication_rights_sacl"));
            if (task == DcLdapAudit.Group)
            {
                int? level = report?[DcLdapAudit.ReportKey]?["interface_events"]?.GetValue<int>();
                rows.Add(new("ldap_interface_events", level is null ? "unknown" : level < 2 ? "missing" : "ok",
                    null, level is null ? null : level >= 2, audit_level: level));
                int? binding = report?[DcLdapAudit.ReportKey]?["channel_binding"]?.GetValue<int>();
                rows.Add(new("ldap_cbt_events", binding is 1 or 2 ? "ok" : binding == 0 ? "missing" : "unknown",
                    null, binding is null ? null : binding is 1 or 2));
            }
            // The current agent observes this channel, not the effective NTLM logging policies.
            if (task == "ntlm_dc") rows.Add(new("ntlm_generation", "unknown", null, null));
            string[] states = ["managed_by_gpo", "conflict", "access_denied", "unavailable", "missing", "unknown", "restored"];
            return new TaskObservation(task, states.FirstOrDefault(state => rows.Any(row => row.state == state && row.confirmed != true)) ?? "ok", rows.ToArray());
        }).ToArray();

        bool Flag(string key) => policy[key]?.GetValue<bool>() == true;
        TaskCheck Setting(string name)
        {
            var observed = settings.GetValueOrDefault(name);
            return new(name, observed?["state"]?.ToString() ?? "unknown", null, observed?["enabled"]?.GetValue<bool>(),
                failure: observed?["failure"]?.DeepClone());
        }
        TaskCheck Requirement(AuditRequirement need)
        {
            if (!requirements.TryGetValue(need.Guid, out var observed))
                return new(need.Name, "unknown", null, detections: need.Detections, domain_changes: need.DomainChanges);
            string state = observed["state"]?.ToString() ?? "unknown";
            bool? success = observed["actual_success"]?.GetValue<bool>();
            bool? failure = observed["actual_failure"]?.GetValue<bool>();
            bool? confirmed = ((need.Mask & 1) == 0 ? true : success) & ((need.Mask & 2) == 0 ? true : failure);
            if (need.Name == "domain_root_sacl") confirmed = state == "ok" ? true : state is "missing" or "restored" ? false : null;
            if (state == "ok" && confirmed != true) state = "missing";
            return new(need.Name, state, observed["policy_name"]?.ToString(), confirmed, confirmed == true ? observed["enabled_at"]?.ToString() : null,
                need.Detections, need.DomainChanges);
        }
    }

    internal sealed record TaskObservation(string group, string state, TaskCheck[] checks);
    internal sealed record TaskCheck(string name, string state, string? policy_name, bool? confirmed = null,
        string? enabled_at = null, int[]? detections = null, bool domain_changes = false, int? audit_level = null, JsonNode? failure = null);

    // A log may disappear after a role change. Revoking consent must still be
    // possible without enabling collection again or widening its ID filter.
    private static HashSet<string> RevokedOptionalLogs(JsonObject policy, JsonElement windows)
    {
        if (windows.ValueKind != JsonValueKind.Object || policy["manage_windows_audit"]?.GetValue<bool>() != true)
            return [];
        HashSet<string> revoked = [];
        if (windows.TryGetProperty("audit_event_channels", out var flag) && flag.ValueKind == JsonValueKind.False
            && policy["dc_audit_managed_event_channels"] is JsonArray approved)
            revoked.UnionWith(approved.Select(value => value!.GetValue<string>()).Where(DcCursor.Optional));
        foreach (var (key, option) in DcAuthSmbSettings.Consents)
            if (policy[key]?.GetValue<bool>() == true
                && windows.TryGetProperty(key, out var consent) && consent.ValueKind == JsonValueKind.False
                && !DcAuthSmbSettings.Consents.Any(other => other.Value.Group == option.Group
                    && windows.TryGetProperty(other.Key, out var requested) && requested.ValueKind == JsonValueKind.True))
                revoked.UnionWith(DcAuditPlan.Groups[option.Group].Channels);
        return revoked;
    }

    internal static readonly int[] CaEventIds = [4870, 4882, 4885, 4886, 4887, 4898];

    private static IEnumerable<int> DefaultIds(EventCatalog catalog, IEnumerable<string> channels) =>
        channels.Where(name => !DcCursor.AuthSmbLog(name)).SelectMany(catalog.EventIds)
            .Except(DcAuditPlan.ExplicitEventIds).Except(CaEventIds);

    internal static JsonObject? CaCollection(JsonObject config, bool subscribe)
    {
        var catalog = EventCatalog.Load();
        var effective = AdDcConfig.Parse(config, catalog);
        var ids = effective.AllowEventIds?.ToHashSet()
            ?? DefaultIds(catalog, effective.Channels.Where(pair => pair.Value).Select(pair => pair.Key)).ToHashSet();
        if (subscribe) ids.UnionWith(CaEventIds);
        else ids.ExceptWith(CaEventIds);
        if (effective.AllowEventIds is not null && ids.SetEquals(effective.AllowEventIds)) return null;
        var updated = config.DeepClone().AsObject();
        updated["allow_event_ids"] = JsonSerializer.SerializeToNode(ids.Order());
        return AgentAdDcValidator.NormalizePolicy(updated, false);
    }

    private static (HashSet<string> Channels, HashSet<int> Ids) CollectionFor(string[] groups, bool print)
    {
        var channels = DcAuditPlan.CollectionChannels(groups).ToHashSet(StringComparer.Ordinal);
        // Authentication policy and SMB are selected by channel alone.
        var ids = groups.Select(group => DcAuditPlan.Groups[group])
            .Where(group => !group.Channels.Any(DcCursor.AuthSmbLog)).SelectMany(group => group.EventIds).ToHashSet();
        if (print && groups.Contains("processes"))
        {
            channels.Add(DcCursor.PrintAdmin);
            ids.UnionWith(DcAuditPlan.PrintIds);
        }
        return (channels, ids);
    }

    internal static PlanChange Plan(JsonObject config, JsonObject control, JsonElement groupInput, JsonElement windows, bool printService = false,
        string[]? removed = null, bool track = false)
    {
        var groups = ReadGroups(groupInput);
        removed ??= [];
        bool remove = removed.Length > 0;
        if (remove ? groups.Length != 0 || windows.ValueKind != JsonValueKind.Null : groups.Length == 0) throw Invalid();
        var journal = control[JournalKey] as JsonObject;
        string[] managed = control["dc_audit_groups"] is JsonArray selected ? ReadGroups(AgentControlJson.Element(selected)) : [];
        var recorded = journal?["groups"]?.Deserialize<string[]>() ?? [];
        var inherited = (journal?["inherited"]?.Deserialize<string[]>() ?? []).Union(managed.Except(recorded)).ToHashSet();
        var previousGroups = recorded.Union(managed).ToArray();
        bool adws = groups.Contains(DcAuditPlan.Adws);
        bool hasConsent = windows.ValueKind == JsonValueKind.Object && windows.TryGetProperty(DcAuditPlan.AdwsConsent, out _);
        if (adws != hasConsent) throw Invalid();
        bool revokeAdws = adws && windows.GetProperty(DcAuditPlan.AdwsConsent).ValueKind == JsonValueKind.False;
        if (revokeAdws && control[DcAuditPlan.AdwsConsent]?.GetValue<bool>() != true) throw Invalid();
        int? threshold = null;
        if (windows.ValueKind == JsonValueKind.Object && windows.TryGetProperty(AdwsThreshold, out var limit))
        {
            if (!adws || revokeAdws || limit.ValueKind != JsonValueKind.Number || !limit.TryGetInt32(out int n) || n < 0
                || windows.EnumerateObject().Select(p => p.Name).Distinct().Count() != windows.EnumerateObject().Count()) throw Invalid();
            threshold = n;
            var flags = JsonNode.Parse(windows.GetRawText())!.AsObject();
            flags.Remove(AdwsThreshold);
            windows = AgentControlJson.Element(flags);
        }
        var revoked = RevokedOptionalLogs(control, windows);
        var collect = groups.Where(group => !DcAuditPlan.Groups[group].Channels.Any(revoked.Contains)).ToArray();
        var (proposed, groupIds) = CollectionFor(collect, printService);
        var catalog = EventCatalog.Load();
        var effective = AdDcConfig.Parse(config, catalog);
        var oldChannels = effective.Channels.Where(item => item.Value).Select(item => item.Key).ToHashSet(StringComparer.Ordinal);
        var newChannels = proposed.Union(oldChannels).ToHashSet(StringComparer.Ordinal);
        var addedChannels = !newChannels.SetEquals(oldChannels);
        var oldIds = effective.AllowEventIds?.ToHashSet();
        HashSet<int>? newIds = oldIds is not null ? oldIds.Union(groupIds).ToHashSet()
            // An unrestricted legacy assignment still excludes every opt-in ID.
            // DPAPI can also manage a subcategory, so it is not collection-only.
            : newChannels.Except(oldChannels).Any(name => !DcCursor.AuthSmbLog(name)) || groupIds.Overlaps(DcAuditPlan.ExplicitEventIds)
                ? DefaultIds(catalog, oldChannels).Union(groupIds).ToHashSet() : null;
        if (revokeAdws) newIds?.Remove(5156);
        // Track only additions, never infer ownership of a legacy or manual subscription.
        var remaining = previousGroups.Union(collect).Except(removed).Where(group => !revokeAdws || group != DcAuditPlan.Adws).ToArray();
        var ownedChannels = (journal?["channels"]?.Deserialize<string[]>() ?? []).Intersect(oldChannels)
            .Union(newChannels.Except(oldChannels)).ToHashSet();
        var originalIds = oldIds ?? DefaultIds(catalog, oldChannels).ToHashSet();
        var ownedIds = (journal?["ids"]?.Deserialize<int[]>() ?? []).Intersect(originalIds)
            .Union((newIds ?? originalIds).Except(originalIds)).ToHashSet();
        bool unrestricted = oldIds is null || journal?["unrestricted"]?.GetValue<bool>() == true;
        if (remove)
        {
            bool printChannel = oldChannels.Contains(DcCursor.PrintAdmin);
            bool hasPrint = printChannel && DcAuditPlan.PrintIds.Any(originalIds.Contains);
            bool fullPrint = printChannel && DcAuditPlan.PrintIds.All(originalIds.Contains);
            var (keepChannels, keepIds) = CollectionFor(remaining, hasPrint);
            var (dropChannels, dropIds) = CollectionFor(removed, hasPrint);
            if (printChannel && removed.Contains("processes")) dropChannels.Add(DcCursor.PrintAdmin);
            bool Present(string group)
            {
                var (channels, ids) = CollectionFor([group], fullPrint);
                return channels.IsSubsetOf(oldChannels) && ids.IsSubsetOf(originalIds);
            }
            if (removed.Except(previousGroups).Any(group => !track || !Present(group))) throw Invalid();

            // IDs and channels already explained by the plan cannot prove a separate subscription.
            var accountedChannels = dropChannels.Union(keepChannels).ToHashSet();
            var accountedIds = dropIds.Union(keepIds).ToHashSet();
            foreach (var other in DcAuditPlan.Groups.Keys.Except(removed).Except(remaining))
            {
                var (channels, ids) = CollectionFor([other], fullPrint);
                if (!channels.IsSubsetOf(oldChannels) || !ids.IsSubsetOf(originalIds)
                    || channels.IsSubsetOf(accountedChannels) && ids.IsSubsetOf(accountedIds)) continue;
                keepChannels.UnionWith(channels);
                keepIds.UnionWith(ids);
            }

            // Explicitly switching off a group also releases its manually selected IDs.
            newIds ??= originalIds.ToHashSet();
            newIds.ExceptWith(dropIds.Except(keepIds));
            var legacy = removed.Where(group => !recorded.Contains(group) || inherited.Contains(group)).ToArray();
            var (legacyChannels, _) = CollectionFor(legacy, hasPrint);
            // Transfer a shared legacy channel to the remaining group until its last use.
            bool HasManualFilter(string channel) => !DcCursor.AuthSmbLog(channel)
                && catalog.EventIds(channel).Any(id => newIds.Contains(id) && !keepIds.Contains(id));
            ownedChannels.UnionWith(legacyChannels.Intersect(keepChannels).Where(channel => !HasManualFilter(channel)));
            foreach (var channel in dropChannels.Except(keepChannels))
            {
                if (!legacyChannels.Contains(channel) && !ownedChannels.Contains(channel)
                    && DcCursor.Channels.Take(DcCursor.LegacyChannelCount).Contains(channel)) continue;
                if (!HasManualFilter(channel))
                    newChannels.Remove(channel);
            }
            if (unrestricted && newIds?.SetEquals(DefaultIds(catalog, newChannels)) == true) newIds = null;
            addedChannels = !newChannels.SetEquals(oldChannels);
        }
        if (newIds is { Count: > 512 } || groupIds.Any(id => !catalog.KnownEventIds.Contains(id))) throw Invalid();
        bool idsChanged = newIds is null ? oldIds is not null : oldIds is null || !newIds.SetEquals(oldIds);
        var collection = JsonSerializer.SerializeToNode(new
        {
            allow_event_ids_before = oldIds?.Order().ToArray(),
            allow_event_ids_after = newIds?.Order().ToArray(),
            channels = DcCursor.AllChannels.Where(channel => proposed.Contains(channel) || oldChannels.Contains(channel))
                .Select(channel => new
                {
                    name = channel, before = oldChannels.Contains(channel), after = newChannels.Contains(channel),
                    event_ids_before = oldChannels.Contains(channel) ? EventIds(channel, oldIds) : [],
                    event_ids_after = newChannels.Contains(channel) ? EventIds(channel, newIds) : [],
                }).ToArray(),
        })!.AsObject();

        JsonObject? assignment = null;
        if (addedChannels || idsChanged)
        {
            assignment = config.DeepClone().AsObject();
            if (addedChannels)
            {
                var retained = newChannels.Union(effective.Channels.Keys).ToHashSet(StringComparer.Ordinal);
                var core = retained.Any(DcCursor.NineChannelLog) ? DcCursor.SupportedChannels
                    : retained.Contains(DcCursor.DfsReplication) ? DcCursor.DfsChannels
                    : DcCursor.Channels.Skip(DcCursor.LegacyChannelCount).Any(retained.Contains)
                        ? DcCursor.Channels : DcCursor.Channels.Take(DcCursor.LegacyChannelCount);
                var shape = core.Concat(DcCursor.Extensions.Where(retained.Contains));
                assignment["channels"] = new JsonObject(shape.Select(channel => KeyValuePair.Create(channel, (JsonNode?)JsonValue.Create(newChannels.Contains(channel)))));
            }
            if (idsChanged) assignment["allow_event_ids"] = JsonSerializer.SerializeToNode(newIds?.Order());
            _ = AgentAdDcValidator.NormalizePolicy(assignment, false);
        }
        var windowsGroups = groups.Where(group => !DcAuditPlan.IsCollectionOnly(group)
            && (!DcAuthSmbSettings.OwnsGroup(group) || windows.ValueKind == JsonValueKind.Object
                && DcAuthSmbSettings.Consents.Any(item => item.Value.Group == group && windows.TryGetProperty(item.Key, out _)))).ToArray();
        if (windowsGroups.Length == 0 && windows.ValueKind != JsonValueKind.Null) throw Invalid();
        var wanted = remove ? RemoveWindowsGroups(control, managed, removed) : WindowsPolicy(windows, windowsGroups, control);
        if (threshold.HasValue || revokeAdws) wanted[AdwsThreshold] = threshold ?? 0;
        var policy = new JsonObject();
        foreach (var (key, value) in wanted)
            if (!JsonNode.DeepEquals(control[key] ?? (key.StartsWith("dc_", StringComparison.Ordinal) ? null : JsonValue.Create(false)), value))
                policy[key] = value?.DeepClone();
        var requirements = wanted.Count == 0 ? Array.Empty<AuditRequirement>()
            : DcAuditPlan.Requirements(ReadGroups(AgentControlJson.Element(wanted["dc_audit_groups"]!)));
        if (wanted.Count > 0 && (wanted["manage_domain_root_sacl"] ?? control["manage_domain_root_sacl"])?.GetValue<bool>() == true)
            requirements = [.. requirements, WindowsAuditManager.DomainRootRequirement];
        var preview = JsonSerializer.SerializeToNode(new
        {
            requested = remove && managed.Intersect(removed).Any() || windows.ValueKind != JsonValueKind.Null,
            flags = WindowsFlags.Select(key => new
            {
                name = key, before = control[key]?.GetValue<bool>() ?? false,
                after = wanted[key]?.GetValue<bool>() ?? control[key]?.GetValue<bool>() ?? false,
            }).ToArray(),
            audit_groups_before = control["dc_audit_groups"], audit_groups_after = wanted["dc_audit_groups"] ?? control["dc_audit_groups"],
            event_channels_before = control["dc_audit_managed_event_channels"],
            event_channels_after = wanted["dc_audit_managed_event_channels"] ?? control["dc_audit_managed_event_channels"],
            requirements = requirements.Select(need => new
            {
                name = need.Name, success = (need.Mask & 1) != 0, failure = (need.Mask & 2) != 0,
            }).ToArray(),
        })!.AsObject();
        if (policy[AdwsThreshold] is { } changedThreshold) preview[AdwsThreshold] = changedThreshold.DeepClone();
        else if (adws) preview[AdwsThreshold] = control[AdwsThreshold]?.GetValue<int>() ?? 0;
        if ((journal is not null || track) && (assignment is not null || policy.Count != 0 || remove))
        {
            var released = (journal?["removed"]?.Deserialize<string[]>() ?? []).Union(removed).Except(remaining);
            var updated = JsonSerializer.SerializeToNode(new
            {
                groups = remaining.Order(), removed = released.Order(), unrestricted,
                inherited = inherited.Intersect(remaining).Order(),
                channels = ownedChannels.Intersect(newChannels).Order(), ids = ownedIds.Intersect(newIds ?? []).Order(),
            });
            if (!JsonNode.DeepEquals(journal, updated)) policy[JournalKey] = updated;
        }
        return new(remove ? removed : groups, assignment, policy, collection, preview);

        int[] EventIds(string channel, HashSet<int>? allowed) => catalog.EventIds(channel)
            .Where(id => DcCursor.AuthSmbLog(channel) || (allowed?.Contains(id)
                ?? (!DcAuditPlan.ExplicitEventIds.Contains(id) && !CaEventIds.Contains(id)))).ToArray();
    }

    private static JsonObject RemoveWindowsGroups(JsonObject current, string[] managed, string[] removed)
    {
        if (!managed.Intersect(removed).Any()) return [];
        var kept = managed.Except(removed).ToArray();
        var channels = (current["dc_audit_managed_event_channels"]?.Deserialize<string[]>() ?? [])
            .Intersect(DcAuditPlan.Channels(kept)).ToArray();
        var answer = new JsonObject
        {
            ["manage_windows_audit"] = kept.Length != 0 && current["manage_windows_audit"]?.GetValue<bool>() == true,
            ["dc_audit_groups"] = JsonSerializer.SerializeToNode(kept),
            ["dc_audit_managed_event_channels"] = JsonSerializer.SerializeToNode(channels),
            ["audit_event_channels"] = channels.Length != 0,
        };
        if (removed.Contains("processes")) answer["audit_process_command_line"] = false;
        if (removed.Contains("powershell"))
        {
            answer["audit_powershell_script_block"] = false;
            answer["audit_powershell_modules"] = false;
        }
        if (!kept.Any(group => group is "directory_changes" or "group_policy") && removed.Any(group => group is "directory_changes" or "group_policy"))
        {
            answer["manage_domain_root_sacl"] = false;
            answer["audit_gpo_children_sacl"] = false;
        }
        if (removed.Contains("directory_changes")) answer["audit_replication_rights_sacl"] = false;
        if (removed.Contains(DcAuditPlan.Adws))
        {
            answer[DcAuditPlan.AdwsConsent] = false;
            answer[AdwsThreshold] = 0;
        }
        if (removed.Contains(DcAuditPlan.DpapiBackupKey)) answer[DcAuditPlan.BackupKeyConsent] = false;
        if (removed.Contains(DcAuditPlan.CertificateTemplates)) answer[DcAuditPlan.TemplateConsent] = false;
        foreach (var (key, consent) in DcAuthSmbSettings.Consents)
            if (removed.Contains(consent.Group)) answer[key] = false;
        return answer;
    }

    private static JsonObject WindowsPolicy(JsonElement input, string[] groups, JsonObject current)
    {
        if (input.ValueKind == JsonValueKind.Null) return [];
        if (input.ValueKind != JsonValueKind.Object || input.EnumerateObject().Any(item => item.Name == "manage_windows_audit" || !WindowsFlags.Contains(item.Name))
            || input.EnumerateObject().Select(item => item.Name).Distinct().Count() != input.EnumerateObject().Count()
            || input.EnumerateObject().Any(item => item.Value.ValueKind is not (JsonValueKind.True or JsonValueKind.False))) throw Invalid();
        bool Wants(string key) => input.TryGetProperty(key, out var value) && value.GetBoolean();
        bool hasDirectoryScope = groups.Any(group => group is "directory_changes" or "group_policy");
        if (Wants("audit_process_command_line") && !groups.Contains("processes")
            || (Wants("audit_powershell_script_block") || Wants("audit_powershell_modules")) && !groups.Contains("powershell")
            || (Wants("manage_domain_root_sacl") || Wants("audit_gpo_children_sacl")) && !hasDirectoryScope
            || input.TryGetProperty(DcAuditPlan.TemplateConsent, out _) && !groups.Contains(DcAuditPlan.CertificateTemplates)
            || input.TryGetProperty(DcAuditPlan.BackupKeyConsent, out _) && !groups.Contains(DcAuditPlan.DpapiBackupKey)
            || Wants("audit_replication_rights_sacl") && !groups.Contains("directory_changes"))
            throw Invalid();
        if (DcAuthSmbSettings.Consents.Any(item => input.TryGetProperty(item.Key, out _) && !groups.Contains(item.Value.Group)))
            throw Invalid();
        bool active = current["manage_windows_audit"]?.GetValue<bool>() == true;
        var oldGroups = active && current["dc_audit_groups"] is JsonArray previous ? ReadGroups(AgentControlJson.Element(previous)) : [];
        var requestedGroups = oldGroups.Concat(groups).ToHashSet(StringComparer.Ordinal);
        if (groups.Contains(DcAuditPlan.Adws) && !Wants(DcAuditPlan.AdwsConsent)) requestedGroups.Remove(DcAuditPlan.Adws);
        var managedGroups = DcAuditPlan.Groups.Keys.Where(requestedGroups.Contains).ToArray();
        var answer = new JsonObject { ["manage_windows_audit"] = true, ["dc_audit_groups"] = JsonSerializer.SerializeToNode(managedGroups) };
        if (!active)
        {
            foreach (string flag in WindowsFlags.Where(flag => flag != "manage_windows_audit")) answer[flag] = false;
            answer["dc_audit_managed_event_channels"] = new JsonArray();
        }
        foreach (var item in input.EnumerateObject()) answer[item.Name] = item.Value.GetBoolean();
        if (input.TryGetProperty("audit_event_channels", out var channelConsent))
        {
            var previousChannels = active && current["dc_audit_managed_event_channels"] is JsonArray existing
                ? existing.Select(item => item!.GetValue<string>()) : [];
            var selectedChannels = DcAuditPlan.Channels(groups).Where(DcAuditPlan.CanEnableWindowsChannel).ToArray();
            if (channelConsent.GetBoolean() && selectedChannels.Length == 0) throw Invalid();
            var allowedChannels = (channelConsent.GetBoolean() ? previousChannels.Union(selectedChannels)
                : previousChannels.Except(selectedChannels)).Order(StringComparer.Ordinal).ToArray();
            answer["audit_event_channels"] = allowedChannels.Length != 0;
            answer["dc_audit_managed_event_channels"] = JsonSerializer.SerializeToNode(allowedChannels);
        }
        return answer;
    }

    internal static readonly string[] OptionalPlanFlags = ["audit_event_channels", "audit_powershell_script_block",
        "audit_powershell_modules", "audit_gpo_children_sacl", "audit_replication_rights_sacl", DcAuditPlan.BackupKeyConsent, DcAuditPlan.TemplateConsent, DcAuditPlan.AdwsConsent, .. DcAuthSmbSettings.Consents.Keys];
    private static readonly string[] WindowsFlags = ["manage_windows_audit", .. OptionalPlanFlags,
        "audit_process_command_line", "manage_domain_root_sacl"];

    internal sealed record PlanChange(string[] Groups, JsonObject? Config, JsonObject Policy, JsonObject Collection, JsonObject Windows)
    {
        internal bool HasChanges => Config is not null || Policy.Count != 0;
    }

    private static AgentControlException Invalid() => new("invalid_agent_audit_plan");
}
