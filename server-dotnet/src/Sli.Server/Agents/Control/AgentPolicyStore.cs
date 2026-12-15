using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;

namespace Sli.Server.Agents.Control;

public static class AgentPolicyStore
{
    public static JsonElement NormalizeCollectionPolicy(JsonElement value)
    {
        var defaults = JsonNode.Parse("""
            {"state":"active","interval_seconds":60,"batch_size":32,"rate_limit_per_minute":120,"spool_max_bytes":67108864,"manage_windows_audit":false,"audit_process_command_line":false}
            """)!.AsObject();
        if (value.ValueKind != JsonValueKind.Object || value.EnumerateObject().Any(p => !defaults.ContainsKey(p.Name) && p.Name != "manage_domain_root_sacl"
                && !AgentDcAuditPlanService.IsPlanKey(p.Name) && !AgentWorkstationAuditConsent.IsPlanKey(p.Name)
                && !AgentFirewallAuditConsent.IsPlanKey(p.Name))
            || value.TryGetProperty("manage_domain_root_sacl", out var root) && root.ValueKind is not (JsonValueKind.True or JsonValueKind.False)) throw new AgentControlException("invalid_agent_collection_policy");
        bool planned = value.TryGetProperty("dc_audit_groups", out var groups);
        if (value.TryGetProperty(AgentDcAuditConsent.RegistrationKey, out var registration)
            && (!planned || !Guid.TryParse(AgentControlJson.String(registration), out var id) || id == Guid.Empty))
            throw new AgentControlException("invalid_agent_collection_policy");
        bool workstationPlanned = value.TryGetProperty(WorkstationAuditPlan.GroupsKey, out var workstationGroups);
        var wsGroups = workstationPlanned ? ReadWorkstationGroups(workstationGroups) : [];
        ValidateFirewallPlan(value);
        if (value.TryGetProperty(AgentWorkstationAuditConsent.RegistrationKey, out var workstationRegistration)
                && (!workstationPlanned || !Guid.TryParse(AgentControlJson.String(workstationRegistration), out var wsId) || wsId == Guid.Empty)
            || value.TryGetProperty(AgentWorkstationAuditConsent.ProfileKey, out var workstationProfile)
                && (!workstationPlanned || AgentControlJson.String(workstationProfile) is not { Length: 64 } digest
                    || digest.Any(character => character is not (>= 'a' and <= 'f' or >= '0' and <= '9')))
            || value.TryGetProperty(WorkstationAuditPlan.CommandLineKey, out var workstationCommand)
                && (!workstationPlanned || workstationCommand.ValueKind is not (JsonValueKind.True or JsonValueKind.False)
                    || workstationCommand.GetBoolean() && !wsGroups.Contains("processes")))
            throw new AgentControlException("invalid_agent_collection_policy");
        if (value.EnumerateObject().Any(item => AgentDcAuditPlanService.OptionalPlanFlags.Contains(item.Name)
                && (!planned || item.Value.ValueKind is not (JsonValueKind.True or JsonValueKind.False))))
            throw new AgentControlException("invalid_agent_collection_policy");
        var selected = planned ? AgentDcAuditPlanService.ReadGroups(groups) : [];
        if (DcAuthSmbSettings.Consents.Any(item => value.TryGetProperty(item.Key, out var flag)
            && flag.ValueKind == JsonValueKind.True && !selected.Contains(item.Value.Group)))
            throw new AgentControlException("invalid_agent_collection_policy");
        if (selected.Contains(DcAuditPlan.Adws) != (value.TryGetProperty(DcAuditPlan.AdwsConsent, out var adws) && adws.GetBoolean()))
            throw new AgentControlException("invalid_agent_collection_policy");
        if (value.TryGetProperty(DcAuditPlan.TemplateConsent, out var templates) && templates.ValueKind == JsonValueKind.True
            && !selected.Contains(DcAuditPlan.CertificateTemplates)) throw new AgentControlException("invalid_agent_collection_policy");
        if (value.TryGetProperty(DcAuditPlan.BackupKeyConsent, out var backupKey) && backupKey.ValueKind == JsonValueKind.True
            && !selected.Contains(DcAuditPlan.DpapiBackupKey)) throw new AgentControlException("invalid_agent_collection_policy");
        if (value.TryGetProperty(AgentDcAuditPlanService.AdwsThreshold, out var limit)
            && (limit.ValueKind != JsonValueKind.Number || !limit.TryGetInt32(out int threshold) || threshold < 0
                || threshold > 0 && !selected.Contains(DcAuditPlan.Adws))) throw new AgentControlException("invalid_agent_collection_policy");
        var allowed = DcAuditPlan.Channels(selected);
        bool manageChannels = value.TryGetProperty("audit_event_channels", out var manage) && manage.ValueKind == JsonValueKind.True;
        bool hasChannels = value.TryGetProperty("dc_audit_managed_event_channels", out var channels);
        if (manageChannels && !hasChannels || hasChannels && (channels.ValueKind != JsonValueKind.Array || !planned))
            throw new AgentControlException("invalid_agent_collection_policy");
        if (hasChannels)
        {
            var names = channels.EnumerateArray().Select(AgentControlJson.String).ToArray();
            if (manageChannels != (names.Length > 0) || names.Length > DcAuditPlan.MaxManagedChannels || names.Distinct().Count() != names.Length
                || names.Any(name => !DcAuditPlan.CanEnableWindowsChannel(name) || !allowed.Contains(name)))
                throw new AgentControlException("invalid_agent_collection_policy");
        }
        foreach (var property in value.EnumerateObject()) defaults[property.Name] = JsonNode.Parse(property.Value.GetRawText());
        var control = AgentControlJson.Element(defaults);
        if (AgentControlJson.String(control.GetProperty("state")) is not ("active" or "paused" or "drain")
            || new[] { "manage_windows_audit", "audit_process_command_line" }.Any(k => control.GetProperty(k).ValueKind is not (JsonValueKind.True or JsonValueKind.False))) throw new AgentControlException("invalid_agent_collection_policy");
        foreach ((string key, long min, long max) in new[] { ("interval_seconds", 1L, 86400L), ("batch_size", 1L, 128L), ("rate_limit_per_minute", 1L, 10000L), ("spool_max_bytes", 65536L, 1073741824L) })
        {
            var n = control.GetProperty(key);
            if (n.ValueKind != JsonValueKind.Number || !n.TryGetInt64(out long integer) || integer < min || integer > max) throw new AgentControlException("invalid_agent_collection_policy");
        }
        return control;
    }

    private static void ValidateFirewallPlan(JsonElement value)
    {
        bool planned = value.TryGetProperty(FirewallAuditPlan.Selection, out var choices);
        bool owner = value.TryGetProperty(AgentFirewallAuditConsent.RegistrationKey, out var registration);
        bool profile = value.TryGetProperty(AgentFirewallAuditConsent.ProfileKey, out var fingerprint);
        if (planned != owner || !planned && profile
            || owner && (!Guid.TryParseExact(AgentControlJson.String(registration), "D", out var agent) || agent == Guid.Empty)
            || profile && (AgentControlJson.String(fingerprint) is not { Length: 64 } digest
                || digest.Any(c => c is not (>= '0' and <= '9' or >= 'a' and <= 'f'))))
            throw new AgentControlException("invalid_agent_collection_policy");
        if (!planned) return;
        try
        {
            if (FirewallAuditPlan.ReadManagementGroups(JsonNode.Parse(choices.GetRawText())).Length > 0 && !profile)
                throw new AgentControlException("invalid_agent_collection_policy");
        }
        catch (AgentException) { throw new AgentControlException("invalid_agent_collection_policy"); }
    }

    private static string[] ReadWorkstationGroups(JsonElement groups)
    {
        try { return WorkstationAuditPlan.ReadGroups(JsonNode.Parse(groups.GetRawText())); }
        catch (AgentException) { throw new AgentControlException("invalid_agent_collection_policy"); }
    }

    // Caller owns the connection/transaction and publication. Enrollment remains
    // the sole default/template producer and may reuse this source history store.
    public static async Task SnapshotAsync(NpgsqlConnection db, NpgsqlTransaction tx, Guid agent, long revision, JsonElement modules, JsonElement control, CancellationToken ct)
    {
        var normalized = NormalizeCollectionPolicy(control);
        // log_sources is a shared dictionary. Only the assignment grants access;
        // keep IDs after deselection for other DCs and previously admitted packets.
        foreach (var module in modules.EnumerateArray())
            if (module.ValueKind == JsonValueKind.Object && module.TryGetProperty("module_id", out var id)
                && AgentControlJson.String(id) == AdDcModule.ModuleId
                && module.TryGetProperty("enabled", out var enabled) && enabled.ValueKind == JsonValueKind.True
                && module.TryGetProperty("config", out var config) && config.ValueKind == JsonValueKind.Object
                && config.TryGetProperty("channels", out var channels) && channels.ValueKind == JsonValueKind.Object)
                await RegisterChannelsAsync(db, tx, DcCursor.AllChannels.Where(name =>
                    channels.TryGetProperty(name, out var flag) && flag.ValueKind == JsonValueKind.True).ToArray(), ct);
        await using var query = new NpgsqlCommand("insert into sli_agent_policy_history(agent_id,revision,assigned_modules,collection_policy) values(@agent,@revision,@modules::jsonb,@control::jsonb) on conflict(agent_id,revision) do nothing", db, tx);
        query.Parameters.AddWithValue("agent", agent); query.Parameters.AddWithValue("revision", revision);
        query.Parameters.AddWithValue("modules", modules.GetRawText()); query.Parameters.AddWithValue("control", normalized.GetRawText()); await query.ExecuteNonQueryAsync(ct);
    }

    internal static async Task RegisterChannelsAsync(NpgsqlConnection db, NpgsqlTransaction tx, string[] names, CancellationToken ct)
    {
        if (names.Length == 0) return;
        await using var command = new NpgsqlCommand("""
            insert into public.log_sources(name)
            select name from unnest(@names) as channels(name)
            where not exists (select from public.log_sources s where s.name=channels.name)
            order by name on conflict(name) do nothing
            """, db, tx);
        command.Parameters.AddWithValue("names", names);
        await command.ExecuteNonQueryAsync(ct);
    }
}
