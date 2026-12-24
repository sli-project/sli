using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Auth;

namespace Sli.Server.InstallationSetup;

public sealed partial class InstallationService
{
    public async Task<string> GetSettingAsync(string key, CancellationToken ct)
    {
        var setting = await ResolveAsync(key, ct);
        if (Text(setting["source"]) == "not_configured")
            throw new InstallationException(key == "reports.domain_fqdn" ? "report_domain_not_configured" : "setting_not_configured", 503);
        return Text(setting["value"]);
    }

    public async Task<string> ReportDomainAsync(CancellationToken ct)
    {
        string? configured;
        try { configured = await GetSettingAsync("reports.domain_fqdn", ct); }
        catch (InstallationException e) when (e.Message == "report_domain_not_configured") { configured = null; }
        try { return await EffectiveDomainAsync(configured ?? "", ct) ?? throw new InstallationException("report_domain_not_configured", 503); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception e) when (e is not InstallationException || e.Message != "report_domain_not_configured")
        { throw new InstallationException("report_domain_not_configured", 503); }
    }

    async Task<JsonObject> ResolveAsync(string key, CancellationToken ct)
    {
        try
        {
            return await database.ReadAsync(async s =>
            {
                var row = First(await s.QueryAsync("select value,updated_by,updated_at::text from platform_settings where key=@p0", ct, key));
                string? zone = null;
                if (key == InstallationSettings.WorkingTimeKey && InstallationSettings.UsesDefaultWorkingTime(Text(row?["value"])))
                    zone = Text(First(await s.QueryAsync("select value from platform_settings where key=@p0", ct,
                        Agents.SnapshotPublication.AdSnapshotSchedule.SettingKey))?["value"]);
                return Resolve(key, row, zone);
            }, ct);
        }
        catch (Exception e) when (e is NpgsqlException or InvalidOperationException) { return Resolve(key, null); }
    }

    JsonObject Resolve(string key, JsonObject? row, string? platformZone = null)
    {
        var spec = InstallationSettings.Specs[key];
        string environment = Text(spec["environment"]);
        string? raw = row is not null ? Text(row["value"]) : environment.Length > 0 ? Environment.GetEnvironmentVariable(environment)?.Trim() : null;
        if (row is null && key == InstallationSettings.EventRetentionKey)
        {
            raw = configuration?["Sli:Storage:HotRetentionDays"] ?? Environment.GetEnvironmentVariable("Sli__Storage__HotRetentionDays");
        }
        string source = row is not null ? "database" : !string.IsNullOrEmpty(raw) ? "environment" : spec.ContainsKey("default") ? "default" : "not_configured";
        string value;
        if (key == InstallationSettings.WorkingTimeKey)
        {
            if (InstallationSettings.UsesDefaultWorkingTime(raw)) source = "default";
            value = InstallationSettings.ResolveWorkingTime(raw, platformZone);
        }
        else
        {
            if (source == "default") raw = Text(spec["default"]);
            value = source == "not_configured" ? "" : InstallationSettings.Normalize(key, raw ?? "");
        }
        return new() { ["key"] = key, ["label"] = spec["label"]?.DeepClone(), ["description"] = spec["description"]?.DeepClone(),
            ["value"] = value, ["source"] = source, ["environment"] = environment,
            ["updated_by"] = row?["updated_by"]?.DeepClone(), ["updated_at"] = row?["updated_at"]?.DeepClone(), ["stored_value"] = row?["value"]?.DeepClone() };
    }
    public async Task<JsonArray> SettingsAsync(CancellationToken ct, bool includeAdminSettings = true)
    {
        var items = new JsonArray();
        foreach (string key in InstallationSettings.Specs.Keys)
        {
            if (!includeAdminSettings && key == InstallationSettings.ProblemAutoCloseKey) continue;
            var item = await ResolveAsync(key, ct); item.Remove("stored_value"); items.Add(item);
        }
        var report = items.OfType<JsonObject>().Single(i => Text(i["key"]) == "reports.domain_fqdn");
        try
        {
            string? effective = await EffectiveDomainAsync(Text(report["value"]), ct);
            report["effective_value"] = effective;
            report["effective_state"] = effective is null ? "unknown" : "available";
        }
        catch (Exception e) when (e is NpgsqlException or InvalidOperationException)
        { report["effective_value"] = null; report["effective_state"] = "unavailable"; }
        return items;
    }
    async Task<string?> EffectiveDomainAsync(string configured, CancellationToken ct) => await database.ReadAsync(async s =>
    {
        if (configured.Length > 0)
        {
            var current = First(await s.QueryAsync("select is_archived from domains where lower(fqdn)=@p0", ct, configured));
            if (current is not null && !Bool(current["is_archived"])) return configured;
        }
        var chosen = First(await s.QueryAsync("""
            select d.fqdn from domains d join lateral (
                select max(observed_at_utc) as observed_at_utc from ad_context_runs where domain_id=d.id and status='completed'
            ) observed on true where not d.is_archived and observed.observed_at_utc<=now()
            order by observed.observed_at_utc desc,d.id limit 1
            """, ct));
        return chosen is null ? null : InstallationSettings.Dns(Text(chosen["fqdn"]));
    }, ct);

    async Task<JsonObject> PluginSettingsAsync(string id, JsonObject metadata, CancellationToken ct)
    {
        var values = new JsonObject(); var sources = new JsonObject();
        foreach (var entry in metadata["settings"]!["properties"]!.AsObject())
        {
            var resolved = await ResolveAsync(entry.Key, ct);
            values[entry.Key] = Typed(Text(resolved["stored_value"] ?? resolved["value"]), entry.Value!.AsObject());
            sources[entry.Key] = resolved["source"]!.DeepClone();
        }
        return new() { ["plugin_id"] = id, ["schema"] = metadata["settings"]!.DeepClone(), ["values"] = values, ["sources"] = sources, ["rules"] = CheckRules(id, metadata["rules"]!.AsArray()) };
    }
    internal sealed record ProblemSelector(string RuleCode, string? FileCheck = null);

    internal static ProblemSelector? Selector(string plugin, string rule, bool requireKnown = false) => (plugin, rule) switch
    {
        ("sli.ad", "live_spray") => new("semantic.qw.password-spray"),
        ("sli.ad", "live_brute") => new("semantic.qw.password-brute-force"),
        ("sli.file-audit", "file-audit.broad-write") => new("semantic.qw.file-acl-broad-write"),
        ("sli.file-audit", "file-audit.mass-write") => new("semantic.qw.file-ransom", "write"),
        ("sli.file-audit", "file-audit.mass-delete") => new("semantic.qw.file-ransom", "delete"),
        ("sli.file-audit", "file-audit.out-of-hours" or "file-audit.acl-review" or "file-audit.direct-user-rights"
            or "file-audit.disabled-account-rights" or "file-audit.mass-read") => null,
        ("sli.ad", "password_age" or "inactivity" or "distributed_password_spray") => null,
        ("sli.workstations", "C02") => new("semantic.qw.workstation-local-admin"),
        ("sli.workstations", "C07") or ("sli.remote-access", "qw.nps-denials") => null,
        _ => requireKnown ? throw new ArgumentOutOfRangeException(nameof(rule)) : null
    };

    internal static JsonArray CheckRules(string plugin, JsonArray rules)
    {
        var result = rules.DeepClone().AsArray();
        if (plugin == "sli.ad")
        {
            var index = result.ToList().FindIndex(row => Text(row?["rule_id"]) == "distributed_password_spray");
            if (index >= 0)
            {
                result.Insert(index, Live("live_spray", "pluginPage.checks.liveSprayLabel"));
                result.Insert(index + 1, Live("live_brute", "pluginPage.checks.liveBruteLabel"));
            }
        }
        foreach (var row in result.OfType<JsonObject>())
        {
            var selector = Selector(plugin, Text(row["rule_id"]));
            row["problem"] = selector is null ? null : new JsonObject {
                ["rule_code"] = selector.RuleCode, ["file_check"] = selector.FileCheck
            };
        }
        return result;

        static JsonObject Live(string id, string name) => new() {
            ["rule_id"] = id, ["name"] = name, ["settings"] = new JsonArray(), ["core_settings"] = new JsonArray()
        };
    }

    static JsonNode? Typed(string value, JsonObject node)
    {
        if (value.Length == 0) return null;
        bool text = node["type"] is JsonArray types ? types.Any(t => Text(t) == "string") : Text(node["type"]) == "string";
        return text ? JsonValue.Create(value) : JsonNode.Parse(value);
    }
    async Task<JsonObject> SettingWriteAsync(string key, string raw, Principal actor, string? address, string? pluginId, CancellationToken ct)
    {
        string normalized = InstallationSettings.Normalize(key, raw);
        string actorName = ActorName(actor);
        return await database.WriteAsync(async s =>
        {
            await s.QueryAsync("select pg_advisory_xact_lock(hashtext(@p0))", ct, key);
            var stored = First(await s.QueryAsync("select value from platform_settings where key=@p0 for update", ct, key));
            string? previous;
            if (key == InstallationSettings.WorkingTimeKey)
            {
                string saved = Text(stored?["value"]);
                previous = InstallationSettings.UsesDefaultWorkingTime(saved) ? null : InstallationSettings.WorkingTime(saved);
            }
            else
            {
                var effective = Resolve(key, stored);
                previous = Text(effective["source"]) == "not_configured" ? null : Text(effective["value"]);
            }
            if (key is "workstations.logon_policy" or "ad.service_account_exceptions")
            {
                if (key == "workstations.logon_policy") InstallationSettings.CheckPolicyVersion(normalized, previous);
                else { previous ??= "[]"; normalized = InstallationSettings.AttributeExceptions(normalized, previous, actorName); }
            }
            if (key == "reports.domain_fqdn" && First(await s.QueryAsync("select id from domains where lower(fqdn)=@p0", ct, normalized)) is null)
                throw new InstallationException("report_domain_not_registered");
            await s.QueryAsync("""
                insert into platform_settings(key,value,updated_by,updated_at) values(@p0,@p1,@p2,now())
                on conflict(key) do update set value=excluded.value,updated_by=excluded.updated_by,updated_at=now()
                """, ct, key, normalized, actorName);
            var change = new JsonObject { ["setting"] = key, ["previous"] = JournalValue(key, previous), ["value"] = JournalValue(key, normalized) };
            if (key == "workstations.logon_policy") change["redacted"] = true;
            var details = new JsonObject { ["plugin_id"] = pluginId, ["changes"] = new JsonArray(change) };
            await AuditAsync(s, actor, "platform_setting_update", "platform_setting", key, details, address, ct);
            return new JsonObject { ["key"] = key, ["previous"] = previous, ["value"] = normalized };
        }, ct);
    }

    static JsonNode? JournalValue(string key, string? value)
    {
        if (value is null || key == "workstations.logon_policy") return null;
        if (key is "ad.service_account_exceptions" or "file_audit.excluded_accounts")
            return JsonValue.Create(JsonNode.Parse(value)!.AsArray().Count);
        if (key == InstallationSettings.WorkingTimeKey)
        {
            if (JsonNode.Parse(value) is not JsonObject schedule) return null;
            return new JsonObject(schedule.Where(entry => entry.Key is "timezone" or "weekdays" or "start" or "end")
                .Select(entry => KeyValuePair.Create(entry.Key, entry.Value?.DeepClone())));
        }
        return JsonValue.Create(value);
    }
}
