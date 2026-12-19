using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Ad;

internal static class AdInfrastructure
{
    internal static long[] SemanticEntityIds(IReadOnlyList<JsonObject> entities, JsonObject parameters)
    {
        var filters = (JsonObject)parameters.DeepClone(); filters.Remove("q");
        bool restrictControls = parameters.Text("qualification") is not null || parameters.Text("view") is not (null or "overview");
        var eligible = restrictControls ? Compose(entities, filters).Select(r => r.Int("entity_id")).ToHashSet() : null;
        string? EntityType(JsonObject entity) => entity.Text("entity_type") == "ad_computer"
            && entity.Text("source_section") == "domain_health"
            && JsonNode.Parse(entity.Text("record")!)?["attributes"].Text("infrastructure_role") == "domain_controller"
                ? "domain_controller" : entity.Text("entity_type");
        return (restrictControls ? entities : entities.Take(200)).Where(e => (eligible is null || eligible.Contains(e.Int("entity_id")))
            && (parameters.Text("entity_type") is not {} kind || EntityType(e) == kind))
            .Select(e => e.Int("entity_id")).Distinct().ToArray();
    }
    internal static JsonArray SemanticRows(IEnumerable<JsonObject> findings, IReadOnlyList<JsonObject> entities, JsonObject parameters)
    {
        var eligible = SemanticEntityIds(entities, parameters).ToHashSet();
        var rows = new List<JsonObject>();
        foreach (var finding in findings.Where(f => eligible.Contains(f.Int("entity_id"))))
        {
            var entity = entities.First(e => e.Int("entity_id") == finding.Int("entity_id"));
            var row = (JsonObject)finding.DeepClone();
            row["entity_name"] = entity["display_name"]?.DeepClone();
            row["domain_id"] = entity["domain_id"]?.DeepClone(); row["domain_name"] = entity["domain_name"]?.DeepClone();
            if (parameters.Text("q") is not {} query || new[] { "entity_name", "title", "summary", "why_it_matters", "recommended_action" }
                .Any(k => row.Text(k)?.Contains(query, StringComparison.OrdinalIgnoreCase) == true)) rows.Add(row);
        }
        return Array(rows);
    }
    internal static JsonArray Limitations(JsonObject coverage)
    {
        var limitations = new JsonArray(Obj(new { code = "unknown_not_safe", text = "Отсутствующие и недоступные параметры не считаются безопасным нулём: «Не оценено» — не «Пройдено»." }));
        int count = new[] { "missing", "stale", "failed", "partial" }.Sum(key => (coverage[key] as JsonArray)?.Count ?? 0);
        if (count > 0) limitations.Add(Obj(new { code = "coverage", @params = new { count }, text = $"Ограничений покрытия источников: {count}. Пустой список не доказывает безопасное состояние." }));
        return limitations;
    }
    internal static string CsvControls(JsonArray rows)
    {
        var output=new System.Text.StringBuilder();void Write(IEnumerable<string> cells)=>output.AppendJoin(';',cells.Select(v=>AdV2Endpoints.CsvCell(v,';'))).Append("\r\n");
        Write(["Параметр","Объект","Тип объекта","Контекст","Фактическое значение","Ожидаемое условие","Результат","Источник правила","Секция","Наблюдалось"]);
        foreach(var row in rows)Write(new[]{"label","entity_name","entity_type","object_context","actual_value","expected_condition","qualification","authority","source_section","observed_at_utc"}.Select(key=>row?[key] is JsonObject or JsonArray?AdCursors.PythonSpaced(row[key]!,false):AdV2Endpoints.PythonText(row?[key])));return output.ToString();
    }
    static readonly JsonObject Templates = AdV2Store.Resource("control-templates");
    static readonly JsonObject Metadata=AdV2Store.Resource("control-context");
    internal static IEnumerable<(string Kind, string Field, JsonObject Template)> ControlTemplates() => Templates.Select(entry =>
    {
        var pair = entry.Key.Split(':');
        return (pair[0], pair[1], entry.Value!.AsObject());
    });

    internal static string? TextValue(JsonNode? value)
    {
        if(value is null)return null;if(value is JsonArray array)return array.Count>0?string.Join(", ",array.Select(n=>n?.ToString())):null;
        if(value is JsonObject obj)return obj.Text("source") is {} from&&obj.Text("destination") is {} to?from+" → "+to:Sli.Agent.Protocol.CanonicalJson.Serialize(obj,false);
        return AdInventoryRows.Bool(value) switch{true=>"Да",false=>"Нет",_=>value.ToString()};
    }
    static string? ValueCode(JsonNode? value)=>AdInventoryRows.Bool(value) switch{true=>"reports.boolean.yes",false=>"reports.boolean.no",_=>value?.GetValueKind()==System.Text.Json.JsonValueKind.String?"reports.values."+value.ToString():null};

    static string? FactSource(string kind, string field, JsonObject attrs) => (kind, field) switch
    {
        ("domain", "ldap_signing_requirement" or "ldap_channel_binding_requirement") when attrs.Text("ldap_policy_dc") is not null => "registry",
        ("domain_controller", "dc_patch") => "registry",
        ("domain_controller", "spooler_state") => "service_manager",
        ("replication_link", _) or ("domain_controller", "replication_state") => "replication_neighbors",
        ("domain_controller", _) when attrs.Text("dc_diagnostic_source") == "windows_dc" => field switch
        {
            "advertising_state" => "netlogon",
            "connectivity_state" => "ldap_root_dse",
            "services_state" => "service_manager",
            "netlogon_state" => "smb_shares",
            "sysvol_state" => "sysvol",
            "dns_state" => "dns_srv",
            _ => null
        },
        _ => null
    };

    internal static void SetObservedValue(JsonObject row, JsonNode? value, string prefix = "actual")
    {
        row[prefix + "_value"] = value?.DeepClone();
        row[prefix + "_text"] = Metadata["ENUM_LABELS"]?[value?.ToString() ?? ""]?.ToString() ?? TextValue(value);
        if (ValueCode(value) is {} code && AdPresentation.Message(code) is {} message)
        {
            if (row["presentation_messages"] is not JsonObject) row["presentation_messages"] = new JsonObject();
            row["presentation_messages"]![prefix + "_text"] = message;
        }
    }

    internal static void SetLabel(JsonObject row, JsonObject template)
    {
        row["label"] = template["label"]?.DeepClone();
        if (AdPresentation.Message("reports.v2.ad.infrastructure.controls." + template.Text("control_id") + ".label") is {} message)
        {
            if (row["presentation_messages"] is not JsonObject) row["presentation_messages"] = new JsonObject();
            row["presentation_messages"]!["label"] = message;
        }
    }

    static bool? MatchesCondition(string field, JsonNode? value, JsonObject attrs, DateTimeOffset observed, int passwordMaxAgeDays, int? functionalLevel)
    {
        if (value is null) return null;
        long? number = long.TryParse(value.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var integer) && integer >= 0 ? integer : null;
        TimeSpan? duration = TimeSpan.TryParseExact(value.ToString(), "c", CultureInfo.InvariantCulture, out var interval) && interval >= TimeSpan.Zero ? interval : null;
        return field switch
        {
            "password_min_length" => number is {} length ? length >= 14 : null,
            "password_history_length" => number is {} history ? history >= 24 : null,
            "password_min_age" => duration is {} minAge ? minAge.TotalDays >= 1 : null,
            "password_max_age" => duration is {} maxAge ? maxAge.TotalDays >= 1 && maxAge.TotalDays <= passwordMaxAgeDays : null,
            "password_properties" => number is {} properties ? (properties & 1) == 1 : null,
            "lockout_threshold" => number is {} threshold ? threshold is >= 1 and <= 5 : null,
            "lockout_duration" => duration is {} lockout ? lockout == TimeSpan.Zero || lockout.TotalMinutes >= 15 : null,
            "lockout_observation_window" => duration is {} window ? window.TotalMinutes >= 15 : null,
            "domain_mode" or "forest_mode" => number is >= 0 and <= 7 or 10 && functionalLevel is {} required && number <= required ? number == required : null,
            "operating_system" => AdComputerPosture.SupportEnd(value.ToString(), attrs.Text("operating_system_version")) is {} end
                && observed != default ? observed.Date <= end.Date : null,
            _ => null
        };
    }

    static readonly string[] FunctionalVersions = ["2000", "2003", "2003", "2008", "2008 R2", "2012", "2012 R2", "2016"];
    static readonly Regex ServerRelease = new(@"\bWindows (?:NT )?Server (2025|2022|2019|2016|2012 R2|2012|2008 R2|2008|2003(?: R2)?|2000)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    static int? HighestCommonLevel(IEnumerable<JsonNode?> controllers)
    {
        var maximums = controllers.Select(attrs => ServerRelease.Match(attrs.Text("operating_system") ?? "").Groups[1].Value.ToUpperInvariant() switch
        {
            "2025" => 10,
            "2022" or "2019" or "2016" => 7,
            "2012 R2" => 6,
            "2012" => 5,
            "2008 R2" => 4,
            "2008" => 3,
            "2003" or "2003 R2" => 2,
            "2000" => 0,
            _ => -1,
        }).ToArray();
        if (maximums.Length == 0 || maximums.Contains(-1)) return null;
        int lowestMaximum = maximums.Min();
        // Server 2025 only supports 2016 and newer functional levels.
        return lowestMaximum < 7 && maximums.Contains(10) ? null : lowestMaximum;
    }

    private static string DayForm(long days) => (days % 100, days % 10) switch
    {
        (>= 11 and <= 14, _) => "",
        (_, 1) => "_one",
        (_, >= 2 and <= 4) => "_few",
        _ => ""
    };

    static void AddFinding(JsonObject row, JsonObject attrs, JsonObject messages, int maxAgeDays, int? functionalLevel, string? kb)
    {
        string control = row.Text("control_id")!;
        string ObjectText(string? value) => string.IsNullOrWhiteSpace(value)
            ? "—" : new string(value.Trim().Where(c => !char.IsControl(c)).Take(253).ToArray());
        string ControllerName(string? value)
        {
            string name = ObjectText(value);
            const string ntds = "CN=NTDS Settings,";
            if (name.StartsWith(ntds, StringComparison.OrdinalIgnoreCase)) name = name[ntds.Length..];
            return name.StartsWith("CN=", StringComparison.OrdinalIgnoreCase) ? name[3..].Split(',', 2)[0] : name;
        }
        string domain = ObjectText(row.Text("domain_name"));
        string? ldapController = attrs.Text("ldap_policy_dc");
        string controller = ControllerName(attrs.Text("dns_host_name") ?? ldapController ?? row.Text("entity_name"));
        string name = row.Text("entity_type") switch
        {
            "password_policy" => domain,
            "domain_controller" => controller,
            "replication_link" when attrs.Text("source_dc") is {} source && attrs.Text("destination_dc") is {} destination =>
                $"{ControllerName(source)} → {ControllerName(destination)}",
            "replication_link" => string.Join(" → ", ObjectText(row.Text("entity_name")).Split([" -> ", " → "], StringSplitOptions.None).Select(ControllerName)),
            _ => ObjectText(row.Text("entity_name")),
        };
        string shortName = controller.Split('.', 2)[0];
        var arguments = Obj(new
        {
            name, domain, controller, shortName, days = maxAgeDays, value = row.Text("actual_value"),
            level = functionalLevel is null ? null : functionalLevel == 10 ? "2025" : FunctionalVersions[functionalLevel.Value],
        });
        if (kb is not null)
        {
            arguments["kb"] = kb;
            row["severity"] = "high";
        }
        bool dnsDomainKnown = Regex.IsMatch(domain, @"\A[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\z",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
        bool disabled = control == "password.lockout_threshold" && row.Text("actual_value") == "0";
        bool neverExpires = control == "password.maximum_age" && TimeSpan.TryParseExact(row.Text("actual_value"), "c",
            CultureInfo.InvariantCulture, out var age) && age == TimeSpan.Zero;
        long attempts = 0;
        bool exactMultiple = control == "password.lockout_threshold" && long.TryParse(row.Text("actual_value"), out attempts)
            && attempts is 10 or 15 or 20;
        if (exactMultiple) arguments["multiple"] = attempts / 5;
        foreach (string field in new[] { "finding", "threat", "action" })
        {
            string variant = (control, field) switch
            {
                ("domain.krbtgt", "finding") => DayForm(row.Int("actual_value")),
                ("dc.dns", "finding" or "action") when !dnsDomainKnown => "_without_domain",
                ("domain.ldap_signing" or "domain.ldap_channel_binding", "finding") when string.IsNullOrWhiteSpace(ldapController) => "_without_controller",
                ("password.lockout_threshold", "finding" or "threat") when disabled => "_disabled",
                ("password.lockout_threshold", "threat") when exactMultiple => "_multiple",
                ("password.maximum_age", "finding") when neverExpires => "_never",
                _ => "",
            };
            if (AdPresentation.Message($"reports.v2.ad.infrastructure.controls.{control}.{field}{variant}", arguments) is not { } message) continue;
            messages[field] = message;
            row[field] = message["text"]!.DeepClone();
        }
    }

    static void CertificateTemplateChecks(JsonObject attrs)
    {
        if (attrs["publishing_cas"] is not JsonArray { Count: > 0 }) return;
        if (attrs["write_trustees"] is JsonArray { Count: > 0 } writers)
            attrs["esc4"] = TextValue(writers);
        if (attrs["enroll_trustees"] is not JsonArray { Count: > 0 } enrollees ||
            attrs["extended_key_usage"] is not JsonArray usages) return;

        string? trustees = TextValue(enrollees);
        bool unrestricted = usages.Count == 0 || usages.Any(oid => oid?.ToString() == "2.5.29.37.0");
        bool clientAuth = unrestricted || usages.Any(oid => oid?.ToString() is
            "1.3.6.1.5.5.7.3.2" or "1.3.6.1.4.1.311.20.2.2" or "1.3.6.1.5.2.3.4");
        if (clientAuth && (attrs.Int("certificate_name_flags") & 1) != 0 &&
            attrs["enrollment_flags"] is not null && (attrs.Int("enrollment_flags") & 2) == 0 &&
            attrs["ra_signatures"] is not null && attrs.Int("ra_signatures") == 0)
            attrs["esc1"] = trustees;
        if (unrestricted) attrs["esc2"] = trustees;
        if (usages.Any(oid => oid?.ToString() == "1.3.6.1.4.1.311.20.2.1")) attrs["esc3"] = trustees;
    }

    public static List<JsonObject> Compose(IReadOnlyList<JsonObject> entities, JsonObject parameters, int? passwordMaxAgeDays = null,
        IReadOnlyDictionary<int, DcPatchLevel>? patchLevels = null)
    {
        int days = Math.Min(passwordMaxAgeDays ?? 365, 365);
        var rows = new List<JsonObject>();
        var controllers = entities.Where(entity => entity.Text("entity_type") == "ad_computer"
                && entity.Text("source_section") == "domain_health")
            .Select(entity => (Entity: entity, Attributes: JsonNode.Parse(entity.Text("record")!)?["attributes"]))
            .Where(controller => controller.Attributes.Text("infrastructure_role") == "domain_controller")
            .ToLookup(controller => controller.Entity.Int("domain_id"));
        var domains = entities.Where(entity => entity.Text("entity_type") == "domain")
            .GroupBy(entity => entity.Int("domain_id"))
            .ToDictionary(group => group.Key, group => group.First());
        var forestNames = domains.ToDictionary(pair => pair.Key,
            pair => JsonNode.Parse(pair.Value.Text("record")!)?["attributes"].Text("forest_name"));
        var forests = forestNames.Where(pair => !string.IsNullOrWhiteSpace(pair.Value))
            .ToLookup(pair => pair.Value!, pair => pair.Key, StringComparer.OrdinalIgnoreCase);
        var domainLevels = controllers.ToDictionary(group => group.Key, group => HighestCommonLevel(group.Select(dc => dc.Attributes)));
        var forestLevels = forests.ToDictionary(group => group.Key, group => group.Any(domain => !controllers.Contains(domain))
            ? null : HighestCommonLevel(group.SelectMany(domain => controllers[domain]).Select(dc => dc.Attributes)), StringComparer.OrdinalIgnoreCase);
        foreach (var entity in entities)
        {
            var record = JsonNode.Parse(entity.Text("record")!)!; var attrs = record["attributes"]!.AsObject(); string kind = entity.Text("entity_type")!;
            if (kind == "certificate_template") CertificateTemplateChecks(attrs);
            if (kind == "ad_computer") {if(entity.Text("source_section")!="domain_health"||attrs.Text("infrastructure_role")!="domain_controller")continue;kind="domain_controller";}
            const string ntds = "CN=NTDS Settings,CN=";
            string? dcHost = kind == "domain_controller" && attrs.Text("distinguished_name") is { } dn
                && dn.StartsWith(ntds, StringComparison.OrdinalIgnoreCase) ? dn[ntds.Length..].Split(',', 2)[0] : null;
            var candidates = dcHost is null ? [] : controllers[entity.Int("domain_id")].Where(controller =>
                (controller.Attributes.Text("dns_host_name")?.Split('.')[0] ?? controller.Entity.Text("display_name")?.Split('.')[0])
                    ?.Equals(dcHost, StringComparison.OrdinalIgnoreCase) == true).ToArray();
            var canonical = candidates.Length == 1 ? candidates[0].Attributes as JsonObject : null;
            foreach (var (templateKind, field, template) in ControlTemplates())
            {
                if (templateKind != kind || !attrs.ContainsKey(field)) continue;
                if (canonical?.ContainsKey(field) == true) continue;
                var patch = field == "dc_patch" ? DcPatchLevel.Evaluate(attrs[field] as JsonObject, patchLevels ?? DcPatchLevel.Shipped) : default;
                var actual = field == "dc_patch" ? JsonValue.Create(patch.Fact) : attrs.Text(field) == "not_collected" ? null : attrs[field];
                string? value = actual?.ToString();
                var domainId = entity.Int("domain_id");
                int? functionalLevel = field switch
                {
                    "domain_mode" => domainLevels.GetValueOrDefault(domainId),
                    "forest_mode" when forestNames.GetValueOrDefault(domainId) is { Length: > 0 } forest => forestLevels.GetValueOrDefault(forest),
                    "forest_mode" when domains.Count == 1 => domainLevels.GetValueOrDefault(domainId),
                    _ => null,
                };
                string qualification = template.Text("authority") == "not_defined" ? "policy_not_defined" : field switch
                {
                    "krbtgt_password_days" => int.TryParse(value, out int age) && age >= 0
                        ? age > 180 ? "failed" : "passed" : "not_evaluated",
                    "spooler_state" => value switch { "running" => "failed", "stopped" => "passed", _ => "not_evaluated" },
                    "dc_patch" => patch.Result,
                    "ldap_signing_requirement" => value == "require_signing" ? "passed" : value == "not_required" ? "failed" : "not_evaluated",
                    "ldap_channel_binding_requirement" => value == "always" ? "passed" : value is "when_supported" or "never" ? "failed" : "not_evaluated",
                    "last_replication_result" or "consecutive_failure_count" =>
                        long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var code)
                            ? code == 0 ? "passed" : "failed" : "not_evaluated",
                    "replication_state" when kind == "domain_controller" =>
                        value == "single_controller" ? "passed" : "not_evaluated",
                    "last_replication_success_utc" => AdInventoryRows.Date(actual) is {} stamp ? entity.Time("observed_at_utc") - stamp > TimeSpan.FromHours(24) ? "failed" : "passed" : "not_evaluated",
                    "password_min_length" or "password_history_length" or "password_min_age" or "password_max_age" or "password_properties"
                    or "lockout_threshold" or "lockout_duration" or "lockout_observation_window"
                    or "domain_mode" or "forest_mode" or "operating_system" => MatchesCondition(field, actual, attrs, AdInventoryRows.Date(entity["observed_at_utc"]) ?? default, days, functionalLevel)
                        switch { true => "passed", false => "failed", _ => "not_evaluated" },
                    _ => string.IsNullOrEmpty(value) || new[] { "unknown", "unavailable", "timeout", "not_collected", "not_evaluated", "partial" }.Contains(value.ToLowerInvariant()) ? "not_evaluated" : value.Equals("passed", StringComparison.OrdinalIgnoreCase) ? "passed" : "failed"
                };
                if (qualification == "policy_not_defined" && actual is null) continue;
                var row = (JsonObject)template.DeepClone();
                if (field == "dc_patch")
                {
                    if (patch.Requirement is not null && patch.Level is { Kb: { } kb, Source: { } url })
                    {
                        row["expected_condition"] = patch.Requirement;
                        string excerpt = $"OS Build {attrs[field]!["build"]}.{patch.Level.MinimumUbr}";
                        row["basis"] = Obj(new { source = "microsoft", title = $"Microsoft {kb}", url, excerpt });
                    }
                    else row.Remove("basis");
                }
                row["row_id"] = entity.Int("entity_id").ToString(CultureInfo.InvariantCulture) + ":" + template.Text("control_id");
                foreach (string key in new[] { "entity_id", "domain_id", "domain_name", "source_section", "observed_at_utc" }) row[key] = entity[key]?.DeepClone();
                if (field is "krbtgt_password_days" or "spooler_state")
                    row["observed_at_utc"] = entity[field + "_at"]?.DeepClone();
                if (field == "dc_patch" && entity["dc_patch_checked_at"] is { } checkedAt) row["observed_at_utc"] = checkedAt.DeepClone();
                row["entity_type"] = kind; row["entity_name"] = entity["display_name"]?.DeepClone();
                if (dcHost is not null)
                {
                    row["entity_name"] = dcHost;
                    row["entity_id"] = candidates.Length == 1 ? candidates[0].Entity["entity_id"]?.DeepClone() : null;
                }
                if (kind == "password_policy" && domains.TryGetValue(domainId, out var domainEntity)) row["domain_entity_id"] = domainEntity.Int("entity_id");
                SetObservedValue(row, actual);
                row["qualification"] = qualification; row["authority_text"] = template.Text("authority") switch { "collector_diagnostic" => "Проверка контроллера", "report_rule_v1" => "Правило отчёта", "cis" or "microsoft" => row["basis"].Text("title"), _ => "Политика организации не задана" };
                var context=new JsonObject();foreach(var node in Metadata["_CONTROL_CONTEXT_FIELDS"]?[kind] as JsonArray??[]){string key=node!.ToString();if(attrs[key] is not null)context[key]=attrs[key]!.DeepClone();}row["object_context"]=context;
                row["context"] = Array(context.Select(p=>
                {var item=Obj(new{code=p.Key,label=Metadata["CONTEXT_LABELS"]?.Text(p.Key)??p.Key,value=TextValue(p.Value)});var messages=new JsonObject();if(AdPresentation.Message("reports.v2.ad.infrastructure.context_labels."+p.Key) is {} label)messages["label"]=label;if((AdInventoryRows.Bool(p.Value) is not null||p.Key is "trust_type" or "trust_direction")&&ValueCode(p.Value) is {} code&&AdPresentation.Message(code) is {} msg)messages["value"]=msg;if(messages.Count>0)item["presentation_messages"]=messages;return item;}));
                if(row.Text("expected_condition")=="Сборщик должен вернуть passed")row["expected_condition"]="Проверка репликации должна завершиться успешно";
                bool unset=row.Text("authority")=="not_defined",zero=row.Text("control_id") is "replication.result_code" or "replication.consecutive_failures";
                var messages= row["presentation_messages"] as JsonObject ?? new();foreach(var(target,code)in new[]{("label","controls."+row.Text("control_id")+".label"),("expected_condition","controls."+(unset?"policy_unset":zero?"zero.expected":row.Text("control_id")+".expected")),("authority_text","authority."+row.Text("authority"))})if(AdPresentation.Message("reports.v2.ad.infrastructure."+code) is {} message)messages[target]=message;
                if (field is "krbtgt_password_days" or "spooler_state" && value is not null)
                {
                    string key = field == "krbtgt_password_days"
                        ? "domain.krbtgt.days" + (value == "1" ? "_single" : DayForm(row.Int("actual_value")))
                        : "dc.spooler." + value;
                    var fact = AdPresentation.Message("reports.v2.ad.infrastructure.controls." + key, Obj(new { value }))!;
                    messages["actual_text"] = fact;
                    row["actual_text"] = fact["text"]!.DeepClone();
                }
                if (field == "password_max_age")
                {
                    row["expected_condition"] = $"1–{days} дней";
                    messages["expected_condition"] = AdPresentation.Message("reports.v2.ad.infrastructure.controls.password.maximum_age.expected", Obj(new { days }));
                }
                if (unset) messages.Remove("expected_condition");
                if (functionalLevel is {} level)
                {
                    string version = level == 10 ? "2025" : FunctionalVersions[level];
                    row["expected_condition"] = $"Windows Server {version}";
                    messages.Remove("expected_condition");
                }
                if (kind == "certificate_template")
                {
                    var fact = AdPresentation.Message($"reports.v2.ad.infrastructure.controls.{row.Text("control_id")}.fact", Obj(new { trustees = value }))!;
                    // AD State reads string facts from actual_value, including on export.
                    foreach (var target in new[] { "actual_value", "actual_text", "finding" })
                    {
                        messages[target] = fact.DeepClone();
                        row[target] = fact["text"]!.DeepClone();
                    }
                }
                else if (qualification == "failed") AddFinding(row, attrs, messages, days, functionalLevel, patch.Level?.Kb);
                if (field == "dns_state" && (qualification is "passed" or "failed"))
                {
                    var message = AdPresentation.Message($"reports.v2.ad.infrastructure.controls.dc.dns.fact.{qualification}")!;
                    messages["actual_text"] = message;
                    row["actual_text"] = message["text"]!.DeepClone();
                }
                if (qualification is "passed" or "failed" && FactSource(kind, field, attrs) is { } source &&
                    AdPresentation.Message("reports.v2.ad.infrastructure.sources." + source) is { } sourceMessage)
                {
                    row["fact_source"] = sourceMessage["text"]?.DeepClone();
                    messages["fact_source"] = sourceMessage;
                }
                if(messages.Count>0 && messages.Parent is null)row["presentation_messages"]=messages;
                string view = parameters.Text("view") ?? "overview";
                if (view == "risks" && qualification != "failed" || view is not ("risks" or "overview") && template.Text("category") != view) continue;
                if (parameters.Text("qualification") is {} selected && selected != qualification || parameters.Text("entity_type") is {} entityType && entityType != kind) continue;
                if(parameters.Text("row_id") is {} rowId&&rowId!=row.Text("row_id"))continue;
                if (parameters.Text("q") is {} query)
                {
                    string? objectName = kind == "password_policy" ? entity.Text("domain_name") : row.Text("entity_name");
                    var labelKey = "reports.v2.ad.infrastructure.controls." + row.Text("control_id") + ".label";
                    var englishLabel = Reporting.V2.ReportPresentation.English.GetValueOrDefault(labelKey);
                    var russianLabel = Reporting.V2.ReportPresentation.Russian.GetValueOrDefault(labelKey);
                    if (!new[] { row.Text("label"), englishLabel, russianLabel, objectName, row.Text("actual_text"), row.Text("control_id") }
                        .Any(text => text?.Contains(query, StringComparison.OrdinalIgnoreCase) == true)) continue;
                }
                rows.Add(row);
            }
        }
        return rows.OrderBy(r=>r.Text("qualification") switch{"failed"=>0,"not_evaluated"=>1,"policy_not_defined"=>2,"passed"=>3,_=>9}).ThenBy(r=>r.Text("entity_name"),StringComparer.Ordinal).ThenBy(r=>r.Text("label"),StringComparer.Ordinal).ToList();
    }
}
