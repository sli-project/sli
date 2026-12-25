using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Sli.Server.Domains;

namespace Sli.Server.Problems;

public static class ProblemPresentation
{
    private static readonly Lazy<Dictionary<string, string>> Ru = new(() => Catalog("ru"));
    private static readonly Lazy<Dictionary<string, string>> En = new(() => Catalog("en"));
    private static Dictionary<string, string> Catalog(string locale)
    {
        using var stream = typeof(ProblemPresentation).Assembly.GetManifestResourceStream("Sli.Server.Access.Administration.server." + locale + ".json")!;
        return JsonSerializer.Deserialize<Dictionary<string, string>>(stream)!;
    }
    public static JsonObject Message(string code, string language = "", JsonObject? parameters = null)
    {
        var catalog = DomainHttp.SelectEnglish(language) ? En.Value : Ru.Value;
        var alternate = DomainHttp.SelectEnglish(language) ? Ru.Value : En.Value; parameters ??= new();
        string text = catalog.GetValueOrDefault(code) ?? alternate.GetValueOrDefault(code) ?? code;
        if (code is "security.problems.presentation.t109.agent-tamper.what" or
            "security.problems.presentation.t109.agent-tamper.what_with_actor") {
            if (parameters["computer"] is null) text = text.Replace(" на {computer}", "").Replace(" on {computer}", "");
            if (parameters["time"] is null) text = text.Replace(" в {time}", "").Replace(" at {time}", "");
        }
        if (code is "security.problems.presentation.kerberoasting_what" or "security.problems.presentation.asrep_what") {
            if (parameters["source"] is null) text = text.Replace(", запрос с {source}", "").Replace(", requested from {source}", "")
                .Replace(" с {source}", "").Replace(" from {source}", "");
            if (parameters["time"] is null) text = text.Replace(" в {time}", "").Replace(" at {time}", "");
            if (parameters["minutes"] is null) text = text.Replace(" за {minutes} мин", "").Replace(" in {minutes} min", "");
            if (parameters["count"] is null) text = text.Replace("{count} ", "");
        }
        text = Render(text, parameters);
        return new() { ["code"] = code, ["params"] = parameters, ["text"] = text };
    }
    internal static string Render(string text, JsonObject parameters)
    {
        // A clause with an absent fact must not turn into a claim about an unnamed object.
        text = string.Concat(Regex.Split(text, @"(?<=[.!?;])\s+").Where(clause =>
            Regex.Matches(clause, @"\{([^{}]+)\}").All(match =>
                parameters[match.Groups[1].Value] is {} node && !string.IsNullOrWhiteSpace(node.ToString()))).Select(clause => clause + " ")).Trim();
        text = Regex.Replace(text, @"\{([^{}]+)\}", match => parameters[match.Groups[1].Value]?.ToString() ?? "");
        return text;
    }

    internal static string RuleMessageCode(string rule, string suffix)
    {
        string id = rule.StartsWith("semantic.", StringComparison.Ordinal) ? rule[9..] : rule;
        string prefix = "security.problems.presentation.";
        string direct = prefix + id + "." + suffix;
        if (Ru.Value.ContainsKey(direct) || En.Value.ContainsKey(direct)) return direct;
        string? legacy = id switch {
            "qw.password-spray" => suffix is "why" or "next" ? "password" : "spray",
            "qw.password-brute-force" => suffix is "why" or "next" ? "password" : "brute",
            "qw.disabled-account-logon" => suffix is "why" or "next" ? "password" : "disabled",
            "qw.account-watch" => "watch", "qw.account-decoy" => "decoy", "qw.file-decoy" => "file_decoy",
            "qw.file-acl-broad-write" => "file_acl_broad",
            "security.audit_controls_changed" => "audit",
            "security.privileged_group_member_added" => "privileged_group",
            "security.scheduled_task_created" => "scheduled_task",
            "security.dc_scheduled_task_created" => "dc_scheduled_task",
            "security.dc_service_installed" => "dc_service_installed",
            _ => Semantic.Detections.IdentityAttacks.Rules.GetValueOrDefault(id)
        };
        if (legacy is not null) {
            string key = prefix + legacy + "_" + (legacy == "file_acl_broad" && suffix == "why" ? "what" : suffix);
            return Ru.Value.ContainsKey(key) || En.Value.ContainsKey(key) ? key : rule;
        }
        if (id.StartsWith("qw.", StringComparison.Ordinal)) {
            string precursor = prefix + "t109." + id[3..] + "." + suffix;
            if (Ru.Value.ContainsKey(precursor) || En.Value.ContainsKey(precursor)) return precursor;
        }
        return rule;
    }
    internal static bool HasRuleMessage(string rule, string suffix, string language) =>
        (DomainHttp.SelectEnglish(language) ? En.Value : Ru.Value).ContainsKey(RuleMessageCode(rule, suffix));

    private static readonly Dictionary<string, string> RuleNames = new() {
        [Semantic.Detections.WorkstationLocalAdmin.Finding] = "workstation_local_admin",
        ["semantic.qw.password-spray"] = "password_spray", ["semantic.qw.password-brute-force"] = "password_brute",
        ["semantic.qw.disabled-account-logon"] = "disabled_logon", ["semantic.qw.account-decoy"] = "account_decoy",
        ["semantic.qw.account-watch"] = "account_watch", ["semantic.qw.file-decoy"] = "file_decoy",
        ["semantic.qw.file-ransom"] = "file_ransom", ["semantic.qw.file-acl-broad-write"] = "file_acl",
        ["semantic.qw.nps-denials"] = "nps_denials", ["semantic.security.audit_controls_changed"] = "audit_controls_changed",
        ["semantic.security.privileged_group_member_added"] = "privileged_group_member_added",
        ["semantic.security.scheduled_task_created"] = "scheduled_task_created",
        ["semantic.security.dc_scheduled_task_created"] = "scheduled_task_created"
    };

    internal static string RuleQualityNameCode(string rule, string fallback) =>
        "reports.v2.security.rule-quality.names." + RuleNames.GetValueOrDefault(rule, fallback);

    internal static JsonObject? KnownRuleName(string rule, string language)
    {
        if (RuleNames.ContainsKey(rule)) return Message(RuleQualityNameCode(rule, "unknown"), language);
        string code = RuleMessageCode(rule, "rule");
        var catalog = DomainHttp.SelectEnglish(language) ? En.Value : Ru.Value;
        return catalog.ContainsKey(code) ? Message(code, language) : null;
    }

    internal static string[] SearchRules(string search, string language)
    {
        const string prefix = "security.problems.presentation.";
        var catalog = DomainHttp.SelectEnglish(language) ? En.Value : Ru.Value;
        // Presentation keys (notably t109.*) are not the codes stored on findings.
        var rules = Semantic.Detections.DcAuditEvents.Rules.Keys
            .Concat(Semantic.Detections.AttackPrecursors.Rules)
            .Concat(Semantic.Detections.IdentityAttacks.Rules.Keys)
            .Append("qw.password-success").Append("security.dc_service_installed")
            .Select(id => "semantic." + id).Concat(RuleNames.Keys).Distinct();
        bool Match(string key) => catalog.TryGetValue(key, out var title) && title.Contains(search, StringComparison.OrdinalIgnoreCase);
        return rules.Where(rule => Match(RuleMessageCode(rule, "title")) || Match(RuleMessageCode(rule, "rule")) ||
            rule == "semantic.qw.password-brute-force" && (Match("problems.queue.bruteSuccessTitle") ||
                Match(prefix + "guess_address_title") || Match("problems.queue.sprayTitle")) ||
            rule == "semantic.qw.password-spray" && Match("problems.queue.sprayTitle")).ToArray();
    }

    internal static string? PresentationCode(string ruleCode) => ruleCode switch {
        "semantic.security.audit_controls_changed" => "audit_policy_changed",
        "semantic.security.privileged_group_member_added" => "privileged_group",
        "semantic.security.scheduled_task_created" => "scheduled_task",
        "semantic.qw.security-log-cleared" => "eventlog_cleared",
        "semantic.qw.password-spray" => "password_spray", "semantic.qw.password-brute-force" => "password_brute",
        "semantic.qw.disabled-account-logon" => "password_disabled", "semantic.qw.account-watch" => "account_watch_activity",
        "semantic.qw.account-decoy" => "account_decoy_used", "semantic.qw.file-decoy" => "file_decoy_touched",
        "semantic.qw.file-acl-broad-write" => "file_acl_broad_write", "" => null, var rule => rule };

    internal static bool CatalogDetection(string rule) => rule is "semantic.qw.privileged-group-addition" or "semantic.qw.security-log-cleared" or "semantic.qw.audit-disabled"
        or "semantic.qw.dcsync" or "semantic.qw.new-account-admin";
    private static bool IsAddressGroup(JsonNode? facts) =>
        ProblemJson.Bool(facts?["source_attack"]) || ProblemJson.Bool(facts?["guess_address_group"]);

    private static JsonArray AttackAddresses(JsonObject finding, JsonNode? facts, JsonNode? aliases)
    {
        var present = ProblemJson.Array(facts?["address_members"] ?? facts?["addresses"] ?? aliases?["addresses"])
            .Select(ProblemJson.Text).Append(ProblemJson.Text(facts?["source"]));
        var observed = IsAddressGroup(facts) ? Enumerable.Empty<string>()
            : ProblemJson.Array(finding["queue_attack_addresses"]).Select(ProblemJson.Text);
        var addresses = observed.Concat(present)
            .Select(Address).OfType<string>().Distinct(StringComparer.Ordinal).Take(200).ToArray();
        if (addresses.Length == 0 && !IsAddressGroup(facts) && Address(ProblemJson.Text(finding["source"])) is { } source)
            addresses = [source];
        return new JsonArray(addresses.Select(value => (JsonNode?)JsonValue.Create(value)).ToArray());

        static string? Address(string value) => (value.Contains('.') || value.Contains(':')) && System.Net.IPAddress.TryParse(value, out var ip)
                && !System.Net.IPAddress.IsLoopback(ip) && !ip.Equals(System.Net.IPAddress.Any) && !ip.Equals(System.Net.IPAddress.IPv6Any)
                ? ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4().ToString() : ip.ToString() : null;
    }

    private static JsonArray AttackAccounts(JsonNode? facts, JsonNode? aliases, string language)
    {
        var names = ProblemJson.Array(facts?["accounts"] ?? aliases?["accounts"])
            .Select(ProblemJson.Text).Prepend(ProblemJson.Text(facts?["account"]))
            .Select(name => DisplayAccount(name, language)).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase);
        return new JsonArray(names.Select(name => (JsonNode?)JsonValue.Create(name)).ToArray());
    }

    internal static bool IsDcCatalogFinding(string rule) => rule is "semantic.security.dc_scheduled_task_created" or "semantic.security.dc_service_installed";
    internal static bool IsCanonicalActionFinding(string rule) => rule is "semantic.security.audit_controls_changed"
        or "semantic.security.privileged_group_member_added" or "semantic.security.scheduled_task_created";
    internal static bool IsSigmaProcessFinding(string rule) => rule.StartsWith("semantic.sigma.", StringComparison.Ordinal)
        && Semantic.SemanticProduction.IsSigmaProcessRule(rule[15..]);
    internal static bool IsPasswordFinding(string rule) => rule is "semantic.qw.password-brute-force" or "semantic.qw.password-spray";

    internal static string? DisplayAccount(string? name, string language, int limit = 256)
    {
        name = name?.Trim();
        if (name is null or "" or "-" or "—") return null;
        name = DecodeAccountName(name);
        if (ProblemRepository.Sid(name) is not null || Guid.TryParse(name, out _) ||
            Regex.IsMatch(name, @"\A(?:CN|OU|DC)=.+,", RegexOptions.IgnoreCase) || Regex.IsMatch(name, @"%%[0-9]{4,}")) return null;
        return IsUnreadableAccountName(name) ? ProblemJson.Text(Message("problems.queue.unreadableAccount", language)["text"])
            : string.Concat(name.EnumerateRunes().Take(limit).Select(rune => rune.ToString()));
    }

    internal static string DecodeAccountName(string name) =>
        Regex.Replace(name, @"\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8}))", match =>
        {
            var shortEscape = match.Groups[1];
            if (shortEscape.Success) return ((char)int.Parse(shortEscape.Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture)).ToString();
            return int.TryParse(match.Groups[2].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var value) &&
                Rune.TryCreate(value, out var rune) ? rune.ToString() : "\uFFFD";
        });
    internal static bool IsUnreadableAccountName(string name) =>
        name.All(c => c == '?') || name.EnumerateRunes().Any(rune => rune.Value == 0xfffd ||
            Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format) || Regex.IsMatch(name,
            @"\\[uU][0-9a-fA-F]|^[Ïï]»¿|(?:§[\u00C0-\u00FF]){2}|(?:[РС][\u0400-\u045f\u2010-\u203f]){2}|(?:[ÐÑ][\u0080-\u00bf\u2010-\u203f]){2}|[ÃÂ][\u0080-\u00bf]");

    private static bool MultiAddressSpray(JsonObject finding) =>
        ProblemJson.Text(finding["rule_code"]) == "semantic.qw.password-spray" &&
        ProblemJson.Bool(finding["presentation_facts"]?["campaign"]) &&
        ProblemJson.Long(finding["presentation_facts"]?["address_count"]) > 1;

    private static string? CampaignSpan(JsonNode? facts, string language)
    {
        if (!ProblemJson.Bool(facts?["campaign"]) ||
            !DateTimeOffset.TryParse(ProblemJson.Text(facts?["first"]), CultureInfo.InvariantCulture, DateTimeStyles.None, out var first) ||
            !DateTimeOffset.TryParse(ProblemJson.Text(facts?["last"]), CultureInfo.InvariantCulture, DateTimeStyles.None, out var last) ||
            last < first) return null;
        var duration = last - first;
        string unit = duration.TotalHours >= 1 ? "hours" : duration.TotalMinutes >= 1 ? "minutes" : "seconds";
        return ProblemJson.Text(Message("security.problems.presentation.campaign_span." + unit, language,
            new() { ["hours"] = (int)duration.TotalHours, ["minutes"] = duration.Minutes, ["seconds"] = duration.Seconds })["text"]);
    }

    private static string PasswordQuantity(string noun, JsonNode count, string language, bool groupDigits = false)
    {
        long number = ProblemJson.Long(count);
        string form = DomainHttp.SelectEnglish(language) ? number == 1 ? "one" : "other" : (number % 100, number % 10) switch
        {
            (>= 11 and <= 14, _) => "many",
            (_, 1) => "one",
            (_, >= 2 and <= 4) => "few",
            _ => "many"
        };
        var displayCount = groupDigits
            ? JsonValue.Create(number.ToString("N0", CultureInfo.GetCultureInfo(DomainHttp.SelectEnglish(language) ? "en-US" : "ru-RU")))
            : count.DeepClone();
        return ProblemJson.Text(Message($"security.problems.presentation.quantity.{noun}.{form}", language,
            new() { ["count"] = displayCount })["text"]);
    }

    internal static readonly string[] SourceRoles = ["source", "source_host", "source_ip"];

    internal static bool IsSourceComputer(JsonObject finding, string computer)
    {
        bool Matches(JsonNode? value)
        {
            string source = ProblemJson.Text(value).Trim();
            if (source.Length == 0) return false;
            if (computer.Equals(source, StringComparison.OrdinalIgnoreCase)) return true;
            if (System.Net.IPAddress.TryParse(computer, out var address))
                return System.Net.IPAddress.TryParse(source, out var other) && address.Equals(other);
            return !System.Net.IPAddress.TryParse(source, out _) &&
                computer.Split('.', 2)[0].Equals(source.Split('.', 2)[0], StringComparison.OrdinalIgnoreCase);
        }
        return Matches(finding["source"]) || ProblemJson.Array(finding["entities"]).OfType<JsonObject>()
            .Any(e => SourceRoles.Contains(e.Text("entity_role")) && Matches(e["display_name"]));
    }

    private static string AuditSettings(JsonArray settings, string language)
    {
        const string prefix = "security.problems.presentation.";
        var catalog = DomainHttp.SelectEnglish(language) ? En.Value : Ru.Value;
        var names = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (var item in settings) {
            string guid = ProblemJson.Text(item?["guid"]).Trim('{', '}', ' ').ToLowerInvariant();
            string key = ProblemJson.Text(item?["category"]).TrimStart('%');
            if (guid.Length == 36 && guid.StartsWith("0cce", StringComparison.Ordinal)
                && guid.EndsWith("-69ae-11d9-bed3-505054503030", StringComparison.Ordinal)) {
                string suffix = guid[4..8] == "9215" ? "logon" : guid[4..8];
                if (catalog.ContainsKey(prefix + "audit_category." + suffix)) key = suffix;
            }
            if (catalog.TryGetValue(prefix + "audit_category." + key, out string? name))
                names.TryAdd(guid.Length == 0 ? key : guid, name);
        }
        string list = string.Join(", ", names.Values.Take(5));
        return names.Count <= 5 ? list : list + " " + Message(prefix + "t109.audit-disabled.more",
            language, new() { ["count"] = names.Count - 5 })["text"];
    }

    internal static JsonObject RuleParameters(JsonObject finding, ProblemAccess? access = null, string language = "") =>
        RuleParameters(finding, access is null || access.Fields("identity_basic"), access is null || access.Fields("technical"), language);

    private static JsonObject RuleParameters(JsonObject finding, bool identity, bool technical, string language)
    {
        var parameters = new JsonObject();
        string? Name(JsonNode? value) {
            string raw = ProblemJson.Text(value).Trim();
            return raw is "" or "-" or "—" ? null : ProblemJson.Text(finding["identity_context"]?["principals"]?[raw]?["label"]) is { Length: > 0 } label ? label :
                Regex.IsMatch(raw, @"\A(?:sid:(?:[^:]+:)*)?S-1-", RegexOptions.IgnoreCase) ? null : raw[..Math.Min(raw.Length, 2048)];
        }
        if (identity) {
            parameters["actor"] = Name(finding["identity_context"]?["actor"]?["label"] ?? finding["actor"] ?? finding["presentation_facts"]?["actor"]);
            if (finding.Text("rule_code") is "semantic.security.dc_scheduled_task_created" or "semantic.security.scheduled_task_created")
                parameters["actor"] = Name(finding["presentation_facts"]?["actor"]) ?? parameters["actor"]?.DeepClone();
            parameters["account"] = Name(finding["presentation_facts"]?["account"] ?? finding["account"] ?? finding["target"]);
            parameters["target"] = Name(finding["target"]);
            if (finding.Text("rule_code") == Semantic.Detections.WorkstationLocalAdmin.Finding)
            {
                string actor = ProblemJson.Text(finding["actor"]);
                if (parameters["actor"] is null && ProblemRepository.Sid(actor) is { } actorSid)
                    parameters["actor"] = Name(finding["_queue_names"]?[actor]) ?? (technical ? actorSid : "—");
                string member = ProblemJson.Text(finding["target"]);
                parameters["member"] = Name(finding["_queue_names"]?[member]) ?? Name(finding["target"]);
                if (parameters["member"] is null && ProblemRepository.Sid(member) is { } memberSid)
                    parameters["member"] = technical ? memberSid : "—";
            }
            if (finding.Text("rule_code") == "semantic.qw.dc-user-audit-changed"
                && finding["target"]?.ToString() is { } sid && ProblemRepository.Sid(sid) is not null)
                parameters["target"] ??= Name(finding["_queue_names"]?[sid]);
            if (IsPasswordFinding(ProblemJson.Text(finding["rule_code"]))) {
                parameters["account"] = DisplayAccount((string?)parameters["account"], language);
                parameters["target"] = DisplayAccount((string?)parameters["target"], language);
            }
            var hosts = ProblemJson.Array(finding["evidence"]).OfType<JsonObject>().Select(e => Name(e["hostname"])).Where(h => h is not null).Distinct().ToArray();
            parameters["computer"] = Name(finding["computer"] ?? finding["hostname"] ?? finding["presentation_facts"]?["computer"]) ?? (hosts.Length == 1 ? hosts[0] : null);
            if (parameters["computer"] is null && ProblemJson.Text(finding["rule_code"]).StartsWith("semantic.qw.agent-", StringComparison.Ordinal)) parameters["computer"] = Name(finding["target"]);
            if (technical && (finding.Text("rule_code") == Semantic.Detections.WorkstationLocalAdmin.Finding || IsDcCatalogFinding(ProblemJson.Text(finding["rule_code"])) || IsSigmaProcessFinding(ProblemJson.Text(finding["rule_code"]))))
                parameters["computer"] ??= Name(finding["source"]);
            if (!technical && parameters["computer"] is { } computer && IsSourceComputer(finding, computer.ToString()))
                parameters["computer"] = null;
            parameters["host"] = parameters["computer"]?.DeepClone();
            if (CatalogDetection(ProblemJson.Text(finding["rule_code"])) || ProblemJson.Text(finding["rule_code"]) == "semantic.security.audit_controls_changed") {
                var facts = finding["presentation_facts"];
                parameters["actor"] = facts is null ? Name(finding["identity_context"]?["actor"]?["label"] ?? finding["actor"]) : Name(facts["actor"]);
                parameters["member"] = Name(facts?["member"]) ?? Name(facts?["member_dn_label"]);
                parameters["group"] = Name(facts?["group"]);
                if (finding.Text("rule_code") == "semantic.qw.new-account-admin") {
                    parameters["creator"] = Name(facts?["creator"]);
                    parameters["created"] = facts?["created"]?.DeepClone();
                }
                if (finding.Text("rule_code") == "semantic.qw.dcsync") parameters["rights"] = Name(facts?["rights"]);
                parameters["category"] = Name(facts?["category"]);
                string category = ProblemJson.Text(facts?["category_id"]);
                string categoryCode = "security.problems.presentation.audit_category." + category;
                if ((DomainHttp.SelectEnglish(language) ? En.Value : Ru.Value).ContainsKey(categoryCode))
                    parameters["category"] = Message(categoryCode, language)["text"]?.DeepClone();
                if (facts?["audit_settings"] is JsonArray settings && AuditSettings(settings, language) is { Length: > 0 } list)
                    parameters["category"] = list;
                parameters["account"] = null;
                if (Name(facts?["computer"]) is { } catalogComputer)
                    parameters["computer"] = technical || !IsSourceComputer(finding, catalogComputer) ? catalogComputer : null;
            }
        }
        var source = finding["presentation_facts"]?["source"] ?? finding["source"];
        if (technical && !MultiAddressSpray(finding) && !Regex.IsMatch(ProblemJson.Text(source), @"\A\d+\z")) parameters["source"] = Name(source);
        bool guessing = ProblemJson.Text(finding["rule_code"]) == "semantic.qw.password-brute-force" &&
            !ProblemJson.Bool(finding["presentation_facts"]?["password_success"]);
        parameters["count"] = (guessing ? finding["occurrence_count"] : finding["presentation_facts"]?["count"])?.DeepClone() ??
            finding["presentation_facts"]?["count"]?.DeepClone() ?? finding["occurrence_count"]?.DeepClone() ?? finding["evidence_count"]?.DeepClone();
        parameters["time"] = finding["presentation_facts"]?["time"]?.DeepClone() ?? finding["last_seen_utc"]?.DeepClone();
        if (IsPasswordFinding(ProblemJson.Text(finding["rule_code"])) && finding["presentation_facts"] is { } password && password["version"] is not null)
        {
            if (identity && technical && password["workstation"] is { } station)
                parameters["workstation"] = Name(station);
            parameters["attempts"] = password["attempts"]?.DeepClone();
            if (identity) parameters["account_count"] = password["account_count"]?.DeepClone();
            if (technical) parameters["address_count"] = password["address_count"]?.DeepClone();
        }
        if (ProblemJson.Text(finding["rule_code"]) is "semantic.qw.kerberoasting" or "semantic.qw.asrep-roasting")
            parameters["minutes"] = finding["presentation_facts"]?["minutes"]?.DeepClone();
        foreach (string key in parameters.Where(p => p.Value is null).Select(p => p.Key).ToArray()) parameters.Remove(key);
        return parameters;
    }
    internal static JsonObject RuleMessage(JsonObject finding, string suffix, string language, ProblemAccess? access = null, bool queueTitle = false) =>
        RuleMessage(finding, suffix, language, access is null || access.Fields("identity_basic"),
            access is null || access.Fields("technical"), access, queueTitle);

    internal static JsonObject RuleMessage(JsonObject finding, string suffix, string language, bool identity, bool technical) =>
        RuleMessage(finding, suffix, language, identity, technical, null, false);

    private static JsonObject RuleMessage(JsonObject finding, string suffix, string language, bool identity, bool technical,
        ProblemAccess? access, bool queueTitle)
    {
        bool Combined() => access?.Fields("identity_basic", "technical") ?? (identity && technical);
        string rule = ProblemJson.Text(finding["rule_code"]);
        if (rule == "semantic.qw.dc-adws-client" && suffix is "title" or "what" or "next")
        {
            if (!Combined())
                return suffix == "title" ? Message(RuleMessageCode(rule, "rule"), language) : new();
            var facts = finding["presentation_facts"];
            var args = new JsonObject
            {
                ["dc"] = finding["target"]?.DeepClone(), ["address"] = finding["source"]?.DeepClone(),
                ["connections"] = facts?["connections"]?.DeepClone(), ["first"] = facts?["first"]?.DeepClone()
            };
            if (suffix == "what" && ProblemJson.Text(facts?["client"]) is { Length: > 0 } client &&
                client.All(ch => char.IsAsciiLetterOrDigit(ch) || ch is '.' or '-' or '_'))
            {
                args["client"] = client;
                suffix = "what_named";
            }
            var result = Message(RuleMessageCode(rule, suffix), language, args);
            result["rendered"] = true;
            return result;
        }
        if (suffix == "title" && rule == "semantic.qw.password-brute-force" &&
            finding["presentation_facts"] is { } guess && ProblemJson.Bool(guess["guess_address_group"]) &&
            Combined() &&
            AttackAddresses(finding, guess, null).FirstOrDefault() is { } address)
            return Message("security.problems.presentation.guess_address_title", language,
                new() { ["address"] = address.DeepClone(), ["accounts"] = guess["account_count"]?.DeepClone() });
        if (rule == "semantic.qw.file-ransom")
        {
            var facts = finding["file_ransom_facts"];
            const string prefix = "security.problems.presentation.";
            JsonObject fileMessage;
            if (suffix == "title")
            {
                fileMessage = Message(prefix + "qw.file-ransom.title", language);
                var quantity = facts?["files"] is { } files && facts["minutes"] is { } minutes
                    ? Message(prefix + "file_ransom_quantity", language, new() { ["files"] = files.DeepClone(), ["minutes"] = minutes.DeepClone() })
                    : null;
                fileMessage["text"] = string.Join(" · ", new[]
                {
                    ProblemJson.Text(fileMessage["text"]), technical ? ProblemJson.Text(facts?["share"]) : "",
                    ProblemJson.Text(quantity?["text"]), identity ? ProblemJson.Text(facts?["actor"]) : ""
                }.Where(text => text.Length > 0));
            }
            else if (suffix == "next")
            {
                fileMessage = identity && technical && facts?["actor"] is { } actor && facts["folder"] is { } folder
                    ? Message(prefix + "file_ransom_next_named", language, new() { ["actor"] = actor.DeepClone(), ["folder"] = folder.DeepClone() })
                    : Message(prefix + "qw.file-ransom.next", language);
            }
            else return new();
            fileMessage["rendered"] = true;
            return fileMessage;
        }
        if (IsSigmaProcessFinding(rule))
        {
            if (suffix is not ("title" or "what" or "next")) return new();
            var facts = RuleParameters(finding, identity, technical, language);
            if (suffix != "title" && (access?.Fields("technical", "raw_evidence") ?? (identity && technical)))
            {
                string command = ProblemJson.Text(finding["sigma_process_command"]);
                if (command.Length > 0)
                {
                    if (suffix == "what") facts["command"] = command;
                    if (suffix == "next" && rule[15..] == Semantic.SemanticProduction.SigmaSchtasksRule
                        && TaskName(command) is { } task)
                        facts["task"] = task;
                }
            }
            string processCode = RuleMessageCode(rule, suffix);
            if (suffix == "next" && (facts["computer"] is null ||
                (rule[15..] == Semantic.SemanticProduction.SigmaSchtasksRule ? facts["task"] is null : facts["account"] is null)))
                processCode += "_unnamed";
            var processMessage = Message(processCode, language, facts);
            processMessage["rendered"] = true;
            return processMessage;
        }
        if (rule.StartsWith("semantic.sigma.", StringComparison.Ordinal) && Guid.TryParseExact(rule[15..], "D", out _))
        {
            var facts = RuleParameters(finding, identity, technical, language);
            string text = suffix switch
            {
                "title" => ProblemJson.Text(finding["title"]),
                "what" => string.Join(" · ", new[] { ProblemJson.Text(facts["account"]),
                    ProblemJson.Text(facts["computer"] ?? facts["source"]), ProblemJson.Text(finding["summary"]) }
                    .Where(value => value.Length > 0)),
                _ => ""
            };
            return text.Length > 0 ? new JsonObject { ["text"] = text, ["rendered"] = true } : new();
        }
        if (IsDcCatalogFinding(rule) && (suffix == "why" || suffix == "next" && !HasRuleMessage(rule, suffix, language)))
            return new();
        bool password = IsPasswordFinding(rule);
        bool threshold = password && finding["presentation_facts"]?["version"] is not null;
        if (password && !threshold && ProblemJson.Bool(finding["presentation_facts"]?["password_success"])) rule = "semantic.qw.password-success";
        var parameters = RuleParameters(finding, identity, technical, language);
        if (ProblemJson.Text(finding["rule_code"]) == "semantic.qw.password-success" && suffix is ("title" or "what"))
        {
            string key = suffix == "title" ? parameters["account"] is null ? "title" :
                parameters["source"] is null ? "title_account" : "title_named" : "summary";
            return Message("security.problems.presentation.qw.password-success." + key, language, parameters);
        }
        if (threshold && parameters["workstation"] is not null && suffix is "title" or "what")
            return Message("security.problems.presentation.ntlm_spray_" + (suffix == "title" ? "title" : "fact"), language, parameters);
        if (threshold && suffix == "title")
        {
            bool spray = rule == "semantic.qw.password-spray";
            bool campaign = MultiAddressSpray(finding) && ProblemJson.Long(parameters["address_count"]) > 1;
            if (parameters["attempts"] is { } attempts &&
                (spray ? (campaign || parameters["source"] is not null) && parameters["account_count"] is not null : parameters["account"] is not null))
            {
                string key = campaign ? "spray_campaign_title" : spray ? "spray_threshold_title" : "brute_threshold_title";
                if (!spray && ProblemJson.Long(parameters["address_count"]) <= 0) key += "_account";
                var titleParameters = parameters.DeepClone().AsObject();
                titleParameters["attempt_quantity"] = PasswordQuantity("attempt", attempts, language, queueTitle);
                if (parameters["address_count"] is { } addresses) titleParameters["address_quantity"] = PasswordQuantity("address", addresses, language, queueTitle);
                if (parameters["account_count"] is { } accounts) titleParameters["account_quantity"] = PasswordQuantity("account", accounts, language, queueTitle);
                var title = Message("security.problems.presentation." + key, language, titleParameters);
                if (queueTitle && CampaignSpan(finding["presentation_facts"], language) is { } span)
                    title["text"] = $"{title["text"]} · {span}";
                title["rendered"] = true;
                return title;
            }
        }
        string code = RuleMessageCode(rule, suffix);
        if (threshold && suffix == "what")
        {
            string key = rule == "semantic.qw.password-spray" ? "spray" : "brute";
            var tail = ProblemJson.Bool(finding["presentation_facts"]?["password_success"]) ? "_threshold_success_what" : "_threshold_what";
            if (MultiAddressSpray(finding))
                tail = "_campaign" + (ProblemJson.Bool(finding["presentation_facts"]?["password_success"]) ? "_success_what" : "_what");
            code = "security.problems.presentation." + key + tail;
        }
        if (suffix == "next" && rule is not ("semantic.qw.dcsync" or "semantic.qw.new-account-admin") &&
            (CatalogDetection(rule) || rule == "semantic.qw.agent-tamper") &&
            (parameters["actor"] is null || rule == "semantic.qw.privileged-group-addition" && parameters["member"] is null))
            code += "_without_names";
        if (suffix == "what" && parameters["actor"] is not null &&
            rule is "semantic.qw.agent-tamper" or "semantic.qw.audit-disabled" or "semantic.qw.security-log-cleared")
            code += "_with_actor";
        if (suffix == "what" && IsDcCatalogFinding(rule))
        {
            if (parameters["target"] is null) code += "_without_object";
            else if (parameters["actor"] is not null) code += "_with_actor";
        }
        if (password && !threshold && suffix == "what" && parameters["count"] is { } count)
        {
            string noun = rule switch {
                "semantic.qw.password-success" => "failed_attempt_after",
                "semantic.qw.password-spray" => "account_into",
                _ => "failed_sign_in"
            };
            parameters["quantity"] = PasswordQuantity(noun, count, language);
        }
        if (rule == "semantic.qw.dc-sacl-changed" && suffix == "what" && parameters["target"] is not null &&
            ProblemJson.Long(finding["presentation_facts"]?["objects"]) is var objects && objects > 1)
        {
            code += "_many";
            parameters["count"] = objects;
        }
        if (rule == "semantic.qw.audit-disabled" && suffix == "title" && parameters["category"] is null)
            return Message(RuleMessageCode(rule, "rule"), language);
        var message = Message(code, language, parameters);
        if (queueTitle && threshold && suffix == "title" && parameters["attempts"] is { } total)
            message["text"] = $"{message["text"]} · {PasswordQuantity("attempt", total, language, groupDigits: true)}";
        if (suffix == "what" && CatalogDetection(rule) && rule is not ("semantic.qw.dcsync" or "semantic.qw.new-account-admin")) {
            bool english = DomainHttp.SelectEnglish(language);
            var catalog = english ? En.Value : Ru.Value;
            string template = catalog[code];
            if (parameters["actor"] is null) template = template.Replace("{actor} добавил", "Добавили").Replace("{actor} added", "Added");
            if (parameters["member"] is null) template = template.Replace("{member}", english ? "an account" : "учётную запись");
            foreach (var (key, fragments) in new[] {
                ("group", new[] { " в группу {group}", " to {group}" }),
                ("category", new[] { " «{category}»", " of {category}" }),
                ("computer", new[] { " на {computer}", " on {computer}" }), ("time", new[] { " в {time}", " at {time}" }) })
                if (parameters[key] is null) foreach (string fragment in fragments) template = template.Replace(fragment, "");
            message["text"] = Render(template, parameters);
        }
        if (suffix == "what" && !IsDcCatalogFinding(rule) && !CatalogDetection(rule) && rule is not ("semantic.qw.agent-tamper" or "semantic.qw.dc-dpapi-backup-key"
            or "semantic.qw.dc-adminsdholder" or "semantic.qw.dc-sid-history" or "semantic.qw.dc-shadow-credentials" or "semantic.qw.dc-laps-read") && rule is not ("semantic.qw.kerberoasting" or "semantic.qw.asrep-roasting") && (!password || string.IsNullOrWhiteSpace(ProblemJson.Text(message["text"])))) {
            string rendered = ProblemJson.Text(message["text"]);
            var facts = new[] { "actor", "account", "computer", "source", "count", "time" }
                .Where(key => parameters[key] is not null && !rendered.Contains(parameters[key]!.ToString(), StringComparison.Ordinal))
                .Select(key => parameters[key]!.ToString()).Distinct().ToArray();
            message["text"] = string.Join(" · ", new[] { ProblemJson.Text(message["text"]) }.Concat(facts).Where(text => text.Length > 0));
        }
        message["rendered"] = true;
        return message;
    }
    private static string? TaskName(string command)
    {
        // Skip ambiguous quoting and keep quoted /tr values together.
        if (command.Contains("\\\"", StringComparison.Ordinal)) return null;
        var arguments = Regex.Matches(command, """(?:[^\s"]+|"[^"]*")+""");
        for (int i = 1; i + 1 < arguments.Count; i++)
        {
            if (!arguments[i].Value.Equals("/tn", StringComparison.OrdinalIgnoreCase)) continue;
            var value = arguments[i + 1].Value.Trim('"');
            return value.Length is > 0 and <= 256 && !value.StartsWith('/') && !value.EndsWith('…') ? value : null;
        }
        return null;
    }

    public static JsonObject Runtime(JsonObject heartbeat, DateTimeOffset generated)
    {
        var details = ProblemJson.Object(heartbeat["details_json"]); int? age = null;
        if (ProblemJson.Stamp(heartbeat["heartbeat_at"], out var stamp)) age = (int)Math.Max(0, (generated - stamp).TotalSeconds);
        long expected = Math.Max(1, ProblemJson.Long(heartbeat["expected_interval_seconds"]) is var number && number != 0 ? number : 30);
        bool fresh = age.HasValue && age <= Math.Max(60, expected * 2 + 30);
        string? mode = ProblemJson.Text(details["runtime_mode"]).Trim(); if (mode.Length == 0) mode = null;
        bool active = Semantic.SemanticProduction.WorkerActive(heartbeat) && details["manual_runtime"] is JsonValue v && v.TryGetValue<bool>(out bool manual) && !manual;
        string State(bool enabled) => mode is not ("facts-v1" or "investigation-v1" or "findings-v1") ? "unknown" :
            !fresh ? enabled ? "stale" : "inactive" : active && enabled ? "active" : "inactive";
        string facts = State(true), relations = State(mode is "investigation-v1" or "findings-v1"), findings = State(mode == "findings-v1");
        return new() { ["state"] = findings, ["runtime_mode"] = mode, ["facts_state"] = facts, ["relations_state"] = relations, ["findings_state"] = findings,
            ["fresh"] = fresh, ["age_seconds"] = age, ["status"] = heartbeat["status"]?.DeepClone(), ["phase"] = heartbeat["phase"]?.DeepClone(),
            ["heartbeat_at"] = heartbeat["heartbeat_at"]?.DeepClone(), ["enabled_policy"] = details["enabled_policy"]?.DeepClone(), ["enabled_policies"] = details["enabled_policies"]?.DeepClone() };
    }
    private static readonly string[] FindingFields = ["id", "rule_code", "severity", "confidence", "status",
        "first_seen_utc", "last_seen_utc", "evidence_count", "repeat_count", "updated_at", "published_at_utc", "suppressed", "actor", "target", "source", "assigned_to", "status_reason", "decoy_id", "decoy_revision", "occurrence_count", "problem_cohort"];
    private static readonly string[] RiskFields = ["id", "finding_id", "state", "reason", "responsible_user_id", "responsible_username", "expires_at", "created_at", "created_by", "changed_by"];
    private static readonly string[] Buckets = ["machine_account", "system_account", "known_gpo_refresh", "interactive_admin", "unknown"];
    internal static JsonObject ClassifyAuditChange(JsonObject facts) => new()
    {
        ["bucket"] = ReviewBucket(facts), ["kind"] = "hint", ["verdict"] = false
    };
    private static string ReviewBucket(JsonObject hint)
    {
        if (ProblemJson.Bool(hint["mixed"]) || hint["has_audit_change"] is JsonValue v && v.TryGetValue<bool>(out var change) && !change) return "unknown";
        string process = ProblemJson.Text(hint["process_name"]).Replace('\\', '/').Split('/').Last().ToLowerInvariant();
        if (ProblemJson.Bool(hint["gpo_correlated"]) && process is "" or "gpupdate.exe" or "svchost.exe" or "gpscript.exe") return "known_gpo_refresh";
        if (ProblemJson.Text(hint["subject_sid"]) is "S-1-5-18" or "S-1-5-19" or "S-1-5-20") return "system_account";
        if (ProblemJson.Bool(hint["machine_account"])) return "machine_account";
        if ((ProblemJson.Python(hint["logon_type"]) is "2" or "10" || ProblemJson.Bool(hint["interactive_session"])) && ProblemJson.Bool(hint["privileged_session"])) return "interactive_admin";
        return "unknown";
    }
    internal static JsonObject IdentityObject(string value, JsonObject context, string? domain)
    {
        var source = context["principals"]?[value] as JsonObject;
        bool identifier = ProblemRepository.Sid(value) is not null || Regex.IsMatch(value.Trim(), @"\Asid:(?:[^:]+:)*S-1-", RegexOptions.IgnoreCase);
        string state = source is not null ? "named" : identifier ? ProblemJson.Text(context["principal_states"]?[value]) : "literal";
        if (identifier && source is null && state is not ("no_match" or "ambiguous" or "unverified" or "unavailable"))
            state = ProblemJson.Text(context["snapshot_state"]) == "unavailable" ? "unavailable" : "unverified";
        return new() { ["name"] = source is not null ? source["label"]?.DeepClone() : JsonValue.Create(identifier ? "" : value),
            ["name_state"] = state, ["identifier"] = value, ["source"] = source?.DeepClone(), ["domain"] = domain };
    }
    private static void AddQueueFact(JsonObject row, JsonObject finding, JsonObject parameters, ProblemAccess access, string language)
    {
        string rule = ProblemJson.Text(finding["rule_code"]);
        var facts = finding["presentation_facts"];
        bool identity = access.Fields("identity_basic");
        bool technical = access.Fields("identity_basic", "technical");
        string? Name(JsonNode? value)
        {
            if (!identity) return null;
            string raw = ProblemJson.Text(value).Trim();
            string text = ProblemJson.Text(finding["_queue_names"]?[raw] ??
                finding["identity_context"]?["principals"]?[raw]?["label"] ?? value).Trim();
            if (text is "" or "-" or "—" || Guid.TryParse(text, out _) || text.Length > 512 || text.Any(char.IsControl) ||
                Regex.IsMatch(text, @"S-1-\d+-|%%\d+|[{}]|^(?:semantic\.|qw\.|sid:|security\.problems\.|(?:CN|OU|DC)=|\d+$)", RegexOptions.IgnoreCase))
                return null;
            return string.Concat(text.EnumerateRunes().Take(128).Select(r => r.ToString()));
        }
        var parts = new List<string>();
        void Add(string key, string? value)
        {
            if (value is not null) parts.Add(ProblemJson.Text(Message("security.problems.fact." + key, language)["text"]) + ": " + value);
        }
        void Number(string key, JsonNode? value)
        {
            long count = ProblemJson.Long(value);
            if (count > 0) Add(key, count.ToString(CultureInfo.InvariantCulture));
        }
        string? actor = rule == "semantic.qw.audit-disabled" && facts?["audit_settings"] is JsonArray
            ? Name(parameters["actor"]) : Name(parameters["actor"]) ?? Name(facts?["actor"]) ?? Name(finding["actor"]);
        string? computer = Name(parameters["computer"]);
        string? source = technical ? Name(parameters["source"]) ?? computer : null;
        if (technical && parameters["workstation"] is not null)
        {
            row["queue_fact"] = ProblemJson.Text(Message("security.problems.presentation.ntlm_spray_fact", language, parameters)["text"]);
            if (source is not null) row["queue_source"] = source;
            return;
        }
        string? account = Name(parameters["account"]) ?? Name(facts?["account"]) ?? Name(finding["target"]);
        switch (rule)
        {
            case Semantic.Detections.WorkstationLocalAdmin.Finding:
                Add("member", parameters["member"]?.ToString());
                if (actor is null && identity && ProblemRepository.Sid(ProblemJson.Text(finding["actor"])) is { } actorSid)
                    actor = technical ? actorSid : "—";
                Add("actor", actor);
                if (technical) Add("computer", computer);
                source = null;
                row["queue_participant"] = parameters["member"]?.DeepClone();
                break;
            case "semantic.qw.dc-adws-client":
                if (technical) row["queue_fact"] = RuleMessage(finding, "what", language, access)["text"]?.DeepClone();
                return;
            case "semantic.qw.dc-adminsdholder":
            case "semantic.qw.dc-sid-history":
            case "semantic.qw.dc-shadow-credentials":
            case "semantic.qw.dc-laps-read":
            case "semantic.qw.dc-dpapi-backup-key":
                if (technical && actor is not null && parameters["target"] is not null && source is not null)
                    row["queue_fact"] = RuleMessage(finding, "what", language, access)["text"]?.DeepClone();
                return;
            case "semantic.qw.password-brute-force":
            case "semantic.qw.password-spray":
            case "semantic.qw.password-success":
                Add("account", account);
                Number("attempts", parameters["attempts"]);
                break;
            case "semantic.qw.disabled-account-logon":
                Add("account", account);
                Number("attempts", finding["evidence_count"]);
                break;
            case "semantic.qw.agent-tamper":
            case "semantic.qw.agent-silenced":
                var agent = computer ?? Name(finding["target"]);
                if (agent is not null && (technical || !IsSourceComputer(finding, agent))) Add("computer", agent);
                Add("actor", actor);
                if (source == computer) source = null;
                break;
            case "semantic.security.dc_scheduled_task_created":
                Add("task", Name(finding["target"]));
                if (access.Fields("technical", "raw_evidence")) Add("command", Name(facts?["command"]));
                Add("actor", actor ?? (identity ? "—" : null));
                break;
            case "semantic.qw.dcsync":
                Add("actor", actor);
                Add("computer", computer);
                break;
            case "semantic.qw.new-account-admin":
            case "semantic.qw.privileged-group-addition":
                string? member = Name(facts?["member"]) ?? Name(parameters["member"]);
                Add("member", member);
                row["queue_participant"] = member;
                Add("group", Name(facts?["group"]));
                Add("actor", actor ?? (identity ? "—" : null));
                break;
            case "semantic.qw.kerberoasting":
            case "semantic.qw.asrep-roasting":
                Add("account", account);
                if (rule == "semantic.qw.kerberoasting") {
                    Number("services", facts?["count"]);
                    Number("minutes", facts?["minutes"]);
                }
                if (technical) Add("encryption", Name(facts?["encryption"]));
                break;
            case "semantic.qw.audit-disabled":
            case "semantic.security.audit_controls_changed":
            case "semantic.qw.security-log-cleared":
                Add("actor", actor ?? (identity ? "—" : null));
                Add("category", Name(parameters["category"]));
                break;
            default: return;
        }
        Add("source", source);
        if (parts.Count < 3 && !IsPasswordFinding(rule) && rule != "semantic.qw.disabled-account-logon") Number("events", finding["evidence_count"]);
        if ((parts.Count < 3 || rule is "semantic.qw.agent-tamper" or "semantic.qw.agent-silenced") &&
            ProblemJson.Stamp(parameters["time"], out var time))
            row["queue_fact_at_utc"] = ProblemJson.Iso(time);
        if (parts.Count > 0) row["queue_fact"] = string.Join(" · ", parts);
        if (technical && !IsPasswordFinding(rule) && (source ?? computer) is { } host) row["queue_source"] = host;
    }

    public static JsonObject Finding(JsonObject finding, ProblemAccess access, string language, bool queue = false, bool includeDescription = false)
    {
        JsonObject M(string key, JsonObject? args = null) => Message(key, language, args);
        JsonNode? Principal(string? value, bool sourceHost = false, bool hideSid = false)
        {
            string text = (value ?? "").Trim(); var system = Regex.Match(text, @"\Asid:([^:]+):S-1-5-18\z", RegexOptions.IgnoreCase);
            if (system.Success) return M("security.problems.entity.system", new() { ["name"] = system.Groups[1].Value.ToUpperInvariant() });
            if (hideSid && Regex.IsMatch(text, @"\A(?:sid:(?:[^:]+:)*)?S-1-", RegexOptions.IgnoreCase)) return null;
            if (sourceHost && Regex.IsMatch(text, @"\A[0-9]+\z")) return M("security.problems.entity.source_host");
            return text.Length == 0 ? null : JsonValue.Create(text);
        }
        var row = ProblemJson.Pick(finding, FindingFields); var messages = new JsonObject();
        if (MultiAddressSpray(finding)) row["source"] = null;
        bool hideStationSids = finding.Text("rule_code") == Semantic.Detections.WorkstationLocalAdmin.Finding &&
            !access.Fields("technical");
        if (hideStationSids)
        {
            if (ProblemRepository.Sid(ProblemJson.Text(row["actor"])) is not null) row.Remove("actor");
            if (ProblemRepository.Sid(ProblemJson.Text(row["target"])) is not null) row.Remove("target");
        }
        var identity = ProblemJson.Object(finding["identity_context"]); string actorRaw = ProblemJson.Text(finding["actor"]).Trim();
        var actor = identity["actor"] as JsonObject ?? identity["principals"]?[actorRaw] as JsonObject;
        string rule = ProblemJson.Text(finding["rule_code"]);
        bool acl = rule == "semantic.qw.file-acl-broad-write";
        var fields = new Dictionary<string, JsonNode?> {
            ["title_text"] = RuleMessage(finding, "title", language, access, queueTitle: queue && !includeDescription),
            ["rule_name"] = KnownRuleName(rule, language),
            ["actor_text"] = actor is not null ? M("security.problems.identity.name", new() { ["name"] = actor["label"]?.DeepClone() }) : Principal(actorRaw, hideSid: true) ?? RuleParameters(finding, access)["actor"]?.DeepClone(),
            ["wording_limitation"] = null };
        if (rule == "semantic.qw.audit-disabled" && finding["presentation_facts"]?["audit_settings"] is JsonArray)
        {
            fields["actor_text"] = RuleParameters(finding, access, language)["actor"]?.DeepClone();
            row["actor"] = fields["actor_text"]?.DeepClone();
        }
        if (rule == "semantic.qw.file-ransom" && access.Fields("identity_basic") &&
            finding["file_ransom_facts"]?["actor"] is { } fileActor)
            fields["actor_text"] = fileActor.DeepClone();
        if (!queue || includeDescription) {
            var what = RuleMessage(finding, "what", language, access);
            if (IsPasswordFinding(rule) && access.Fields("technical", "raw_evidence") &&
                finding["presentation_facts"]?["reported_domains"] is JsonArray { Count: > 0 } domains)
            {
                string claims = string.Join(", ", domains.Take(20).Select(value => ProblemJson.Text(value)).Where(value => value.Length is > 0 and <= 256));
                var details = M("security.problems.presentation.password_reported_domains", new() { ["domains"] = claims });
                what["text"] = string.Join(" ", new[] { ProblemJson.Text(what["text"]), ProblemJson.Text(details["text"]) }.Where(value => value.Length > 0));
            }
            fields["what_happened"] = what;
            fields["why_text"] = RuleMessage(finding, "why", language, access);
            fields["next_text"] = RuleMessage(finding, "next", language, access);
        }
        row["presentation_code"] = PresentationCode(rule);
        foreach (var (field, value) in fields)
        {
            row[field] = value is JsonObject message ? message["text"]?.DeepClone() : value?.DeepClone();
            if (value is JsonObject { Count: > 0 } msg) messages[field] = msg.DeepClone();
        }
        foreach (var (code, field) in new[] { ("title_code", "title_text"), ("what_code", "what_happened"), ("why_code", "why_text"), ("next_step_code", "next_text") })
            if (fields.TryGetValue(field, out var value)) row[code] = (value as JsonObject)?["code"]?.DeepClone();
        row["title"] = row["title_text"]?.DeepClone();
        row["summary"] = row["what_happened"]?.DeepClone();
        row["why_it_matters"] = row["why_text"]?.DeepClone();
        row["recommended_action"] = row["next_text"]?.DeepClone();
        var hint = ProblemJson.Object(finding["review_hint"]);
        string? bucket = Buckets.Contains(ProblemJson.Text(hint["bucket"])) ? ProblemJson.Text(hint["bucket"]) : null;
        row["review_hint"] = new JsonObject { ["bucket"] = bucket };
        bool hasChange = !(hint["has_audit_change"] is JsonValue h && h.TryGetValue<bool>(out var b) && !b);
        var review = bucket is not null && Buckets.Contains(bucket) && hasChange ? M("reports.v2.security.problems.presentation." + bucket) : null;
        if (review is not null) messages["review_hint_text"] = review;
        row["review_hint_text"] = review?["text"]?.DeepClone();
        // The list uses the source witnesses for labels but never returns
        // the detail arrays. Avoid copying each preview into a discarded row.
        if (!queue || includeDescription)
        {
            foreach (var (key, fieldsToKeep) in new[] {
                ("evidence", new[] { "event_db_id", "event_record_id", "event_id", "hostname", "channel", "time_created_utc", "evidence_role", "note" }),
                ("entities", new[] { "entity_type", "display_name", "entity_role" }), ("status_history", new[] { "id", "old_status", "new_status", "changed_at", "changed_by", "note" }) })
                row[key] = new JsonArray(ProblemJson.Array(finding[key]).OfType<JsonObject>().Select(r => (JsonNode)ProblemJson.Pick(r, fieldsToKeep)).ToArray());
        }
        if (IsPasswordFinding(rule) || rule == "semantic.qw.audit-disabled") {
            string? Decision(string note)
            {
                if (note == "password_rule_replaced420") return ProblemJson.Text(M("security.problems.presentation.password_replaced")["text"]);
                if (note == "password_campaign_quiet444") return ProblemJson.Text(M("security.problems.presentation.campaign_quiet")["text"]);
                foreach (var (prefix, key) in new[] { ("password_rule_merged420:", "password_merged"), ("problem_campaign_merged444:", "campaign_merged") })
                    if (note.StartsWith(prefix, StringComparison.Ordinal) &&
                        long.TryParse(note.AsSpan(prefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out long id) && id > 0)
                        return ProblemJson.Text(M("security.problems.presentation." + key, new() { ["id"] = id })["text"]);
                return null;
            }
            if (Decision(ProblemJson.Text(row["status_reason"])) is { } reason) row["status_reason"] = reason;
            foreach (var entry in ProblemJson.Array(row["status_history"]).OfType<JsonObject>())
                if (ProblemJson.Text(entry["changed_by"]) is "SLI" or "semantic-worker" &&
                    Decision(ProblemJson.Text(entry["note"])) is { } note) entry["note"] = note;
        }
        row["risk_acceptance"] = finding["risk_acceptance"] is JsonObject risk
            ? ProblemJson.Pick(risk, queue && !includeDescription ? ["state", "expires_at"] : RiskFields) : null;
        row["risk_audit"] = new JsonArray(ProblemJson.Array(finding["risk_audit"]).OfType<JsonObject>().Select(r => {
            var item = ProblemJson.Pick(r, "id", "action", "actor", "occurred_at"); item["details"] = new JsonObject { ["rule"] = ProblemJson.Pick(ProblemJson.Object(r["details"]?["rule"]), RiskFields) }; return (JsonNode)item;
        }).ToArray());
        // Identity provenance includes SID keys and values.
        if (!hideStationSids)
        {
            row["identity_context"] = identity.DeepClone();
            var observations = ProblemJson.Object(identity["principals"]).Select(p => p.Value).OfType<JsonObject>().ToList(); if (identity["actor"] is JsonObject a) observations.Add(a);
            var sources = observations.Select(o => $"{ProblemJson.Text(o["label"])} [{(o["sid"] is null ? "—" : ProblemJson.Text(o["sid"]))}] · " +
                (ProblemJson.Text(o["source"]) == "ad_snapshot" ? "AD / " + ProblemJson.Text(o["source_run_id"]) : o["event_id"] + " / #" + o["event_db_id"]) + " · " + (o["observed_at_utc"]?.ToString() ?? "—")).Distinct().ToArray();
            bool unavailable = ProblemJson.Text(identity["snapshot_state"]) == "unavailable";
            if (sources.Length > 0) messages["identity_sources_text"] = M("security.problems.identity." + (unavailable ? "sources_partial" : "sources"), new() { ["details"] = string.Join("; ", sources) });
            else if (unavailable) messages["identity_sources_text"] = M("security.problems.identity.unavailable");
            row["identity_sources_text"] = messages["identity_sources_text"]?["text"]?.DeepClone();
        }
        string assigned = ProblemJson.Text(finding["assigned_to"]).Trim();
        if (assigned.Length == 0) messages["assigned_to_text"] = M("security.problems.assignee.unassigned");
        row["assigned_to_text"] = assigned.Length > 0 ? assigned : ProblemJson.Text(messages["assigned_to_text"]?["text"]);
        var entities = ProblemJson.Array(finding["entities"]).OfType<JsonObject>();
        if (!access.Fields("identity_basic", "technical"))
        {
            bool Visible(JsonObject entity) => !SourceRoles.Contains(entity.Text("entity_role")) &&
                (!hideStationSids || ProblemRepository.Sid(ProblemJson.Text(entity["display_name"])) is null);
            entities = entities.Where(Visible);
            if (row["entities"] is JsonArray details)
                row["entities"] = new JsonArray(details.OfType<JsonObject>().Where(Visible).Select(e => e.DeepClone()).ToArray());
        }
        var visibleEntities = entities;
        if (queue) entities = entities.Where(e => !(ProblemJson.Text(e["entity_role"]) == "source_host" && Regex.IsMatch(ProblemJson.Text(e["display_name"]), @"\A[0-9]+\z")));
        // Stored queue previews can still have actor-first entity order.
        if (queue && ProblemRepository.DirectoryObjectRules.Contains(rule))
            entities = entities.OrderByDescending(e => ProblemJson.Text(e["entity_role"]) is "target" or "target_entity");
        var entityMessages = entities.Select(e => {
            string value = ProblemJson.Text(e["display_name"]).Trim();
            if (queue && ProblemJson.Text(e["entity_type"]) == "object" && ProblemRepository.DirectoryObjectName(value) is { Length: > 0 } name)
                return JsonValue.Create(name);
            if (queue && ProblemRepository.Sid(value) is not null)
                return finding["_queue_names"]?[value]?.DeepClone() ?? M("security.problems.actor.unknown");
            return identity["principals"]?[value]?["label"]?.DeepClone() ?? Principal(value, ProblemJson.Text(e["entity_role"]) == "source_host") ?? M("security.problems.entity.unknown");
        }).DistinctBy(e => e?.ToJsonString()).ToArray();
        row["entity_messages"] = new JsonArray(entityMessages);
        row["entity_text"] = entityMessages.Length > 0 ? string.Join(", ", entityMessages.Select(e => e is JsonObject m ? ProblemJson.Text(m["text"]) : ProblemJson.Text(e))) : null;
        string identifiers = string.Join(", ", visibleEntities.Select(e => ProblemJson.Text(e["display_name"])));
        row["entity_identifiers"] = identifiers.Length > 0 ? identifiers : null;
        string status = ProblemJson.Text(finding["status"]); if (status.Length == 0) status = "new"; row["status"] = status;
        row["status_message"] = FindingStatusInput.Statuses.Contains(status) ? M("security.problems.status." + status) : null;
        string severity = ProblemJson.Text(finding["severity"]); row["severity_message"] = new[] { "critical", "high", "medium", "low" }.Contains(severity) ? M("reports.v2.security.problems.columns.severity.labels." + severity) : null;
        row["allowed_statuses"] = new JsonArray(new[] { status }.Concat(FindingStatusInput.Transitions.GetValueOrDefault(status) ?? []).Distinct().Select(s => (JsonNode?)JsonValue.Create(s)).ToArray());
        row["evidence_total"] = finding["evidence_count"]?.DeepClone() ?? JsonValue.Create(ProblemJson.Array(finding["evidence"]).Count);
        if (acl) { row["evidence_count"] = null; row["evidence_total"] = null; row["evidence"] = new JsonArray(); }
        row["linked_case"] = finding["linked_case"]?.DeepClone(); row["presentation_messages"] = messages;
        if (row["linked_case"] is JsonObject linked && linked["status"] is {} caseStatus)
            linked["status_message"] = M("investigations.caseStatus." + caseStatus);
        var parameters = queue ? RuleParameters(finding, access, language) : null;
        if (parameters is not null) {
            if (rule is "semantic.qw.security-log-cleared" or "semantic.security.dc_scheduled_task_created" or "semantic.security.scheduled_task_created"
                && finding["presentation_facts"]?["actor"] is not null) {
                row["actor_text"] = parameters["actor"]?.DeepClone();
                messages.Remove("actor_text");
            }
            if (rule == "semantic.qw.disabled-account-logon") {
                row["actor_text"] = access.Fields("identity_basic", "technical") ? parameters["source"]?.DeepClone() : null;
                messages.Remove("actor_text");
            }
            if (IsPasswordFinding(rule)) {
                var source = access.Fields("identity_basic", "technical") &&
                    System.Net.IPAddress.TryParse(ProblemJson.Text(parameters["source"]), out _) ? parameters["source"] : null;
                row["actor_text"] = source?.DeepClone();
                messages.Remove("actor_text");
                JsonNode? entity = parameters["account"];
                if (rule == "semantic.qw.password-spray") {
                    var count = finding["presentation_facts"]?["account_count"];
                    entity = source is not null && ProblemJson.Long(count) > 0
                        ? M("security.problems.presentation.spray_object", new() { ["source"] = source.DeepClone(),
                            ["account_quantity"] = PasswordQuantity("account", count!, language) })
                        : source;
                }
                row["entity_text"] = (entity is JsonObject message ? message["text"] : entity)?.DeepClone();
                row["target"] = parameters["account"]?.DeepClone();
                if (includeDescription) row["entity_messages"] = entity is null ? new JsonArray() : new JsonArray(entity.DeepClone());
            } else if (row["entity_text"] is null) {
                row["entity_text"] = (parameters["target"] ?? parameters["member"] ?? parameters["computer"])?.DeepClone();
                if (row["entity_text"] is not null) row.Remove("entity_messages");
            }
        }
        if (rule == "semantic.qw.dc-user-audit-changed"
            && (parameters ?? RuleParameters(finding, access, language))["target"] is { } auditedAccount)
        {
            row["target"] = auditedAccount.DeepClone();
            row["entity_text"] = auditedAccount.DeepClone();
            row.Remove("entity_messages");
        }
        void Hide(string path, params string[] categories)
        {
            if (access.Fields(categories)) return;
            string[] parts = path.Split('.'); JsonNode? current = row;
            foreach (string part in parts[..^1]) current = current?[part];
            if (current is JsonObject parent) parent.Remove(parts[^1]);
        }
        foreach (string field in new[] { "actor", "actor_text", "presentation_messages.actor_text", "target", "problem_cohort", "entities", "entity_text", "entity_messages", "assigned_to", "assigned_to_text", "presentation_messages.assigned_to_text", "entity_identifiers", "risk_acceptance.responsible_user_id", "risk_acceptance.responsible_username", "risk_acceptance.created_by", "risk_acceptance.changed_by" }) Hide(field, "identity_basic");
        foreach (string field in new[] { "source", "decoy_id", "decoy_revision" }) Hide(field, "technical");
        foreach (string field in new[] { "identity_context", "identity_sources_text", "presentation_messages.identity_sources_text", "risk_audit", "status_history" }) Hide(field, "identity_basic", "raw_evidence");
        foreach (string field in new[] { "evidence", "status_reason", "risk_acceptance.reason" }) Hide(field, "raw_evidence");
        if (!access.Fields("raw_evidence", "technical") && row["evidence"] is JsonArray visible) foreach (var e in visible.OfType<JsonObject>()) { e.Remove("hostname"); e.Remove("channel"); }
        if (row["problem_cohort"] is JsonArray groupKey)
            row["problem_cohort"] = ProblemCohorts.PublicKey(groupKey, ProblemJson.Long(row["id"]), access.Fields("identity_basic", "technical"));
        if (parameters is null) return row;
        var queueRow = ProblemJson.Pick(row, "id", "status", "severity", "title_text", "rule_name", "entity_text", "actor_text", "last_seen_utc",
            "published_at_utc", "occurrence_count", "problem_cohort", "risk_acceptance", "review_hint_text", "suppressed", "assigned_to",
            "assigned_to_text", "evidence_total", "first_seen_utc", "repeat_count", "decoy_id", "decoy_revision");
        if (!includeDescription && !acl) queueRow["evidence_total"] = finding["evidence_count"]?.DeepClone();
        if (!includeDescription && !IsPasswordFinding(rule) && row["entity_messages"] is JsonArray { Count: > 0 } objects)
            queueRow["entity_messages"] = objects.DeepClone();
        if (includeDescription) {
            foreach (string field in new[] { "title", "what_happened", "why_text", "next_text", "actor", "entity_identifiers",
                "identity_sources_text", "status_history", "risk_audit", "linked_case", "evidence", "presentation_messages",
                "entity_messages", "status_message", "severity_message" })
                if (row.TryGetPropertyValue(field, out var value)) queueRow[field] = value?.DeepClone();
            if (IsPasswordFinding(rule)) queueRow.Remove("actor");
            if (access.Fields("identity_basic") && finding["queue_links"] is JsonArray links)
                queueRow["queue_links"] = hideStationSids
                    ? new JsonArray(links.OfType<JsonObject>().Where(link => ProblemRepository.Sid(ProblemJson.Text(link["label"])) is null)
                        .Select(link => link.DeepClone()).ToArray())
                    : links.DeepClone();
        }
        if (finding.ContainsKey("deferred_until")) {
            if (status == "deferred") queueRow["deferred_until"] = finding["deferred_until"]?.DeepClone();
            else if (queueRow["status_history"] is JsonArray history && finding["deferred_until"] is {} expired && ProblemJson.Stamp(expired, out var until)) {
                var ended = new JsonObject { ["id"] = -ProblemJson.Long(finding["id"]), ["old_status"] = "deferred", ["new_status"] = status,
                    ["changed_by"] = "system", ["changed_at"] = expired.DeepClone() };
                int position = 0;
                while (position < history.Count && ProblemJson.Stamp(history[position]?["changed_at"], out var changed) && changed >= until) position++;
                history.Insert(position, ended);
            }
            queueRow["rule_code"] = finding["rule_code"]?.DeepClone();
            AddQueueFact(queueRow, finding, parameters, access, language);
            if (!queueRow.ContainsKey("queue_participant"))
                queueRow["queue_participant"] = (parameters["member"] ?? parameters["account"] ?? parameters["target"] ?? parameters["computer"])?.DeepClone();
            queueRow["queue_group"] = parameters["group"]?.DeepClone();
            if ((finding["presentation_facts"]?["version"] is null || rule == "semantic.qw.password-brute-force") &&
                ProblemJson.Bool(finding["presentation_facts"]?["password_success"]) || rule is "semantic.qw.account-decoy" or "semantic.qw.file-decoy")
                queueRow["severity"] = "critical";
            if (IsPasswordFinding(rule)) {
                var aliases = finding["queue_attack_aliases"];
                var witnesses = finding["presentation_facts"];
                bool identityAllowed = access.Fields("identity_basic");
                bool sourceAllowed = access.Fields("identity_basic", "technical");
                var addresses = sourceAllowed ? AttackAddresses(finding, witnesses, aliases) : null;
                var publishedAddresses = witnesses?["address_count"];
                long knownAddresses = ProblemJson.Long(publishedAddresses);
                int observedAddresses = addresses?.Count ?? 0;
                var addressCount = knownAddresses > 0 && knownAddresses >= observedAddresses
                    ? publishedAddresses?.DeepClone() : observedAddresses > 0 ? JsonValue.Create(observedAddresses) : null;
                queueRow["queue_attack"] = new JsonObject {
                    ["accounts"] = identityAllowed ? AttackAccounts(witnesses, aliases, language) : null,
                    ["addresses"] = addresses,
                    ["address_counts"] = sourceAllowed ? finding["queue_attack_address_counts"]?.DeepClone() : null,
                    ["account_count"] = identityAllowed ? witnesses?["account_count"]?.DeepClone() : null,
                    ["address_count"] = sourceAllowed ? addressCount : null,
                    // Only a published threshold total counts attempts beyond the retained evidence.
                    ["event_count"] = witnesses?["version"] is not null ? witnesses["attempts"]?.DeepClone() : null,
                    ["source_attack"] = ProblemJson.Bool(witnesses?["source_attack"]),
                    ["first"] = witnesses?["first"]?.DeepClone(),
                    ["last"] = witnesses?["last"]?.DeepClone(),
                    ["successful_sign_in"] = sourceAllowed ? witnesses?["password_success"]?.DeepClone() : null,
                    ["successful_sign_in_count"] = sourceAllowed && witnesses?["version"] is not null
                        && witnesses["password_success"] is JsonValue success && success.TryGetValue<bool>(out bool matched) && !matched
                        ? JsonValue.Create(0) : null
                };
                if (sourceAllowed && (finding["queue_origin"] ?? addresses?.FirstOrDefault() ?? parameters["workstation"] ?? parameters["source"]) is { } origin)
                {
                    queueRow["entity_text"] = origin.DeepClone();
                    queueRow["queue_participant"] = origin.DeepClone();
                }
                if (sourceAllowed && parameters["workstation"] is { } workstation)
                    queueRow["queue_attack"]!["workstation"] = workstation.DeepClone();
                if (ProblemJson.Bool(witnesses?["guess_address_group"]))
                    queueRow["queue_attack"]!["guess_address_group"] = true;
            }
        }
        return queueRow;
    }
}
