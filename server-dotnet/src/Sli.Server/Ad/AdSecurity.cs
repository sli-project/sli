using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Ad;

public static class AdSecurity
{
    internal static readonly string[] ChangeViews = ["all", "accounts", "groups", "passwords", "audit"];
    internal static readonly int[] DirectoryChangeEventIds = [5136, 5137, 5139, 5141];
    internal static bool IsDirectoryChange(long id) => id is >= int.MinValue and <= int.MaxValue && DirectoryChangeEventIds.Contains((int)id);
    internal static Guid? OwnAuditGpo(IConfiguration? configuration, long domain)
    {
        var identity = configuration?.GetSection($"Sli:OwnActions:AuditGpo:{domain}");
        return Guid.TryParse(identity?["Guid"], out var id) && id != Guid.Empty
            && identity?["Name"] is { Length: > 0 and <= 256 } ? id : null;
    }

    internal static int[] ChangeEventIds() => AdReportStore.EventIds("security")
        .Where(id => ChangeView(id) is not null)
        .Concat(DirectoryChangeEventIds).Append(4739).Distinct().Order().ToArray();
    internal static string? ChangeView(long id) => id switch
    {
        _ when IsDirectoryChange(id) => "accounts",
        4739 => "audit",
        1102 => null,
        _ => Family(id) switch
        {
            "account_lock" or "account_lifecycle" or "account_change" => "accounts",
            "group_membership" or "group_lifecycle" => "groups",
            "password_operation" => "passwords",
            "audit_configuration" => "audit",
            _ => null
        }
    };

    internal static string? Family(long id) => AdHistory.Map("_SECURITY_EVENT_FAMILY_BY_EVENT_ID")[id.ToString()]?.GetValue<string>();
    public static JsonObject Normalize(IQueryCollection query, bool domainChanges = false)
    {
        var filters = new JsonObject();
        bool changes = domainChanges && query.ContainsKey("changes_view");
        foreach (string key in new[] { "category", "event_id", "outcome", "actor", "target", "group", "source", "q", "entity_id", "event_db_id" })
        {
            string? value = query[key].FirstOrDefault()?.Trim(); if (string.IsNullOrEmpty(value)) continue;
            if (value.EnumerateRunes().Count() > 256) throw new AdInputException("security_events_filter_invalid");
            string name = key switch { "target" => "target_account", "source" => "source_host", _ => key };
            if (key is "event_id" or "entity_id" or "event_db_id")
            {
                if (!long.TryParse(value, out long id) || id <= 0 || key == "event_id" && Family(id) is null && !(changes && (ChangeView(id) is not null || id is 4697 or 7045))) throw new AdInputException("security_events_filter_invalid");
                filters[name] = id;
            }
            else filters[name] = key is "category" or "outcome" ? value.ToLowerInvariant() : value;
        }
        if (filters.Text("category") is {} category && !AdHistory.Map("_SECURITY_EVENT_FAMILY_BY_EVENT_ID").Any(p => p.Value!.GetValue<string>() == category)
            || filters["event_id"] is not null && filters.Text("category") is {} selected && Family(filters.Int("event_id")) != selected
            || filters.Text("outcome") is {} outcome && outcome is not ("success" or "failure" or "unknown")) throw new AdInputException("security_events_filter_invalid");
        if (changes && query["changes_view"].FirstOrDefault() is {} view)
        {
            if (!ChangeViews.Contains(view)) throw new AdInputException("security_events_filter_invalid");
            filters["changes_view"] = view;
            string mode = query["repeat_mode"].FirstOrDefault() ?? "collapsed";
            if (mode is not ("collapsed" or "individual")) throw new AdInputException("security_events_filter_invalid");
            filters["repeat_mode"] = mode;
            string order = query["changes_order"].FirstOrDefault() ?? "desc";
            if (order is not ("asc" or "desc")) throw new AdInputException("security_events_filter_invalid");
            filters["changes_order"] = order;
            if (query["batch"].FirstOrDefault() is {} batch)
            {
                if (mode != "collapsed" || !long.TryParse(batch, out long anchor) || anchor <= 0)
                    throw new AdInputException("security_events_filter_invalid");
                filters["batch"] = anchor;
            }
        }
        return filters;
    }
    private static readonly byte[] CursorPrefix = Encoding.UTF8.GetBytes("sli.security-events.v1\0");
    public static string EncodeCursor(long domain, AdPeriod p, JsonObject filters, DateTimeOffset time, long id, string summaryKey = "")
    {
        var body = new JsonArray("v1", domain, Iso(p.Start), Iso(p.End), Iso(time), id, filters.DeepClone());
        if (summaryKey.Length > 0) body.Add(summaryKey);
        byte[] payload = Encoding.UTF8.GetBytes(body.ToJsonString(new JsonSerializerOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }));
        byte[] signature = SHA256.HashData([.. CursorPrefix, .. payload])[..12];
        return Convert.ToBase64String([.. signature, .. payload]).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }
    public static (DateTimeOffset Time, long Id) DecodeCursor(string cursor, long domain, AdPeriod p, JsonObject filters)
    {
        var decoded = DecodeGroupCursor(cursor,domain,p,filters);
        return (decoded.Time,decoded.Id);
    }
    internal static (DateTimeOffset Time, long Id, string Group) DecodeGroupCursor(string cursor, long domain, AdPeriod p, JsonObject filters)
    {
        try
        {
            if (cursor.Length > 16384) throw new FormatException();
            string base64 = cursor.Replace('-', '+').Replace('_', '/');
            byte[] raw = Convert.FromBase64String(base64.PadRight((base64.Length + 3) / 4 * 4, '='));
            if (raw.Length <= 12 || !CryptographicOperations.FixedTimeEquals(raw[..12], SHA256.HashData([.. CursorPrefix, .. raw[12..]])[..12])) throw new FormatException();
            var body = JsonNode.Parse(raw[12..])!.AsArray();
            if (body.Count is not (7 or 8) || body[0]!.GetValue<string>() != "v1" || body[1]!.GetValue<long>() != domain || body[2]!.GetValue<string>() != Iso(p.Start) || body[3]!.GetValue<string>() != Iso(p.End) || !JsonNode.DeepEquals(body[6], filters) || (body[5]!.GetValue<long>() < 0 || body[5]!.GetValue<long>() == 0 && (body.Count != 8 || body[7]?.ToString().Length != 64))) throw new FormatException();
            return (DateTimeOffset.Parse(body[4]!.GetValue<string>(), CultureInfo.InvariantCulture), body[5]!.GetValue<long>(), body.Count == 8 ? body[7]!.GetValue<string>() : "");
        }
        catch (Exception e) when (e is FormatException or JsonException or InvalidOperationException or ArgumentException or NullReferenceException) { throw new AdInputException("invalid_cursor"); }
    }
    private static (string Value, string? Basis) Outcome(JsonObject row)
    {
        long id = row.Int("event_id");
        if (AdHistory.Map("_SECURITY_EVENT_STATIC_OUTCOME_BY_EVENT_ID")[id.ToString()] is {} value)
            return (value.GetValue<string>(), "event_id");
        string keywords = (row.Text("audit_keywords") ?? "").ToLowerInvariant();
        bool Matches(string outcome) => AdHistory.Taxonomy["SECURITY_AUDIT_" + outcome.ToUpperInvariant() + "_KEYWORDS"]!
            .AsArray().Any(k => k!.GetValue<string>() == keywords) || keywords.Replace(" ", "").Contains("audit" + outcome);
        if (AdHistory.Ids("SECURITY_CHANGE_AUDIT_SUCCESS_EVENT_IDS").Contains((int)id))
            return Matches("failure") ? ("failure", "audit_keywords") : ("success", "event_id");
        if (!AdHistory.Ids("SECURITY_EVENTS_MIXED_OUTCOME_EVENT_IDS").Contains((int)id)) return ("unknown", null);
        foreach (string outcome in new[] { "success", "failure" })
            if (Matches(outcome)) return (outcome, "audit_keywords");
        if (ulong.TryParse(keywords.StartsWith("0x") ? keywords[2..] : keywords, keywords.StartsWith("0x") ? NumberStyles.HexNumber : NumberStyles.Integer, CultureInfo.InvariantCulture, out ulong bits))
        { bool success = (bits & 0x0020000000000000) != 0, failure = (bits & 0x0010000000000000) != 0; if (success != failure) return (success ? "success" : "failure", "audit_keywords"); }
        return ("unknown", null);
    }
    public static JsonObject Compose(AdReportRequest request, IReadOnlyList<JsonObject> events, bool history, bool more, JsonObject categories,
        bool securityStreamDelivering = false)
    {
        var items = new List<JsonObject>();
        foreach (var e in events)
        {
            long id = e.Int("event_id");
            string? family = request.Filters["changes_view"] is not null ? id switch
            {
                _ when IsDirectoryChange(id) => "directory_change",
                4739 => "domain_configuration",
                _ => Family(id),
            } : Family(id);
            if (family is null) throw new AdInputException("security_events_event_invalid");
            if(e["day"] is not null)throw new AdInputException("security_events_event_identity_invalid");
            if (e.Int("event_db_id") <= 0 || items.Any(i => i.Int("event_db_id") == e.Int("event_db_id"))) throw new AdInputException("security_events_event_identity_invalid");
            if (e.Time("time_created_utc") < request.Period!.Start || e.Time("time_created_utc") >= request.Period.End) throw new AdInputException("security_events_event_outside_bounds");
            bool group = AdHistory.Ids("SECURITY_EVENTS_GROUP_EVENT_IDS").Contains((int)id);
            var row = new JsonObject();
            foreach (string k in new[] { "event_db_id", "event_record_id", "event_id" }) row[k] = e[k]?.DeepClone();
            row["domain_id"] = e["domain_id"]?.DeepClone() ?? JsonValue.Create(request.Domain);
            row["event_family"] = family; row["time_created_utc"] = Iso(e.Time("time_created_utc"));
            if (e.WindowsText("side_member_name") is {} sideMember)
            {
                string? existingMember = e.WindowsText("membership_member_name");
                if (existingMember is null || System.Text.RegularExpressions.Regex.IsMatch(existingMember, @"^S-1-(?:\d+-)*\d+$", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
                    e["membership_member_name"] = sideMember;
            }
            row["actor"] = Principal(e, "subject_user_sid", "subject_user_name");
            row["member"] = Principal(e, "membership_member_sid", "membership_member_name");
            row["group"] = group ? Principal(e, "target_user_sid", "target_user_name") : Unknown();
            row["affected_account"] = group ? Unknown() : Principal(e, "target_user_sid", "target_user_name");
            foreach (var (part, entity) in new[] { ("actor", "actor_entity_id"), ("member", "member_entity_id"), (group ? "group" : "affected_account", "target_entity_id") })
                if (e.Int(entity) > 0 && row[part]!.Text("state") == "observed") row[part]!["entity_id"] = e.Int(entity);
            row["source_host"] = e.WindowsText("source_host") is {} host ? Obj(new { state = "observed", hostname = host }) : Unknown();
            if (e.WindowsText("caller_computer") is {} caller)
                row["caller_computer"] = Obj(new { state = "observed", hostname = caller });
            else if (id == 4740)
                row["caller_computer"] = Unknown();
            if (request.Filters["changes_view"] is not null && e.WindowsText("source_ip") is {} source
                && (source.Contains('.') || source.Contains(':')) && System.Net.IPAddress.TryParse(source, out _))
                row["source_ip"] = source;
            var (outcome, basis) = Outcome(e);
            row["outcome"] = outcome == "unknown" ? Unknown("event_outcome_not_proven_by_scoped_contract") : Obj(new { state = "observed", value = outcome, basis });
            if (basis != "event_id" && e.WindowsText("result_code") is {} result) row["outcome"]!["result_code"] = result;
            row["evidence"] = Evidence(e, true);
            if (e["related_event_db_ids"] is {} related) row["evidence"]!["related_event_db_ids"] = related.DeepClone();
            foreach(string key in new[]{"read_representation","source_event_state","authentication_session"})if(e[key] is {} value)row[key]=value.DeepClone();
            string? kind = AdHistory.Map("_SECURITY_EVENT_CHANGE_KIND_BY_EVENT_ID")[id.ToString()]?.GetValue<string>();
            row["change"] = e["source_native_change"]?.DeepClone() ?? AdSecurityHydration.Change(id, e)
                ?? (AdHistory.Kind(id) is not null ? AccountChange(e) : kind is not null ? Obj(new { state = "observed", kind }) : Unknown("source_change_not_established"));
            if (AdHistory.Kind(id) is not null) row["account_change"] = AdHistory.AccountObservation(e);
            if (e.Text("archive_field_state") is {} archive && archive.StartsWith("partial_archive_")) row["archive_fields"] = Obj(new { state = "partial", reason = "archive_" + archive[16..] });
            if (e["event_count"] is not null && family == "authentication") {
                foreach (string key in new[] { "day","event_count","first_seen_utc","last_seen_utc","summary_key","target","source","computer" }) row[key] = e[key]?.DeepClone();
                row["read_representation"] = "short_event";
            }
            items.Add(row);
        }
        foreach (var group in items.GroupBy(r => r.Int("domain_id"))) AdHistory.Prior(group.Where(r => r["account_change"] is not null), "affected_account", "sid", "account_change");
        if (request.Filters.Text("changes_order") != "asc")
            items = items.OrderByDescending(r => r.Time("time_created_utc")).ThenByDescending(r => r.Int("event_db_id")).ThenByDescending(r => r.Text("summary_key"),StringComparer.Ordinal).ToList();
        if (items.Count > request.Limit || items.Count > 0 && !history) throw new AdInputException("security_events_collection_coverage_invalid");
        string state = items.Count > 0 ? "available" : securityStreamDelivering ? "empty"
            : history && request.Filters["changes_view"] is null ? "empty_unverified" : "not_collected";
        var payload = AdHistory.Base("security", request.Domain, request.Period!, request.Limit, false);
        payload["items"] = Array(items); payload["state"] = state; payload["has_more"] = more; payload["filters"] = request.Filters.DeepClone();
        payload["collection_coverage"] = Obj(new { state, history_event_present = history, source_completeness = "not_proven" }); payload["category_coverage"] = categories;
        payload["next_cursor"] = more && items.Count > 0 ? EncodeCursor(request.Domain, request.Period!, request.Filters, items[^1].Time("time_created_utc"), items[^1].Int("event_db_id"), items[^1].Text("summary_key") ?? "") : null;
        payload["limitations"] = Array(new[] { "Rows are source-event observations, not reconstructed account, membership, or audit state.", "Unknown identity and outcome fields were not present in the scoped Storage V2 contract.", "An empty window does not prove complete source coverage." });
        return payload;
    }
    private static JsonObject AccountChange(JsonObject row)
    { var change = (JsonObject)AdHistory.AccountObservation(row)["change"]!.DeepClone(); change["state"] = "observed"; return change; }
    static readonly Dictionary<string, string> CsvOperationsRu = new(StringComparer.OrdinalIgnoreCase)
    {
        ["added"] = "Добавлено", ["removed"] = "Удалено", ["modified"] = "Изменено", ["changed"] = "Изменено", ["pair"] = "Замена"
    };
    static readonly Dictionary<string, string> CsvOperationsEn = new(StringComparer.OrdinalIgnoreCase)
    {
        ["added"] = "Added", ["removed"] = "Removed", ["modified"] = "Modified", ["changed"] = "Changed", ["pair"] = "Replaced"
    };
    static readonly Dictionary<string, string> CsvOutcomesRu = new(StringComparer.OrdinalIgnoreCase)
    {
        ["success"] = "Успешно", ["failure"] = "Отказ", ["failed"] = "Отказ", ["unknown"] = "Не определено"
    };
    static readonly Dictionary<string, string> CsvOutcomesEn = new(StringComparer.OrdinalIgnoreCase)
    {
        ["success"] = "Success", ["failure"] = "Failure", ["failed"] = "Failure", ["unknown"] = "Unknown"
    };
    static readonly Dictionary<string, string> CsvStatesRu = new(StringComparer.OrdinalIgnoreCase)
    {
        ["observed"] = "Наблюдалось", ["partial"] = "Частично", ["complete"] = "Полное", ["unknown"] = "Не определено",
        ["available"] = "Доступно", ["empty"] = "Пусто", ["empty_unverified"] = "Пусто (не подтверждено)", ["not_collected"] = "Не собрано"
    };
    static readonly Dictionary<string, string> CsvStatesEn = new(StringComparer.OrdinalIgnoreCase)
    {
        ["observed"] = "Observed", ["partial"] = "Partial", ["complete"] = "Complete", ["unknown"] = "Unknown",
        ["available"] = "Available", ["empty"] = "Empty", ["empty_unverified"] = "Empty (unverified)", ["not_collected"] = "Not collected"
    };
    static readonly Dictionary<string, string> CsvFamiliesRu = new(StringComparer.OrdinalIgnoreCase)
    {
        ["account_lock"] = "Блокировки учётных записей", ["account_change"] = "Изменения учётных записей",
        ["group_membership"] = "Членство в группах", ["audit_configuration"] = "Политика аудита",
        ["directory_change"] = "Изменения каталога", ["domain_configuration"] = "Политика домена",
        ["password_change"] = "Смена паролей", ["authentication"] = "Входы",
        ["password_operation"] = "Изменение пароля", ["account_lifecycle"] = "Жизненный цикл учётной записи",
        ["group_lifecycle"] = "Изменение групп"
    };
    static readonly Dictionary<string, string> CsvFamiliesEn = new(StringComparer.OrdinalIgnoreCase)
    {
        ["account_lock"] = "Account lockouts", ["account_change"] = "Account changes",
        ["group_membership"] = "Group membership", ["audit_configuration"] = "Audit policy",
        ["directory_change"] = "Directory changes", ["domain_configuration"] = "Domain policy",
        ["password_change"] = "Password changes", ["authentication"] = "Sign-ins",
        ["password_operation"] = "Password change", ["account_lifecycle"] = "Account lifecycle",
        ["group_lifecycle"] = "Group change"
    };
    static readonly Dictionary<string, string> CsvKindsRu = new(StringComparer.OrdinalIgnoreCase)
    {
        ["directory_attribute"] = "Атрибут каталога", ["directory_object"] = "Объект каталога",
        ["certificate_template"] = "Шаблон сертификата", ["domain_policy_changed"] = "Изменение политики домена",
        ["audit_policy_changed"] = "Изменение политики аудита", ["member_added"] = "Добавление участника",
        ["member_removed"] = "Удаление участника", ["group_created"] = "Создание группы", ["group_deleted"] = "Удаление группы",
        ["group_changed"] = "Изменение группы", ["group_type_changed"] = "Изменение типа группы",
        ["created"] = "Создание", ["deleted"] = "Удаление", ["enabled"] = "Включение", ["disabled"] = "Отключение",
        ["locked"] = "Блокировка", ["unlocked"] = "Разблокировка", ["attributes_changed"] = "Изменение атрибутов",
        ["renamed"] = "Переименование", ["password_changed"] = "Смена пароля", ["password_reset"] = "Сброс пароля"
    };
    static readonly Dictionary<string, string> CsvKindsEn = new(StringComparer.OrdinalIgnoreCase)
    {
        ["directory_attribute"] = "Directory attribute", ["directory_object"] = "Directory object",
        ["certificate_template"] = "Certificate template", ["domain_policy_changed"] = "Domain policy changed",
        ["audit_policy_changed"] = "Audit policy changed", ["member_added"] = "Member added",
        ["member_removed"] = "Member removed", ["group_created"] = "Group created", ["group_deleted"] = "Group deleted",
        ["group_changed"] = "Group changed", ["group_type_changed"] = "Group type changed",
        ["created"] = "Created", ["deleted"] = "Deleted", ["enabled"] = "Enabled", ["disabled"] = "Disabled",
        ["locked"] = "Locked", ["unlocked"] = "Unlocked", ["attributes_changed"] = "Attributes changed",
        ["renamed"] = "Renamed", ["password_changed"] = "Password changed", ["password_reset"] = "Password reset"
    };
    static readonly Dictionary<string, string> CsvCoverageRu = new(StringComparer.OrdinalIgnoreCase)
    {
        ["retained_match_present"] = "есть записи", ["no_retained_match"] = "записей нет",
        ["processing_unfinished"] = "обработка не завершена", ["not_selected"] = "не выбрано",
        ["coverage_unavailable"] = "покрытие недоступно"
    };
    static readonly Dictionary<string, string> CsvCoverageEn = new(StringComparer.OrdinalIgnoreCase)
    {
        ["retained_match_present"] = "matches retained", ["no_retained_match"] = "no matches",
        ["processing_unfinished"] = "processing unfinished", ["not_selected"] = "not selected",
        ["coverage_unavailable"] = "coverage unavailable"
    };
    public static string Csv(JsonObject payload, string? timezone = null, bool english = false)
    {
        var output = new StringBuilder(); var items = payload["items"]!.AsArray(); bool more = payload["has_more"]!.GetValue<bool>();
        bool incomplete = more || payload.Text("state") is not ("available" or "empty") || items.Any(i => i!["evidence"]!.Text("state") != "complete");
        string yes = english ? "Yes" : "Да";
        string no = english ? "No" : "Нет";
        var ops = english ? CsvOperationsEn : CsvOperationsRu;
        var outcomes = english ? CsvOutcomesEn : CsvOutcomesRu;
        var states = english ? CsvStatesEn : CsvStatesRu;
        var families = english ? CsvFamiliesEn : CsvFamiliesRu;
        var kinds = english ? CsvKindsEn : CsvKindsRu;
        var covLabels = english ? CsvCoverageEn : CsvCoverageRu;
        string Map(Dictionary<string, string> map, string text) => map.TryGetValue(text, out var label) ? label : text;
        string coverageSummary = payload["category_coverage"] is JsonObject cov && cov.Count > 0
            ? string.Join(", ", cov.Select(kv => $"{Map(families, kv.Key)}: {Map(covLabels, kv.Value.Text("state") ?? "")}"))
            : "";
        string Cell(string? text)
        {
            text ??= "";
            return Sli.Server.Reporting.V2.ReportCsv.QuoteCell(Sli.Server.Reporting.V2.ReportCsv.FormulaSafe(text), ';');
        }
        void Write(IEnumerable<string?> cells) => output.AppendJoin(';', cells.Select(Cell)).Append("\r\n");
        string[] fields = ["event_db_id", "event_id", "event_family", "time_created_utc", "actor.sid", "actor.name", "affected_account.sid", "affected_account.name", "member.sid", "member.name", "group.sid", "group.name", "source_host.hostname", "caller_computer.hostname", "change.state", "change.kind", "change.observed_value", "outcome.state", "outcome.value", "outcome.result_code", "evidence.state", "affected_account.display_name", "affected_account.distinguished_name", "change.attribute", "change.operation"];
        if (english)
            Write(["Event ID", "Code", "Category", "Time", "Initiator SID", "Initiator", "Object SID", "Object", "Member SID", "Member", "Group SID", "Group", "Controller", "Caller computer", "Change state", "Change kind", "Value", "Outcome state", "Outcome", "Outcome code", "Evidence completeness", "Display name", "Object DN", "Attribute", "Operation", "Category coverage", "Has more", "Incomplete"]);
        else
            Write(["ID события", "Код события", "Категория", "Время", "SID исполнителя", "Исполнитель", "SID объекта", "Объект", "SID участника", "Участник", "SID группы", "Группа", "Контроллер", "Компьютер-инициатор", "Состояние изменения", "Тип изменения", "Значение", "Состояние результата", "Результат", "Код результата", "Полнота данных", "Отображаемое имя", "DN объекта", "Атрибут", "Операция", "Покрытие категорий", "Есть ещё", "Неполная выгрузка"]);
        foreach (var row in items)
        {
            var values = fields.Select(path =>
            {
                string? text = path.Split('.').Aggregate(row, (node, key) => node is JsonObject obj ? obj[key] : null)?.ToString();
                if (text is null) return "";
                if (path == "time_created_utc" && timezone is not null)
                    return Sli.Server.Reporting.V2.ReportCsv.FormatLocalTimestamp(text, timezone);
                if (path == "event_family") return Map(families, text);
                if (path is "change.state" or "outcome.state" or "evidence.state") return Map(states, text);
                if (path == "change.kind") return Map(kinds, text);
                if (path == "outcome.value") return Map(outcomes, text);
                if (path == "change.operation") return Map(ops, text);
                return text;
            });
            Write(values.Concat([coverageSummary, more ? yes : no, incomplete ? yes : no]));
        }
        if (items.Count == 0 && incomplete)
        {
            var emptyCells = Enumerable.Repeat("", fields.Length).ToArray();
            emptyCells[14] = Map(states, payload.Text("state") ?? "partial");
            Write(emptyCells.Concat([coverageSummary, more ? yes : no, yes]));
        }
        return output.ToString();
    }
    internal static async Task<JsonObject> ReadAsync(NpgsqlConnection db, AdReportRequest request, CancellationToken ct,Sli.Server.Storage.EventReports.IEventReadService details,IConfiguration? config=null, ILogger? logger=null)
    {
        var scope = await SecurityChainScope.ReadAsync(db, request.SecurityAccess, request.Domain, "Security", request.Export, ct);
        if (scope.Denied) return AdHistory.Base(request.Kind, request.Domain, request.Period!, request.Limit, true);
        request = request with { SecurityServers = scope.Servers };
        var changeFeatures = request.Filters["changes_view"] is null ? null : (await AdJson.ReadAsync(db, """
            select to_regprocedure('public.sli_audit_apply421(bigint,timestamptz)') is not null as maintenance,
                   to_regclass('public.journal_domain_changes550') is not null as indexed
            """, ct)).Single();
        bool countFailures = request.Filters["changes_view"] is null && (await AdJson.ReadAsync(db,
            "select to_regclass('public.failed_logon_counts') is not null as present", ct)).Single()["present"]?.GetValue<bool>() == true;
        bool indexed = changeFeatures?["indexed"]?.GetValue<bool>() == true;
        // In the report's repeatable-read snapshot, rule out empty sources using
        // the change indexes before planning the cold-to-hot duplicate check
        // across every retained hot partition. A hit still needs the scoped read.
        bool cold = true, possibleHistory = true;
        if (indexed)
        {
            const string nativeChanges = """
                domain_id=$1 and public.journal_domain_change_kind550(event_kind)
                and method->>'$channel'='Security' and method->>'$provider'='Microsoft-Windows-Security-Auditing'
                """;
            var sources = (await AdJson.ReadAsync(db, $"""
                select exists(select 1 from event_cold_facts where {nativeChanges}
                              and time_created_utc>=$2 and time_created_utc<$3) as cold,
                       exists(select 1 from journal_domain_changes550 where domain_id=$1)
                       or exists(select 1 from event_cold_facts where {nativeChanges})
                       or exists(select 1 from event_cold_daily where {nativeChanges}) as history
                """, ct, request.Domain, request.Period!.Start.UtcDateTime, request.Period.End.UtcDateTime)).Single();
            cold = sources["cold"]!.GetValue<bool>();
            possibleHistory = sources["history"]!.GetValue<bool>();
        }
        var query = AdSecurityQuery.Create(request,config:config,maintenance:changeFeatures?["maintenance"]?.GetValue<bool>() == true,
            includeCountedFailures:countFailures,indexedChanges:indexed,includeColdChanges:cold);
        var rows = await AdJson.ReadAsync(db, query.SelectSql, ct, query.Args.ToArray());
        var counts = query.ChangeCounts ? rows[0] : null;
        if (counts is not null) rows = rows.Where(r => r["event_db_id"] is not null).ToList();
        bool more = rows.Count > request.Limit; rows = rows.Take(request.Limit).ToList();
        await AdSecurityQuery.ResolveEntitiesAsync(db, rows.Where(r=>r["day"] is null).ToList(), request.Domain, ct);
        bool history = rows.Count > 0 || counts?.Int("all") > 0 || possibleHistory &&
            await AdReportStore.Presence(db, "security", request.Domain, ct,query.Selected.Where(code => code != 7045).ToArray(),config:config,securityServers:scope.Servers);
        var categories = counts is null ? await query.CategoriesAsync(db, ct) : new JsonObject();
        foreach(var row in rows.Where(r=>r["day"] is null)) {
            var fields=JsonNode.Parse(row.Text("compact_fields")!)!.AsObject();
            if(fields["channel"] is {} channel)fields["Channel"]=channel.DeepClone();
            if(AdSecurityHydration.Change(row.Int("event_id"),fields) is {} change)row["source_native_change"]=change;
            if (query.ChangeCounts && row.Int("event_id") == 5136 && row["template_origin"] is not null)
                row["source_native_change"] = CertificateTemplateChange.Describe(row, fields);
            else if (query.ChangeCounts && row.Int("event_id") == 5136 && fields.WindowsText("AttributeLDAPDisplayName") is {} attribute)
            {
                var directoryChange = new JsonObject { ["state"] = "observed", ["kind"] = "directory_attribute", ["attribute"] = attribute };
                string? key = DomainChangeNames.AttributeKey(attribute);
                directoryChange["attribute_key"] = key;
                directoryChange["operation"] = row["directory_pair"]?.GetValue<bool>() == true ? "pair"
                    : DomainChangeNames.Operation(fields.Text("OperationType"));
                if (key is "description" or "display_name" or "user_principal_name" or "version_number"
                    or "sam_account_name" or "group_type" or "gpo_options" or "user_account_control" or "members")
                {
                    directoryChange["observed_value"] = DomainChangeNames.DisplayText(fields.WindowsText("AttributeValue"));
                    if (row.WindowsText("directory_previous_value") is {} previous)
                        directoryChange["observed_before"] = DomainChangeNames.DisplayText(previous);
                }
                row["source_native_change"] = directoryChange;
            }
            else if (query.ChangeCounts && row.Int("event_id") is 5137 or 5139 or 5141)
            {
                string operation = row.Int("event_id") switch { 5137 => "created", 5139 => "moved", _ => "deleted" };
                row["source_native_change"] = Obj(new { state = "observed", kind = "directory_object", operation });
            }
            else if (query.ChangeCounts && row.Int("event_id") == 4739)
            {
                var attributes = new JsonObject();
                foreach (var (source, key) in new[] {
                    ("MinPasswordLength", "minimum_password_length"), ("PasswordHistoryLength", "password_history_length"),
                    ("LockoutThreshold", "lockout_threshold"),
                })
                    if (fields.WindowsText(source) is {} value) attributes[key] = value;
                row["source_native_change"] = Obj(new { state = "observed", kind = "domain_policy_changed", attributes });
            }
            else if (query.ChangeCounts && row.Int("event_id") == 4719 && row["source_native_change"] is JsonObject audit
                && row.Text("audit_delta_values") is {} deltas)
            {
                audit["observed_values"] = JsonNode.Parse(deltas);
                if (row.Text("audit_setting_values") is {} settings)
                    audit["audit_settings"] = JsonNode.Parse(settings);
            }
        }
        bool delivering = query.ChangeCounts && !scope.Limited && rows.Count == 0
            && await AdReportStore.SecurityStreamDelivering(db, request.Domain, ct);
        var result = Compose(request, rows.Where(r=>r["day"] is null).ToArray(), history, more, categories, delivering);
        if (query.ChangeCounts && !scope.Limited && !request.Export && result.Text("state") == "not_collected")
            result["collection_coverage"]!["security_collection"] = new JsonArray(
                await AdReportStore.DomainChangesCollectionAsync(db, request.Domain, config, ct));
        if (counts is not null)
        {
            result["change_counts"] = new JsonObject(ChangeViews.Select(key =>
                KeyValuePair.Create(key, (JsonNode?)JsonValue.Create(counts.Int(key)))));
            result["filtered_count"] = counts.Int("display_count");
            result["change_columns"] = Obj(new
            {
                field = counts["column_field"]!.GetValue<bool>(),
                value = counts["column_value"]!.GetValue<bool>(),
                result = counts["column_result"]!.GetValue<bool>(),
            });
            var sourceById = rows.ToDictionary(row => row.Int("event_db_id"));
            var items = result["items"]!.AsArray().OfType<JsonObject>().ToArray();
            foreach (var item in items)
            {
                var source = sourceById[item.Int("event_db_id")];
                if (source.Int("repeat_count") > 1 && request.Filters["batch"] is null)
                {
                    item["repeat_count"] = source.Int("repeat_count");
                    item["first_seen_utc"] = source["first_seen_utc"]?.DeepClone();
                    if (source.Int("audit_problem_id") > 0)
                    {
                        item["audit_problem_batch"] = true;
                        item["audit_batch_same_host"] = source["audit_batch_same_host"]?.DeepClone();
                        item["audit_batch_same_actor"] = source["audit_batch_same_actor"]?.DeepClone();
                    }
                }
                if (source.WindowsText("subject_domain_name") is { } actorDomain && item["actor"]?["name"] is not null)
                    item["actor"]!["domain"] = DomainChangeNames.DisplayText(actorDomain);
                item["channel"] = source["event_channel"]?.DeepClone();
                if (source.Text("side_events") is {} sideEvents)
                    item["side_events"] = JsonNode.Parse(sideEvents);
                if (source.Int("problem_id") is > 0 and var problemId)
                    item["change_problem"] = Obj(new { id = problemId, severity = source.Text("problem_severity") });
                if ((source.Text("directory_object") ?? source.Text("directory_target")) is {} objectName)
                    item["affected_account"] = Obj(new { state = "observed", name = objectName });
            }
            await DomainChangeNames.AddAsync(db, request, items, sourceById, ct);
            if (request.IncludeChangeSnapshotValues)
                await DomainChangeSnapshotValues.AddAsync(db, request.Domain, items, ct);
        }
        result["daily_summaries"] = Array(rows.Where(r=>r["day"] is not null).Select(r => new {
            day=r.Time("time_created_utc").ToString("yyyy-MM-dd",CultureInfo.InvariantCulture),
            event_id=r.Int("event_id"),domain_id=r.Int("domain_id"),actor=r.Text("actor"),target=r.Text("target"),
            source=r.Text("source"),computer=r.Text("computer"),event_count=r.Int("event_count"),
            first_seen_utc=r["first_seen_utc"]?.DeepClone(),last_seen_utc=r["last_seen_utc"]?.DeepClone(),summary_key=r.Text("summary_key") }));
        if(rows.Count>0){result["state"]="available";result["collection_coverage"]!["state"]="available";}
        if (scope.Limited)
        {
            result["state"] = "partial";
            result["collection_coverage"]!["state"] = "scope_limited";
            result["collection_coverage"]!["scope_limited"] = true;
        }
        result["next_cursor"] = more && rows.Count>0 ? EncodeCursor(request.Domain,request.Period!,request.Filters,
            rows[^1].Time("time_created_utc"),rows[^1].Int("event_db_id"),rows[^1].Text("summary_key")??"") : null;
        return result;
    }
}
