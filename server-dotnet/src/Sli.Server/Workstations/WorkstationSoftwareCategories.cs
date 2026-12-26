using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Access;
using Sli.Server.Access.Administration;
using Sli.Server.Agents.Diagnostics;
using Sli.Server.Auth.Lifecycle;
using Sli.Server.Reporting.V2;

namespace Sli.Server.Workstations;

// The caller owns the transaction, including all version and audit writes.
internal sealed class WorkstationSoftwareCategories(
    HttpContext context, AccessFacts facts, AccessDecision access, NpgsqlConnection db, NpgsqlTransaction tx,
    AssignmentActor actor, string actorText, bool writesPaused)
{
    private const string InvalidCategory = "unwanted_category_update_invalid";
    private const string InvalidException = "unwanted_exception_invalid";
    private const int MaxCategoryBody = 256 * 1024;
    private const int MaxExceptionChanges = 64;
    private static readonly IReadOnlySet<string> RequiredFields = WorkstationReportContract.Fields.ToHashSet(StringComparer.Ordinal);
    private readonly CancellationToken ct = context.RequestAborted;

    internal sealed class InvalidField(string fieldName, string code = InvalidCategory) : Exception(code)
    {
        internal string Field => fieldName;
    }

    internal static bool CanEdit(AccessDecision access) =>
        access.Capabilities.Decide("workstations.read").Allowed &&
        ResourceAccessDecisions.ReportAction(access, WorkstationWorkspaceReader.Key, "view", null, RequiredFields).Allowed;

    private static void CheckKeys(JsonElement value, string field, string error, params string[] allowed)
    {
        if (value.ValueKind != JsonValueKind.Object) throw new InvalidField(field, error);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in value.EnumerateObject())
        {
            if (!allowed.Contains(property.Name)) throw new InvalidField(field, error);
            if (!seen.Add(property.Name)) throw new InvalidField(property.Name, error);
        }
        if (seen.Count == 0) throw new InvalidField(field, error);
    }

    private static string Text(JsonElement value, string field, int limit, string error = InvalidCategory,
        bool allowEmpty = false, bool exact = false)
    {
        if (value.ValueKind != JsonValueKind.String) throw new InvalidField(field, error);
        string raw = value.GetString()!;
        string text = raw.Trim();
        if (raw.Any(char.IsControl) || (!allowEmpty && text.Length == 0)
            || (exact && text != raw) || text.EnumerateRunes().Count() > limit)
            throw new InvalidField(field, error);
        return text;
    }

    private static JsonElement Required(JsonElement root, string key, string error = InvalidCategory) =>
        root.TryGetProperty(key, out var value) ? value : throw new InvalidField(key, error);

    private static bool Enabled(JsonElement value) =>
        value.ValueKind is JsonValueKind.True or JsonValueKind.False ? value.GetBoolean() : throw new InvalidField("enabled");

    private static string Severity(JsonElement value, bool allowAutomatic)
    {
        string level = Text(value, "severity", 9, exact: true);
        if (level is "critical" or "high" or "medium" or "low" || (allowAutomatic && level == "automatic"))
            return level;
        throw new InvalidField("severity");
    }

    private static JsonArray Patterns(JsonElement value, bool creating, bool legacy = false)
    {
        if (value.ValueKind != JsonValueKind.Array || value.GetArrayLength() > 64
            || (creating && value.GetArrayLength() == 0))
            throw new InvalidField("patterns");
        var result = new JsonArray();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var element in value.EnumerateArray())
        {
            string pattern = Text(element, "patterns", 256);
            if (seen.Add(pattern)) result.Add(pattern);
            else if (!legacy) throw new InvalidField("patterns");
        }
        return result;
    }

    private static (string Ru, string En) Names(JsonElement value, JsonObject? original)
    {
        if (value.ValueKind == JsonValueKind.String)
        {
            string name = Text(value, "name", 80);
            return (name, name);
        }
        CheckKeys(value, "name", InvalidCategory, "ru", "en");
        if (original is null || !value.TryGetProperty("ru", out var ru) || !value.TryGetProperty("en", out var en)
            || Text(ru, "name", 80, exact: true) != original.Text("name_ru")
            || Text(en, "name", 80, exact: true) != original.Text("name_en"))
            throw new InvalidField("name");
        return (original.Text("name_ru")!, original.Text("name_en")!);
    }

    private sealed record Addition(string Station, string Pattern, string Reason);

    private static Addition ReadAddition(JsonElement value, bool legacy)
    {
        if (legacy)
            CheckKeys(value, "body", InvalidException, "station_key", "category_id", "pattern", "reason");
        else
            CheckKeys(value, "exceptions_add", InvalidException, "station_key", "pattern", "reason");
        string station = Text(Required(value, "station_key", InvalidException), "station_key", 128, InvalidException);
        string pattern = Text(Required(value, "pattern", InvalidException), "pattern", 256, InvalidException);
        string reason = value.TryGetProperty("reason", out var r) && r.ValueKind != JsonValueKind.Null
            ? Text(r, "reason", 500, InvalidException, allowEmpty: true) : "";
        return new(station, pattern, reason);
    }

    private static (List<Addition> Add, List<Guid> Remove) Changes(JsonElement root)
    {
        var add = new List<Addition>();
        var remove = new List<Guid>();
        if (root.TryGetProperty("exceptions_add", out var additions))
        {
            if (additions.ValueKind != JsonValueKind.Array || additions.GetArrayLength() > MaxExceptionChanges)
                throw new InvalidField("exceptions_add");
            foreach (var value in additions.EnumerateArray())
                add.Add(ReadAddition(value, legacy: false));
        }
        if (root.TryGetProperty("exceptions_remove", out var removals))
        {
            if (removals.ValueKind != JsonValueKind.Array || removals.GetArrayLength() + add.Count > MaxExceptionChanges)
                throw new InvalidField("exceptions_remove");
            foreach (var value in removals.EnumerateArray())
            {
                if (value.ValueKind != JsonValueKind.String || !Guid.TryParseExact(value.GetString(), "D", out var id)
                    || id == Guid.Empty || remove.Contains(id))
                    throw new InvalidField("exceptions_remove");
                remove.Add(id);
            }
        }
        return (add, remove);
    }

    // A single lock protects the cross-language namespace and the last available slot.
    // Take it before a category row. Station-only writes never need this lock.
    private Task LockNamesAsync() => Ws.Exec(db,
        "select pg_advisory_xact_lock(hashtext('sli_workstation_software_categories761'))", ct);

    private async Task<int> CheckNamesAsync(string? id, string ru, string en)
    {
        var rows = await Ws.Rows(db, """
            select category_id, display_name_ru, display_name_en, sort_order
            from public.workstation_unwanted_software_categories625
            """, ct);
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ru, en };
        if (rows.Any(row => row.Text("category_id") != id &&
            (names.Contains(row.Text("display_name_ru")!.Trim()) || names.Contains(row.Text("display_name_en")!.Trim()))))
            throw new WorkstationException("category_name_taken", 409);
        if (id is not null) return 0;
        if (rows.Count >= 64) throw new WorkstationException("category_limit", 409);
        // Reserve the original display positions even if a built-in has been deleted.
        var lastBuiltIn = (int)(await Ws.Scalar(db,
            "select coalesce(max(sort_order),0) from public.workstation_software_originals761", ct))!;
        return checked((int)Math.Max(lastBuiltIn, rows.Select(r => r.Number("sort_order")).DefaultIfEmpty().Max()) + 1);
    }

    private async Task<List<JsonObject>> ReadCategoriesAsync(string? id = null, bool forUpdate = false)
    {
        const string query = """
            select c.category_id, c.version, c.display_name_en, c.display_name_ru, c.enabled, c.severity,
                   c.severity_chosen, c.action_mode, c.patterns, c.sort_order, c.updated_at as updated_at_utc, c.updated_by,
                   o.severity_mode as original_severity_mode, o.severity as original_severity,
                   o.sort_order as original_sort_order, o.deleted_at is not null as original_deleted,
                   case when o.category_id is not null then jsonb_build_object(
                       'name_ru',o.display_name_ru,'name_en',o.display_name_en,
                       'severity',case when o.severity_mode='automatic' then null else o.severity end,
                       'patterns',o.patterns) end as original
            from public.workstation_unwanted_software_categories625 c
            left join public.workstation_software_originals761 o on o.category_id=c.category_id
            """;
        if (id is null) return await Ws.Rows(db, query + " order by c.sort_order,c.category_id", ct);
        return await Ws.Rows(db, query + " where c.category_id=@p0" + (forUpdate ? " for update of c" : ""), ct, id);
    }

    private async Task<JsonObject> CategoryAsync(string id, bool forUpdate = false) =>
        (await ReadCategoriesAsync(id, forUpdate)).SingleOrDefault()
            ?? throw new WorkstationException("unwanted_category_not_found", 404);

    // Version is checked separately. Hash persisted edit state before presentation defaults,
    // without timestamps, display ordering of exception rows or request-specific values.
    private static string StateTag(JsonObject row)
    {
        var original = row["original"] as JsonObject;
        var state = new
        {
            category_id = row.Text("category_id"),
            name_ru = row.Text("display_name_ru"),
            name_en = row.Text("display_name_en"),
            enabled = row["enabled"],
            severity = row["severity"],
            severity_chosen = row["severity_chosen"],
            action_mode = row["action_mode"],
            patterns = row["patterns"],
            sort_order = row["sort_order"],
            original = original is null ? null : new
            {
                name_ru = original.Text("name_ru"),
                name_en = original.Text("name_en"),
                severity_mode = row["original_severity_mode"],
                severity = row["original_severity"],
                patterns = original["patterns"],
                sort_order = row["original_sort_order"],
                deleted = row["original_deleted"]
            },
            exceptions = row["exceptions"]!.AsArray().Select(node => node!.AsObject())
                .OrderBy(item => item.Text("exception_id"), StringComparer.Ordinal)
                .Select(item => new
                {
                    exception_id = item.Text("exception_id"),
                    category_id = item.Text("category_id"),
                    station_key = item.Text("station_key"),
                    pattern = item["pattern"],
                    reason = item["reason"]
                })
        };
        return Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(state)));
    }

    private static JsonObject EditorItem(JsonObject row)
    {
        var original = row["original"] as JsonObject;
        bool chosen = row["severity_chosen"]!.GetValue<bool>();
        bool automatic = original is not null && original["severity"] is null;
        var item = Ws.Pick(row, "category_id", "version", "enabled", "severity", "severity_chosen", "patterns", "original");
        item["name_ru"] = row.Text("display_name_ru");
        item["name_en"] = row.Text("display_name_en");
        item["built_in"] = original is not null;
        item["modified"] = original is not null &&
            (item.Text("name_ru") != original.Text("name_ru") || item.Text("name_en") != original.Text("name_en")
             || (automatic ? chosen : item.Text("severity") != original.Text("severity"))
             || !JsonNode.DeepEquals(item["patterns"], original["patterns"]));
        item["state_tag"] = StateTag(row);
        item["exceptions"] = row["exceptions"]!.DeepClone();
        if (automatic && !chosen) item["severity"] = WorkstationControlsReader.ProfileSeverity(null);
        return item;
    }

    // Use the same bound population and scope as ResolveStationAsync, in one batch.
    // Missing/ambiguous stations must not look like a category with fewer exceptions.
    private async Task LoadExceptionsAsync(IReadOnlyList<JsonObject> items)
    {
        var byId = items.ToDictionary(row => row.Text("category_id")!, StringComparer.Ordinal);
        foreach (var row in items) row["exceptions"] = new JsonArray();
        var scope = WorkstationAgentScope.Build(facts, access, reportKey: WorkstationWorkspaceReader.Key, workspace: true);
        await using var query = new NpgsqlCommand(WorkstationWorkspaceReader.Population + $$"""

            , visible as materialized (select a.station_id, a.agent_key from bound a where {{scope.Sql}}),
            keys as (
                select station_id as key from visible
                union all
                select agent_key from visible where agent_key is not null and agent_key <> station_id
            ), unambiguous as (select key from keys group by key having count(*)=1)
            select case when s.key is not null then jsonb_build_object(
                    'exception_id', e.exception_id::text, 'station_key', e.station_key,
                    'category_id', e.category_id, 'pattern', e.pattern, 'reason', e.reason)::text end
            from public.workstation_unwanted_software_exceptions625 e
            left join unambiguous s on s.key=e.station_key
            where e.category_id=any(@categories)
            order by e.created_at desc, e.exception_id
            """, db, tx);
        foreach (var parameter in scope.Parameters) query.Parameters.Add(parameter);
        query.Parameters.AddWithValue("categories", byId.Keys.ToArray());
        await using var reader = await query.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            if (reader.IsDBNull(0)) throw new WorkstationException("category_exceptions_unavailable", 409);
            var exception = JsonNode.Parse(reader.GetString(0))!.AsObject();
            byId[exception.Text("category_id")!]["exceptions"]!.AsArray().Add(exception);
        }
    }

    internal async Task<(int, JsonObject)> DeletePreviewAsync()
    {
        var clock = context.RequestServices.GetService<TimeProvider>() ?? TimeProvider.System;
        var (period, from, to) = WorkstationControlsReader.ParsePeriod(context.Request.Query, clock.GetUtcNow());
        var eventFields = new HashSet<string>(["security", "technical"], StringComparer.Ordinal);
        if (!ResourceAccessDecisions.ReportAction(access, "events.explorer", "view", null, eventFields).Allowed
            || eventFields.Any(field => !access.Capabilities.Decide("field." + field).Allowed))
            throw new WorkstationException("insufficient_permissions", 403);
        var (stations, incomplete) = await PreviewStationsAsync();
        var rows = await ReadCategoriesAsync();
        await LoadExceptionsAsync(rows);
        // The editor accepts a retained agent key, but report matching uses the current station ID.
        // Keep authorization and unresolved exceptions ahead of an indeterminate impact.
        var agentAliases = stations.Select(s => s.Text("agent_key")).Where(key => key is not null)
            .ToHashSet(StringComparer.Ordinal);
        if (incomplete || stations.Count == 0 || rows.SelectMany(row => row["exceptions"]!.AsArray())
            .Any(exception => agentAliases.Contains(exception!.Text("station_key"))))
            throw new WorkstationException("category_impact_unavailable", 503);
        string id = context.Request.RouteValues["categoryId"]?.ToString() ?? "";
        var selected = rows.SingleOrDefault(category => category.Text("category_id") == id)
            ?? throw new WorkstationException("unwanted_category_not_found", 404);
        long losing = await WorkstationControlsReader.DeletionImpactAsync(db, tx, stations, rows, id, from, to, access, ct);
        return (200, new JsonObject
        {
            ["category_id"] = id,
            ["version"] = selected.Number("version"),
            ["state_tag"] = StateTag(selected),
            ["period"] = period,
            ["from_utc"] = from,
            ["to_utc"] = to,
            ["pattern_count"] = selected["patterns"]!.AsArray().Count,
            ["programs_losing_unwanted"] = losing,
            ["removes_installed_programs"] = false,
        });
    }

    private async Task<(List<JsonObject> Stations, bool Incomplete)> PreviewStationsAsync()
    {
        var scope = WorkstationAgentScope.Build(facts, access, reportKey: WorkstationWorkspaceReader.Key, workspace: true);
        if (scope.UnresolvedScope) throw new WorkstationException("insufficient_permissions", 403);
        // An unmatched directory row can also mean two agents, a previous binding,
        // or a failed match. Do not suppress a row merely because the join was empty.
        await using var cmd = new NpgsqlCommand(WorkstationWorkspaceReader.Population + $$"""
            select a.station_id, a.server_id, a.domain_id, a.source_instance_id,
                   a.transport_agent_id, ({{scope.Sql}}) is true as allowed,
                   case when a.transport_agent_id is null then exists (
                       select from sli_plugin_workstations.station_inventory si
                       cross join lateral (select lower(rtrim(btrim(si.ad_snapshot_metadata->>'dns_host_name'),'.')) as dns) name
                       where si.ad_computer_id=a.entity_id and si.station_id=a.station_id and si.domain_id=a.domain_id
                         and si.station_type='workstation' and si.association_status='unlinked'
                         and si.agent_key is null and si.entity_id is null and length(name.dns)<=253
                         and name.dns ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?([.][a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'
                         and not exists(select from ad_context_entity_versions v where v.entity_id=a.entity_id
                             and v.source_section='directory_accounts'
                             and lower(rtrim(btrim(v.attributes_json#>>'{attributes,dns_host_name}'),'.'))<>name.dns)
                         and not exists(select from bindings b where b.computer_entity_id=a.entity_id)
                         and not exists(select from sli_agent_group_requests r where r.computer_entity_id=a.entity_id)
                         and not exists(select from core_entity_associations r where r.target_entity_id=a.entity_id
                                        and r.relation='directory_computer')
                         and not exists(select from sli_plugin_workstations.observations o where o.ad_computer_id=a.entity_id)
                         and not exists(select from directory d where d.station_id<>a.station_id
                             and lower(rtrim(btrim(d.metadata->>'dns_host_name'),'.'))=name.dns)
                         and not exists(select from servers s where s.domain_id=si.domain_id and
                             (lower(rtrim(btrim(s.fqdn),'.'))=name.dns
                              or split_part(lower(rtrim(btrim(s.hostname),'.')),'.',1)=split_part(name.dns,'.',1)))
                         and not exists(select from sli_agents candidate
                             cross join lateral (select lower(rtrim(btrim(candidate.registration_host_name),'.$')) as host) n
                             where n.host=name.dns or n.host=split_part(name.dns,'.',1)
                                or exists(select from ad_context_entity_aliases alias where alias.entity_id=a.entity_id
                                    and alias.alias_type='sam_account_name'
                                    and alias.normalized_value=split_part(n.host,'.',1)||'$'))
                   ) else false end as directory_only, nullif(a.agent_key,a.station_id) as agent_alias
            from bound a order by a.station_id
            """, db, tx);
        foreach (var parameter in scope.Parameters) cmd.Parameters.Add(parameter);
        var stations = new List<JsonObject>();
        var bindings = new HashSet<(long Server, long Domain, Guid Source)>();
        bool missingSource = false;
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            if (!reader.GetBoolean(5)) throw new WorkstationException("insufficient_permissions", 403);
            if (reader.GetBoolean(6)) continue;
            if (reader.IsDBNull(4) || reader.IsDBNull(1) || reader.IsDBNull(2) || reader.IsDBNull(3) ||
                !Guid.TryParse(reader.GetString(3), out var source) || source == Guid.Empty)
            {
                missingSource = true;
                continue;
            }
            if (!bindings.Add((reader.GetInt64(1), reader.GetInt64(2), source))) missingSource = true;
            var station = new JsonObject
            {
                ["station_id"] = reader.GetString(0), ["server_id"] = reader.GetInt64(1),
                ["agent_key"] = reader.IsDBNull(7) ? null : reader.GetString(7),
                ["domain_id"] = reader.GetInt64(2), ["source_instance_id"] = source.ToString("D"),
            };
            if (!WorkstationWorkspaceReader.CanReadChannel(access, station, "Security"))
                throw new WorkstationException("insufficient_permissions", 403);
            stations.Add(station);
        }
        return (stations, missingSource);
    }

    internal async Task<(int, JsonObject)> ListAsync()
    {
        var rows = await ReadCategoriesAsync();
        await LoadExceptionsAsync(rows);
        var items = rows.Select(EditorItem).ToList();
        var deleted = await Ws.Rows(db, """
            select category_id,display_name_ru as name_ru,display_name_en as name_en
            from public.workstation_software_originals761 where deleted_at is not null order by sort_order,category_id
            """, ct);
        return (200, new JsonObject { ["items"] = Ws.Array(items), ["deleted"] = Ws.Array(deleted) });
    }

    private Task JournalAsync(string action, string target, string key, object details, string? reason = null) =>
        AssignmentAudit.AppendEventAsync(tx, actor, action, null, null, target, key, reason, details,
            context.Connection.RemoteIpAddress?.ToString(), ct);

    private static JsonObject Definition(JsonObject row) =>
        Ws.Pick(row, "display_name_ru", "display_name_en", "enabled", "severity", "severity_chosen", "patterns");

    private Task AuditCategoryAsync(JsonObject? before, JsonObject result) =>
        JournalAsync(before is null ? "workstation_unwanted_category_created" : "workstation_unwanted_category_updated",
            "workstation_unwanted_category", result.Text("category_id")!, new
            {
                enabled = result["enabled"]!.GetValue<bool>(),
                severity = result.Text("severity"),
                pattern_count = result["patterns"]!.AsArray().Count,
                previous = before is null ? null : Definition(before),
                current = Definition(result)
            });

    private WorkstationException UpgradeInProgress()
    {
        context.Response.Headers.RetryAfter = "30";
        return new WorkstationException("upgrade_in_progress", StatusCodes.Status503ServiceUnavailable);
    }

    internal async Task<(int, JsonObject)> CreateAsync()
    {
        if (writesPaused) throw UpgradeInProgress();
        using var body = await AuthJsonBody.ReadAsync(context, ct, MaxCategoryBody);
        var root = body.RootElement;
        CheckKeys(root, "body", InvalidCategory, "name", "enabled", "severity", "patterns");
        string name = Text(Required(root, "name"), "name", 80);
        string level = Severity(Required(root, "severity"), allowAutomatic: false);
        bool enabled = Enabled(Required(root, "enabled"));
        var patterns = Patterns(Required(root, "patterns"), creating: true);
        await LockNamesAsync();
        int order = await CheckNamesAsync(null, name, name);
        string id = "custom_" + Guid.NewGuid().ToString("N");
        await Ws.Exec(db, """
            insert into public.workstation_unwanted_software_categories625
                (category_id,display_name_ru,display_name_en,enabled,severity,severity_chosen,patterns,sort_order,updated_by)
            values (@p0,@p1,@p1,@p2,@p3,true,@p4,@p5,@p6)
            """, ct, id, name, enabled, level, patterns, order, actorText);
        var result = await CategoryAsync(id);
        await AuditCategoryAsync(null, result);
        await LoadExceptionsAsync([result]);
        return (201, EditorItem(result));
    }

    internal async Task<(int, JsonObject)> SaveAsync(bool legacy)
    {
        if (writesPaused) throw UpgradeInProgress();
        string id = (context.Request.RouteValues["categoryId"]?.ToString() ?? "").Trim();
        if (id.Length is 0 or > 64 || id.Any(char.IsControl))
            throw new WorkstationException("unwanted_category_not_found", 404);
        using var body = await AuthJsonBody.ReadAsync(context, ct, legacy ? 16 * 1024 : MaxCategoryBody);
        var root = body.RootElement;
        long expected = 0;
        string? expectedState = null;
        if (legacy)
            CheckKeys(root, "body", InvalidCategory, "enabled", "severity", "patterns");
        else
        {
            CheckKeys(root, "body", InvalidCategory, "expected_version", "expected_state_tag", "name", "enabled", "severity", "patterns",
                "exceptions_add", "exceptions_remove");
            var version = Required(root, "expected_version");
            if (version.ValueKind != JsonValueKind.Number || !version.TryGetInt64(out expected) || expected < 1)
                throw new InvalidField("expected_version");
            var tag = Required(root, "expected_state_tag");
            if (tag.ValueKind != JsonValueKind.String || tag.GetString() is not { Length: 64 } token
                || !token.All(char.IsAsciiHexDigit))
                throw new InvalidField("expected_state_tag");
            expectedState = token;
        }
        var (add, remove) = Changes(root);
        if (add.Count + remove.Count == 0 && !root.EnumerateObject().Any(p => p.Name is "name" or "enabled" or "severity" or "patterns"))
            throw new InvalidField("body");

        bool rename = root.TryGetProperty("name", out var name);
        if (rename) await LockNamesAsync();
        var before = await CategoryAsync(id, forUpdate: true);
        if (!legacy)
        {
            if (expected != before.Number("version"))
                throw new WorkstationException("category_changed", 409);
            // Every exception writer takes this category lock before changing the set.
            await LoadExceptionsAsync([before]);
            if (!string.Equals(expectedState, StateTag(before), StringComparison.Ordinal))
                throw new WorkstationException("category_changed", 409);
        }

        var change = Definition(before);
        var original = before["original"] as JsonObject;
        if (rename)
        {
            var (ru, en) = Names(name, original);
            await CheckNamesAsync(id, ru, en);
            change["display_name_ru"] = ru;
            change["display_name_en"] = en;
        }
        if (root.TryGetProperty("enabled", out var enabled)) change["enabled"] = Enabled(enabled);
        if (root.TryGetProperty("severity", out var severity))
        {
            string level = Severity(severity, !legacy && id == "unsigned_user" && original is not null && original["severity"] is null);
            // Legacy storage uses high for the automatic profile. The choice flag disambiguates explicit high.
            change["severity"] = level == "automatic" ? "high" : level;
            change["severity_chosen"] = level != "automatic";
        }
        if (root.TryGetProperty("patterns", out var patterns))
            change["patterns"] = Patterns(patterns, creating: false, legacy);

        foreach (var exception in remove) await RemoveAsync(id, exception);
        foreach (var addition in add) await AddAsync(id, addition);

        // The ordinary scoped report exposes these timestamps and actors. Never signal a remote
        // exception edit through them, including a submission of the unchanged definition.
        if (JsonNode.DeepEquals(Definition(before), change))
            await AdvanceVersionAsync(id);
        else
            await Ws.Exec(db, """
                update public.workstation_unwanted_software_categories625
                set display_name_ru=@p1, display_name_en=@p2, enabled=@p3, severity=@p4, severity_chosen=@p5,
                    patterns=@p6, updated_at=statement_timestamp(), updated_by=@p7, version=version+1
                where category_id=@p0
                """, ct, id, change.Text("display_name_ru"), change.Text("display_name_en"),
                change["enabled"]!.GetValue<bool>(), change.Text("severity"), change["severity_chosen"]!.GetValue<bool>(),
                change["patterns"], actorText);

        var result = await CategoryAsync(id);
        await AuditCategoryAsync(before, result);
        if (legacy)
            return (200, Ws.Pick(result, "category_id", "display_name_en", "display_name_ru", "severity", "enabled",
                "action_mode", "patterns", "sort_order", "updated_at_utc", "updated_by"));
        await LoadExceptionsAsync([result]);
        return (200, EditorItem(result));
    }

    private async Task AdvanceVersionAsync(string categoryId)
    {
        if (await Ws.Exec(db, """
            update public.workstation_unwanted_software_categories625
            set version=version+1 where category_id=@p0
            """, ct, categoryId) != 1)
            throw new WorkstationException("unwanted_category_not_found", 404);
    }

    private async Task<JsonObject> AddAsync(string categoryId, Addition addition, bool standalone = false)
    {
        var station = await WorkstationWorkspaceReader.ResolveStationAsync(db, tx, facts, addition.Station, ct);
        if (writesPaused) throw UpgradeInProgress();
        string canonical = station.Text("station_id")!;
        if (standalone) await AdvanceVersionAsync(categoryId);
        string json;
        try
        {
            json = (string)(await Ws.Scalar(db, """
                insert into public.workstation_unwanted_software_exceptions625
                    (station_key, category_id, pattern, reason, created_by)
                values (@p0,@p1,@p2,@p3,@p4)
                returning jsonb_build_object('exception_id',exception_id::text,'station_key',station_key,
                    'category_id',category_id,'pattern',pattern,'reason',reason,
                    'created_at_utc',created_at,'created_by',created_by)::text
                """, ct, canonical, categoryId, addition.Pattern, addition.Reason, actorText))!;
        }
        catch (PostgresException ex) when (ex.SqlState == PostgresErrorCodes.UniqueViolation)
        {
            throw new WorkstationException("unwanted_exception_already_exists", 409);
        }
        var result = JsonNode.Parse(json)!.AsObject();
        await JournalAsync("workstation_unwanted_exception_created", "workstation_unwanted_exception",
            result.Text("exception_id")!, new { station_key = canonical, category_id = categoryId, pattern = addition.Pattern },
            addition.Reason.Length == 0 ? null : addition.Reason);
        return result;
    }

    private static WorkstationException MissingException() => new("unwanted_exception_not_found", 404);

    private async Task CheckRemovalStationAsync(string station)
    {
        try
        {
            await WorkstationWorkspaceReader.ResolveStationAsync(db, tx, facts, station, ct);
        }
        catch (ReportRequestException ex) when (ex.Status == 404)
        {
            throw MissingException();
        }
    }

    private async Task RemoveAsync(string categoryId, Guid id)
    {
        // Both routes have locked the category first. Check ownership again under the exception lock.
        var row = (await Ws.Rows(db, """
            select station_key, pattern from public.workstation_unwanted_software_exceptions625
            where category_id=@p0 and exception_id=@p1 for update
            """, ct, categoryId, id)).SingleOrDefault() ?? throw MissingException();
        string station = row.Text("station_key")!;
        await CheckRemovalStationAsync(station);
        if (await Ws.Exec(db, """
            delete from public.workstation_unwanted_software_exceptions625 where category_id=@p0 and exception_id=@p1
            """, ct, categoryId, id) != 1)
            throw MissingException();
        await JournalAsync("workstation_unwanted_exception_deleted", "workstation_unwanted_exception", id.ToString("D"),
            new { station_key = station, category_id = categoryId, pattern = row.Text("pattern") });
    }

    internal async Task<(int, JsonObject)> CreateExceptionAsync()
    {
        using var body = await AuthJsonBody.ReadAsync(context, ct, 4096);
        var addition = ReadAddition(body.RootElement, legacy: true);
        string id = Text(Required(body.RootElement, "category_id", InvalidException), "category_id", 64, InvalidException);
        return (201, await AddAsync(id, addition, standalone: true));
    }

    internal async Task<(int, JsonObject)> DeleteExceptionAsync()
    {
        if (!Guid.TryParseExact(context.Request.RouteValues["exceptionId"]?.ToString(), "D", out var id))
            throw MissingException();
        // Discovery is not a lock: a card can remove this exception while we wait for its category.
        var owner = (await Ws.Rows(db, """
            select category_id, station_key from public.workstation_unwanted_software_exceptions625 where exception_id=@p0
            """, ct, id)).SingleOrDefault() ?? throw MissingException();
        if (writesPaused)
        {
            await CheckRemovalStationAsync(owner.Text("station_key")!);
            throw UpgradeInProgress();
        }
        string categoryId = owner.Text("category_id")!;
        await AdvanceVersionAsync(categoryId);
        await RemoveAsync(categoryId, id);
        return (200, new JsonObject { ["deleted"] = true, ["exception_id"] = id.ToString("D") });
    }
}
