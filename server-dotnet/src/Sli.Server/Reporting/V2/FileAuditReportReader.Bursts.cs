using System.Globalization;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Server.Semantic;

namespace Sli.Server.Reporting.V2;

public sealed partial class FileAuditReportReader
{
    private const string FileBurstUnit = "file_burst";
    private const string MassRowsSql =
        "select sli_plugin_file_audit.report_rows($1::jsonb,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10) as data";

    private static async Task<JsonObject> ReadBurstScreenAsync(ISemanticSession session, ReportQueryContext context,
        string tab, JsonArray roots, DateTime from, DateTime to, JsonObject options, bool accessChecks, CancellationToken ct)
    {
        var scan = options.Copy();
        scan.Remove("at");
        scan.Remove("id");
        scan.Remove("activity");
        scan.Remove("record_unit");
        var operation = Text(context.Params, "operation");
        bool changes = Text(context.Params, "activity") == "changes";
        var pathSearch = Text(context.Params, "path_search");
        var exactPath = Text(context.Params, "path");
        bool nested = context.Params.Text("include_nested", "true") == "true";
        async Task<List<JsonObject>> Read(string sql, string sourceTab, bool checks = false)
        {
            var rows = new List<JsonObject>();
            var cursor = scan.Copy();
            if (checks && pathSearch is not null) cursor["path_search"] = pathSearch;
            while (true)
            {
                var response = (await session.QueryAsync(sql, ct, roots, sourceTab, from, to, checks ? exactPath : null, !checks || nested,
                    Text(context.Params, "employee"), checks ? "access_check" : null, cursor, 200))[0]!["data"]!.AsObject();
                if (response["service_filter_version"]?.GetValue<int>() != 1)
                    throw new InvalidDataException("file_audit_report_version_invalid");
                rows.AddRange(Array(response["items"]).OfType<JsonObject>().Select(row => row.Copy()));
                if (!response.Flag("has_more") || response["after"] is not JsonObject next) return rows;
                cursor["at"] = next["at"]?.DeepClone();
                cursor["id"] = next["id"]?.DeepClone();
            }
        }

        var actions = await Read(FileActionGroupsSql, "actions");
        var rootPaths = roots.OfType<JsonObject>().ToDictionary(ShareKey, root => Text(root, "path"));
        var rows = BuildBurstRows(actions, rootPaths);
        if (tab == "mass-operations")
            rows = MassRows(rows, await Read(MassRowsSql, tab), actions);

        List<JsonObject> checks = [];
        if (tab == "actions" && accessChecks && !changes && operation is null or "access_check")
        {
            const string sql = "select public.file_action_series488($1::jsonb,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10) as data";
            checks = (await Read(sql, tab, checks: true)).Where(row => Text(row, "outcome") == "success").ToList();
        }

        var search = Text(context.Params, "account_search");
        if (search is not null)
            foreach (var batch in rows.Concat(checks).Chunk(200))
                await ResolveSubjectsAsync(session, context, new JsonArray(batch), ct);
        // Migration 466 omits successful access checks. Migration 488 supplies them
        // separately, already filtered by path, without changing mass-operation grouping.
        var filtered = rows.Where(row => MatchesActivity(row, operation, changes, pathSearch ?? exactPath, nested))
            .Concat(checks).Where(row => search is null || Contains(row, "subject_name", search) || Contains(row, "subject_sid", search));
        var page = BurstPage(filtered, options, context.Paging.Limit);
        if (tab == "actions")
        {
            var savedGroups = filtered.Where(row => Text(row, "record_unit") == "saved_event_group").ToArray();
            page["native_group_count"] = savedGroups.Length;
            page["native_event_count"] = savedGroups.Any(row => Text(row["aggregate"], "boundary") == "overlap")
                ? null : savedGroups.Sum(Observations);
        }
        if (search is null) await ResolveSubjectsAsync(session, context, Array(page["items"]), ct);
        return page;
    }

    private static bool MatchesActivity(JsonObject row, string? operation, bool changes, string? path, bool nested)
    {
        bool Matches(JsonObject item) =>
            (operation is null || Text(item, "operation") == operation || operation == "access_denied" && Text(item, "outcome") == "failure")
            && (!changes || Text(item, "operation") is "write" or "rename")
            && (path is null || MatchesPath(Text(item, "path"), path, nested) || MatchesPath(Text(item, "old_path"), path, nested));
        return Matches(row) || Array(row["burst"]?["files"]).OfType<JsonObject>().Any(Matches);
    }

    internal static JsonObject BurstPage(IEnumerable<JsonObject> rows, JsonObject options, int limit)
    {
        var ordered = rows.OrderByDescending(LastSeen).ThenByDescending(row => Text(row, "id"), StringComparer.Ordinal).ToArray();
        var start = Text(options, "at") is { } stamp ? ParseTime(stamp) : (DateTimeOffset?)null;
        var selected = ordered.Where(row => start is null || LastSeen(row) < start
            || LastSeen(row) == start && string.CompareOrdinal(Text(row, "id"), Text(options, "id")) < 0).Take(limit + 1).ToArray();
        var last = selected.Take(limit).LastOrDefault();
        return new JsonObject
        {
            ["service_filter_version"] = 1,
            ["items"] = new JsonArray(selected.Take(limit).Select(row => row.DeepClone()).ToArray()),
            ["filtered_count"] = ordered.Length,
            ["has_more"] = selected.Length > limit,
            ["after"] = last is null ? null : new JsonObject
            {
                ["at"] = LastSeen(last).ToString("O", CultureInfo.InvariantCulture), ["id"] = Text(last, "id"),
            },
        };
    }

    internal static List<JsonObject> BuildBurstRows(IEnumerable<JsonObject> actions, IReadOnlyDictionary<string, string?> rootPaths)
    {
        var rows = new List<JsonObject>();
        var groups = actions.Where(row =>
        {
            if (Text(row, "record_unit") != "action_group" || Text(row, "outcome") != "success"
                || Text(row, "object_type") == "directory" || Text(row, "subject_sid") is null
                || Text(row, "logon_id") is null || row["server_process_id"] is null || Generation(row) is null
                || Text(row, "operation") is not ("write" or "rename" or "delete" or "delete_right")
                || OriginalPath(row) is not { } path || Folder(path) is null
                || EqualPath(path, rootPaths.GetValueOrDefault(ShareKey(row)))
                || Text(row, "operation") == "delete_right" && row["event_code"]?.GetValue<int>() != 4663)
            {
                rows.Add(row.Copy());
                return false;
            }
            return true;
        }).GroupBy(row => (Scope: ShareKey(row), Subject: Text(row, "subject_sid"), Generation: Generation(row),
            Logon: Text(row, "logon_id"), Process: row["server_process_id"]!.ToJsonString(),
            Folder: Fold(Folder(OriginalPath(row)!)!)));
        foreach (var group in groups)
        {
            var window = new List<JsonObject>();
            DateTimeOffset end = default;
            foreach (var row in group.OrderBy(FirstSeen).ThenBy(r => Text(r, "id"), StringComparer.Ordinal))
            {
                if (FirstSeen(row) > end)
                {
                    AddWindow(window, rows);
                    window.Clear();
                    end = FirstSeen(row).AddSeconds(FileAuditPolicy.DefaultMassOperationSeconds);
                }
                window.Add(row);
            }
            AddWindow(window, rows);
        }
        return rows;
    }

    private static void AddWindow(List<JsonObject> window, List<JsonObject> rows)
    {
        var files = new List<JsonObject>();
        var paths = window.ToLookup(row => Fold(OriginalPath(row)!), StringComparer.Ordinal);
        foreach (var path in paths)
        {
            var changes = path.Where(row => Text(row, "operation") != "delete_right").ToArray();
            if (changes.Length == 0) continue;
            var file = CollapseFile(changes);
            file["first_seen_utc"] = path.Min(FirstSeen).ToString("O", CultureInfo.InvariantCulture);
            file["last_seen_utc"] = path.Max(LastSeen).ToString("O", CultureInfo.InvariantCulture);
            files.Add(file);
        }
        if (files.Count < FileAuditPolicy.DefaultMassOperationFiles)
        {
            // For individual actions, keep independent operations. A delete-right
            // only folds into a write if the same open record supports both.
            foreach (var path in paths)
                foreach (var row in path)
                {
                    if (Text(row, "operation") == "delete_right" && OpenRecord(row) is { } opened
                        && path.Any(other => Text(other, "operation") == "write" && OpenRecord(other) == opened)) continue;
                    rows.Add(row.Copy());
                }
            return;
        }

        files.Sort((left, right) => StringComparer.OrdinalIgnoreCase.Compare(OriginalPath(left), OriginalPath(right)));
        var included = files.SelectMany(file => paths[Fold(OriginalPath(file)!)]).ToArray();
        var unpairedRights = paths.Where(path => path.All(row => Text(row, "operation") == "delete_right")).SelectMany(path => path);
        rows.AddRange(unpairedRights.Select(row => row.Copy()));
        var first = included.MinBy(FirstSeen)!;
        var last = included.MaxBy(LastSeen)!;
        var burst = new JsonObject
        {
            ["id"] = "burst:" + Text(files[0], "id"),
            ["record_unit"] = FileBurstUnit,
            ["path"] = Folder(OriginalPath(files[0])!),
            ["observed_at"] = LastSeen(last).ToString("O", CultureInfo.InvariantCulture),
            ["first_seen_utc"] = FirstSeen(first).ToString("O", CultureInfo.InvariantCulture),
            ["last_seen_utc"] = LastSeen(last).ToString("O", CultureInfo.InvariantCulture),
            ["subject_sid"] = Text(first, "subject_sid"),
            ["operation"] = files.All(file => Text(file, "operation") == "delete") ? "delete" : "write",
            ["outcome"] = "success",
            ["burst"] = BurstComposition(files),
            ["count"] = files.Count,
            ["observation_count"] = included.Sum(Observations),
            ["member_actions"] = new JsonArray(included.SelectMany(row => Array(row["member_actions"]))
                .Select(id => id?.DeepClone()).ToArray()),
        };
        foreach (var field in new[] { "agent_id", "source_instance_id", "collection_scope_id" })
            burst[field] = first[field]?.DeepClone();
        rows.Add(burst);
    }

    private static JsonObject CollapseFile(JsonObject[] changes)
    {
        var final = changes.OrderByDescending(LastSeen)
            .ThenByDescending(row => Text(row, "operation") is "rename" or "delete")
            .ThenByDescending(row => Text(row, "id"), StringComparer.Ordinal).First().Copy();
        final["first_seen_utc"] = changes.Min(FirstSeen).ToString("O", CultureInfo.InvariantCulture);
        final["last_seen_utc"] = changes.Max(LastSeen).ToString("O", CultureInfo.InvariantCulture);
        final.Remove("aggregate");
        return final;
    }

    internal static List<JsonObject> MassRows(List<JsonObject> actions, List<JsonObject> published, List<JsonObject> source)
    {
        var byAction = new Dictionary<string, JsonObject>(StringComparer.Ordinal);
        foreach (var row in source)
        {
            if (Text(row, "id") is { } id) byAction[id] = row;
            foreach (var member in Array(row["member_actions"]))
                if (member?.GetValue<string>() is { } action) byAction[action] = row;
        }
        foreach (var row in published)
        {
            row["operation"] = Text(row, "rule_code")?["file-audit.mass-".Length..];
            var files = Array(row["evidence"]).OfType<JsonObject>().Where(item => Text(item, "path") is not null)
                .Select(item => Text(item, "action_id") is { } id && byAction.TryGetValue(id, out var action) ? action : item)
                .GroupBy(item => Fold(OriginalPath(item)!)).Select(group => CollapseFile(group.ToArray()))
                .OrderBy(OriginalPath, StringComparer.OrdinalIgnoreCase).ToList();
            row["burst"] = BurstComposition(files);
        }
        var result = new List<JsonObject>(published);
        var mutations = published.Where(row => Text(row, "operation") is "write" or "delete")
            .ToLookup(row => (ShareKey(row), Text(row, "subject_sid")));
        foreach (var burst in actions.Where(row => Text(row, "record_unit") == FileBurstUnit))
        {
            var paths = Array(burst["burst"]?["files"]).OfType<JsonObject>().Select(file => Fold(OriginalPath(file)!)).ToHashSet();
            if (mutations[(ShareKey(burst), Text(burst, "subject_sid"))].Any(saved =>
                Text(saved["details"], "window_start") is { } start && Text(saved["details"], "window_end") is { } end
                && ParseTime(start) <= LastSeen(burst) && ParseTime(end) >= FirstSeen(burst)
                && paths.SetEquals(Array(saved["burst"]?["files"]).OfType<JsonObject>().Select(file => Fold(OriginalPath(file)!)))))
                continue;

            var observed = burst.Copy();
            observed["details"] = new JsonObject
            {
                ["window_start"] = burst["first_seen_utc"]?.DeepClone(),
                ["window_end"] = burst["last_seen_utc"]?.DeepClone(),
                ["distinct_files"] = burst["count"]?.DeepClone(),
            };
            result.Add(observed);
        }
        return result;
    }

    private static JsonObject BurstComposition(List<JsonObject> files)
    {
        var folder = files.Select(file => Folder(OriginalPath(file)!)).FirstOrDefault();
        while (folder is not null && files.Any(file => !MatchesPath(OriginalPath(file), folder, true)))
            folder = Folder(folder);
        var counts = new JsonObject();
        foreach (var group in files.GroupBy(file => Text(file, "operation")).Where(group => group.Key is not null))
            counts[group.Key!] = group.Count();
        var items = new JsonArray(files.Select(file => (JsonNode)new JsonObject
        {
            ["path"] = file["path"]?.DeepClone(), ["old_path"] = file["old_path"]?.DeepClone(),
            ["operation"] = file["operation"]?.DeepClone(), ["first_seen_utc"] = file["first_seen_utc"]?.DeepClone(),
            ["last_seen_utc"] = file["last_seen_utc"]?.DeepClone(),
        }).ToArray());
        return new JsonObject { ["folder"] = folder, ["operation_counts"] = counts, ["files"] = items };
    }

    private static string? OriginalPath(JsonObject row) => Text(row, "old_path") ?? Text(row, "path");
    private static string Fold(string path) => path.Replace('/', '\\').ToUpperInvariant();
    private static bool EqualPath(string path, string? other) => other is not null && Fold(path) == Fold(other);
    private static string? Folder(string path)
    {
        int index = path.Replace('/', '\\').LastIndexOf('\\');
        return index == 2 && path.Length > 3 ? path[..3] : index > 2 ? path[..index] : null;
    }
    private static string? Generation(JsonObject row) => Array(row["evidence"]).OfType<JsonObject>()
        .Select(evidence => Text(evidence, "generation")).FirstOrDefault(value => value is not null);
    private static string? OpenRecord(JsonObject row) => Array(row["evidence"]).OfType<JsonObject>()
        .FirstOrDefault(evidence => evidence["event_id"]?.GetValue<int>() == 4656 && Text(evidence, "role") == "handle_context")?["record_id"]?.ToString();
    private static long Observations(JsonObject row) => row["count"]?.GetValue<long>() ?? 1;
    private static DateTimeOffset ParseTime(string value) => DateTimeOffset.Parse(value, CultureInfo.InvariantCulture);
    private static DateTimeOffset FirstSeen(JsonObject row) => ParseTime(Text(row, "first_seen_utc") ?? Text(row, "observed_at")!);
    private static DateTimeOffset LastSeen(JsonObject row) => ParseTime(Text(row, "last_seen_utc") ?? Text(row, "observed_at")!);
}
