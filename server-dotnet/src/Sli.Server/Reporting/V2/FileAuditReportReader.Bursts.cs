using System.Globalization;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Server.Semantic;

namespace Sli.Server.Reporting.V2;

public sealed partial class FileAuditReportReader
{
    private const string FileBurstUnit = "file_burst";
    internal const string MassRowsSql =
        "select sli_plugin_file_audit.report_rows($1::jsonb,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10) as data";
    internal const string ScopedMassRowsSql =
        "select public.file_mass_rows508($1::jsonb,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10) as data";
    internal const string LegacyActionGroupsSql =
        "select public.file_action_group_page466($1::jsonb,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10) as data";
    internal const string ActionSeriesSql =
        "select public.file_action_series488($1::jsonb,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10) as data";
    internal const string FastActionPageSql =
        "select public.file_action_fast_page750($1::jsonb,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10) as data";
    internal const string MassCandidatesSql =
        "select public.file_mass_candidates750($1::jsonb,$2,$3,$4,$5::jsonb,$6) as data";

    private static async Task<JsonObject> ReadBurstScreenAsync(ISemanticSession session, ReportQueryContext context,
        string tab, JsonArray roots, DateTime from, DateTime to, JsonObject options, bool accessChecks, bool actionBatches,
        bool scopedMassRows, bool fastActionPages, CancellationToken ct)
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
        var employee = Text(context.Params, "employee");
        var search = Text(context.Params, "account_search");
        var rootPaths = roots.OfType<JsonObject>().ToDictionary(ShareKey, root => Text(root, "path"));
        bool pagedActions = actionBatches && tab == "actions" && search is null && pathSearch is null
            && (exactPath is null || nested && rootPaths.Count == 1 && EqualPath(exactPath, rootPaths.Values.Single()));
        async Task<JsonObject> Query(string sql, string sourceTab, string? path, bool descendants, string? selectedOperation,
            JsonObject paging, int size)
        {
            var data = (await session.QueryAsync(sql, ct, roots, sourceTab, from, to, path, descendants,
                employee, selectedOperation, paging, size))[0]!["data"]!.AsObject();
            if (data["service_filter_version"]?.GetValue<int>() != 1)
                throw new InvalidDataException("file_audit_report_version_invalid");
            return data;
        }

        long? projectedTotal = null;
        async Task<List<JsonObject>> Read(string sql, string sourceTab, bool checks = false, bool bulk = false, bool candidates = false)
        {
            var rows = new List<JsonObject>();
            var cursor = scan.Copy();
            if (actionBatches && bulk) cursor["internal_batch"] = true;
            if (candidates) cursor["burst_partition"] = "candidates";
            if (checks && pathSearch is not null) cursor["path_search"] = pathSearch;
            while (true)
            {
                var response = await Query(sql, sourceTab, checks ? exactPath : null, !checks || nested,
                    checks ? "access_check" : null, cursor, actionBatches && bulk ? 4096 : 200);
                rows.AddRange(Array(response["items"]).OfType<JsonObject>().Select(row => row.Copy()));
                if (!response.Flag("has_more") || response["after"] is not JsonObject next) return rows;
                cursor["at"] = next["at"]?.DeepClone();
                cursor["id"] = next["id"]?.DeepClone();
            }
        }

        if (fastActionPages && search is null && pathSearch is null
            && (tab == "mass-operations" || pagedActions))
            return await ReadFastBurstScreenAsync(session, context, tab, roots, rootPaths, from, to, options,
                accessChecks, scopedMassRows, exactPath, nested, employee, operation, changes, ct);

        var actions = await Read(tab == "actions" && !pagedActions ? FileActionGroupsSql : LegacyActionGroupsSql, "actions",
            bulk: true, candidates: pagedActions || actionBatches && tab == "mass-operations");
        var rows = BuildBurstRows(actions, rootPaths);
        if (tab == "mass-operations")
            rows = MassRows(rows, await Read(scopedMassRows ? ScopedMassRowsSql : MassRowsSql, tab), actions);

        List<JsonObject> checks = [];
        JsonObject? checksPage = null;
        var limit = context.Paging.Limit;
        if (tab == "actions" && accessChecks && !changes && operation is null or "access_check")
        {
            if (pagedActions)
            {
                var checkOptions = options.Copy();
                checkOptions["checks_and_totals"] = true;
                checksPage = await Query(ActionSeriesSql, tab, exactPath, nested, operation, checkOptions, limit);
                projectedTotal = Array(checksPage["action_totals"]).Sum(row => row!["count"]!.GetValue<long>());
            }
            else
                checks = (await Read(ActionSeriesSql, tab, checks: true, bulk: true)).Where(row => Text(row, "outcome") == "success").ToList();
        }

        if (search is not null)
            foreach (var batch in rows.Concat(checks).Chunk(200))
                await ResolveSubjectsAsync(session, context, new JsonArray(batch), ct);
        // Migration 466 omits successful access checks. Migration 488 supplies them
        // separately, already filtered by path, without changing mass-operation grouping.
        var filtered = rows.Where(row => MatchesActivity(row, operation, changes, pathSearch ?? exactPath, nested))
            .Concat(checks).Where(row => search is null || Contains(row, "subject_name", search) || Contains(row, "subject_sid", search)).ToArray();
        var regularOptions = options.Copy();
        regularOptions["burst_partition"] = "regular";
        var regular = pagedActions ? await Query(FileActionGroupsSql, "actions", exactPath, nested, operation, regularOptions, limit) : null;
        var page = BurstPage(filtered.Concat(Array(regular?["items"]).OfType<JsonObject>())
            .Concat(Array(checksPage?["items"]).OfType<JsonObject>()), options, limit);
        if (regular is not null)
        {
            page["filtered_count"] = filtered.LongLength + regular["filtered_count"]!.GetValue<long>()
                + (checksPage?["filtered_count"]?.GetValue<long>() ?? 0);
            page["has_more"] = page.Flag("has_more") || regular.Flag("has_more") || checksPage?.Flag("has_more") == true;
        }
        if (tab == "actions")
        {
            var savedGroups = filtered.Where(row => Text(row, "record_unit") == "saved_event_group").ToArray();
            page["native_group_count"] = savedGroups.Length;
            page["native_event_count"] = savedGroups.Any(row => Text(row["aggregate"], "boundary") == "overlap")
                ? null : savedGroups.Sum(Observations);
            if (regular is not null)
            {
                page["native_group_count"] = regular["native_group_count"]?.DeepClone();
                page["native_event_count"] = regular["native_event_count"]?.DeepClone();
            }
            if (page["native_event_count"] is JsonValue native && accessChecks && search is null)
            {
                if (projectedTotal is null)
                {
                    var countOptions = scan.Copy();
                    if (pathSearch is not null) countOptions["path_search"] = pathSearch;
                    if (changes) countOptions["activity"] = "changes";
                    var projected = await ProjectedActionCountsAsync(session, roots, from, to, exactPath, nested, employee, operation, countOptions, ct);
                    projectedTotal = projected.Values.Sum(row => row["count"]!.GetValue<long>());
                }
                page["action_observation_count"] = native.GetValue<long>() + projectedTotal.Value;
            }
        }
        if (search is null) await ResolveSubjectsAsync(session, context, Array(page["items"]), ct);
        return page;
    }

    private static async Task<JsonObject> ReadFastBurstScreenAsync(ISemanticSession session, ReportQueryContext context,
        string tab, JsonArray roots, IReadOnlyDictionary<string, string?> rootPaths, DateTime from, DateTime to,
        JsonObject options, bool accessChecks, bool scopedMassRows, string? exactPath, bool nested, string? employee,
        string? operation, bool changes, CancellationToken ct)
    {
        async Task<JsonObject> Query(string sql, string sourceTab, DateTime winFrom, DateTime winTo, string? path,
            string? selectedOperation, JsonObject paging, int size)
        {
            var data = (await session.QueryAsync(sql, ct, roots, sourceTab, winFrom, winTo, path, nested,
                employee, selectedOperation, paging, size))[0]!["data"]!.AsObject();
            if (data["service_filter_version"]?.GetValue<int>() != 1)
                throw new InvalidDataException("file_audit_report_version_invalid");
            return data;
        }

        async Task<List<JsonObject>> ReadMassCandidates(DateTime winFrom, DateTime winTo, JsonObject baseOptions, int batchSize)
        {
            var list = new List<JsonObject>();
            var cursor = baseOptions.Copy();
            cursor.Remove("at");
            cursor.Remove("id");
            while (true)
            {
                var response = (await session.QueryAsync(MassCandidatesSql, ct, roots, winFrom, winTo,
                    employee, cursor, batchSize))[0]!["data"]!.AsObject();
                if (response["service_filter_version"]?.GetValue<int>() != 1)
                    throw new InvalidDataException("file_audit_report_version_invalid");
                list.AddRange(Array(response["items"]).OfType<JsonObject>().Select(row => row.Copy()));
                if (!response.Flag("has_more") || response["after"] is not JsonObject next) return list;
                cursor["at"] = next["at"]?.DeepClone();
                cursor["id"] = next["id"]?.DeepClone();
            }
        }

        var limit = context.Paging.Limit;
        var outerAt = Text(options, "at") is { } outerStamp ? ParseTime(outerStamp) : (DateTimeOffset?)null;
        var outerId = Text(options, "id");
        bool AfterOuter(JsonObject row) => outerAt is null || LastSeen(row) < outerAt
            || LastSeen(row) == outerAt && string.CompareOrdinal(Text(row, "id"), outerId) < 0;

        if (tab == "mass-operations")
        {
            var pubCursor = options.Copy();
            var published = new List<JsonObject>();
            var pubSeen = new HashSet<string>(StringComparer.Ordinal);
            bool pubHasMore = true;
            DateTimeOffset? pubCutAt = null;
            string? pubCutId = null;

            var candCursor = options.Copy();
            var denseActions = new List<JsonObject>();
            var denseSeen = new HashSet<string>(StringComparer.Ordinal);
            bool candHasMore = true;
            DateTimeOffset? candCutAt = null;
            string? candCutId = null;

            bool WithinMassHorizon(JsonObject row) =>
                (!pubHasMore || pubCutAt is null || LastSeen(row) > pubCutAt
                    || (LastSeen(row) == pubCutAt && string.CompareOrdinal(Text(row, "id"), pubCutId) >= 0))
                && (!candHasMore || candCutAt is null || LastSeen(row) > candCutAt
                    || (LastSeen(row) == candCutAt && string.CompareOrdinal(Text(row, "id"), candCutId) >= 0));

            JsonObject[] massFiltered = [];
            for (int iteration = 0; iteration < 200; iteration++)
            {
                bool readPub = pubHasMore && (iteration == 0 || !candHasMore || pubCutAt is null || candCutAt is null || pubCutAt >= candCutAt);
                bool readCand = candHasMore && (iteration == 0 || !pubHasMore || candCutAt is null || pubCutAt is null || candCutAt >= pubCutAt);

                if (readPub)
                {
                    int pubBatch = iteration == 0 ? limit : Math.Min(200, Math.Max(limit, 200));
                    var pubData = await Query(scopedMassRows ? ScopedMassRowsSql : MassRowsSql, tab, from, to, null, null, pubCursor, pubBatch);
                    foreach (var item in Array(pubData["items"]).OfType<JsonObject>())
                        if (Text(item, "id") is { } id && pubSeen.Add(id))
                            published.Add(item.Copy());
                    pubHasMore = pubData.Flag("has_more");
                    if (pubData["after"] is JsonObject pubNext && Text(pubNext, "at") is { } nextAt)
                    {
                        string? nextId = Text(pubNext, "id");
                        if (nextAt == Text(pubCursor, "at") && nextId == Text(pubCursor, "id"))
                        {
                            pubHasMore = false;
                        }
                        else
                        {
                            pubCutAt = ParseTime(nextAt);
                            pubCutId = nextId;
                            pubCursor["at"] = nextAt;
                            pubCursor["id"] = nextId;
                        }
                    }
                    else
                    {
                        pubHasMore = false;
                    }
                }

                if (readCand)
                {
                    var response = (await session.QueryAsync(MassCandidatesSql, ct, roots, from, to,
                        employee, candCursor, 4096))[0]!["data"]!.AsObject();
                    if (response["service_filter_version"]?.GetValue<int>() != 1)
                        throw new InvalidDataException("file_audit_report_version_invalid");
                    foreach (var item in Array(response["items"]).OfType<JsonObject>())
                        if (Text(item, "id") is { } id && denseSeen.Add(id))
                            denseActions.Add(item.Copy());
                    candHasMore = response.Flag("has_more");
                    if (response["after"] is JsonObject candNext && Text(candNext, "at") is { } nextAt)
                    {
                        string? nextId = Text(candNext, "id");
                        if (nextAt == Text(candCursor, "at") && nextId == Text(candCursor, "id"))
                        {
                            candHasMore = false;
                        }
                        else
                        {
                            candCutAt = ParseTime(nextAt);
                            candCutId = nextId;
                            candCursor["at"] = nextAt;
                            candCursor["id"] = nextId;
                        }
                    }
                    else
                    {
                        candHasMore = false;
                    }
                }

                var candidateRows = BuildBurstRows(denseActions, rootPaths);
                massFiltered = MassRows(candidateRows, published.Select(r => r.Copy()).ToList(), denseActions)
                    .Where(row => MatchesActivity(row, operation, changes, exactPath, nested)).ToArray();

                if (massFiltered.Count(row => AfterOuter(row) && WithinMassHorizon(row)) >= limit + 1 || (!pubHasMore && !candHasMore))
                    break;
            }
            var massPage = BurstPage(massFiltered.Where(WithinMassHorizon), options, limit);
            bool massHasMore = massPage.Flag("has_more") || candHasMore || pubHasMore;
            if (Array(massPage["items"]).Count == 0)
            {
                massHasMore = false;
                massPage["after"] = null;
            }
            massPage["has_more"] = massHasMore;
            await ResolveSubjectsAsync(session, context, Array(massPage["items"]), ct);
            return massPage;
        }

        // Refill loop: bursting can strip all rows from a single regular batch (e.g. a 120-file burst with limit=50).
        // Advance an internal regular cursor until limit+1 visible rows (regular + bursts within regular horizon)
        // are assembled or regular ends, so older bursts never jump the cursor past unread regular rows.
        var regularCursor = options.Copy();
        regularCursor["mode"] = "regular";
        regularCursor["include_mutations"] = true;
        var regularItems = new List<JsonObject>();
        var regularSeenIds = new HashSet<string>(StringComparer.Ordinal);
        var burstRowsById = new Dictionary<string, JsonObject>(StringComparer.Ordinal);
        var burstActionIds = new HashSet<string>(StringComparer.Ordinal);
        bool regularHasMore = false;
        bool regularScannedFull = true;
        DateTimeOffset? regularCutAt = null;
        string? regularCutId = null;
        DateTime? coveredBurstFrom = null;
        DateTime? coveredBurstTo = null;
        JsonObject? lastRegularData = null;

        bool WithinRegularHorizon(JsonObject row) => !regularHasMore || regularCutAt is null
            || LastSeen(row) > regularCutAt
            || (LastSeen(row) == regularCutAt && string.CompareOrdinal(Text(row, "id"), regularCutId) >= 0);

        for (int iteration = 0; iteration < 200; iteration++)
        {
            int batchLimit = iteration == 0 ? limit : Math.Min(200, Math.Max(limit, 200));
            var regularData = await Query(FastActionPageSql, "actions", from, to, exactPath, operation, regularCursor, batchLimit);
            lastRegularData = regularData;
            if (!regularData.Flag("scanned_full_window")) regularScannedFull = false;
            var batch = Array(regularData["items"]).OfType<JsonObject>().Select(r => r.Copy()).ToList();

            if (operation is null or "write" or "rename" or "delete" or "delete_right"
                && Text(regularData, "min_time_utc") is { } minStr && Text(regularData, "max_time_utc") is { } maxStr)
            {
                var winFrom = ParseTime(minStr).UtcDateTime.AddMinutes(-10);
                var winTo = ParseTime(maxStr).UtcDateTime.AddMinutes(10);
                if (winFrom < from) winFrom = from;
                if (winTo > to) winTo = to;
                if (winTo > winFrom && (coveredBurstFrom is null || winFrom < coveredBurstFrom || winTo > coveredBurstTo))
                {
                    var qFrom = coveredBurstFrom is not null && winFrom >= coveredBurstFrom
                        ? (coveredBurstTo!.Value.AddMinutes(-10) > from ? coveredBurstTo.Value.AddMinutes(-10) : from)
                        : winFrom;
                    var qTo = coveredBurstTo is not null && winTo <= coveredBurstTo
                        ? (coveredBurstFrom!.Value.AddMinutes(10) < to ? coveredBurstFrom.Value.AddMinutes(10) : to)
                        : winTo;
                    if (qTo > qFrom)
                    {
                        var burstOptions = options.Copy();
                        burstOptions.Remove("at");
                        burstOptions.Remove("id");
                        var burstCandidates = await ReadMassCandidates(qFrom, qTo, burstOptions, 4096);
                        foreach (var row in BuildBurstRows(burstCandidates, rootPaths)
                            .Where(row => Text(row, "record_unit") == FileBurstUnit))
                        {
                            // Always record every member action ID (even if the burst itself is above the outer cursor)
                            // so subsequent pages never re-emit raw members of an already-shown burst.
                            foreach (var member in Array(row["member_actions"]))
                                if (member?.GetValue<string>() is { } mid) burstActionIds.Add(mid);
                            if (MatchesActivity(row, operation, changes, exactPath, nested)
                                && AfterOuter(row) && Text(row, "id") is { } bid)
                                burstRowsById[bid] = row;
                        }
                        coveredBurstFrom = coveredBurstFrom is null || winFrom < coveredBurstFrom ? winFrom : coveredBurstFrom;
                        coveredBurstTo = coveredBurstTo is null || winTo > coveredBurstTo ? winTo : coveredBurstTo;
                    }
                }
            }

            if (burstActionIds.Count > 0)
            {
                regularItems.RemoveAll(row => Array(row["member_actions"]).Any(m => m?.GetValue<string>() is { } mid && burstActionIds.Contains(mid)));
                batch.RemoveAll(row => Array(row["member_actions"]).Any(m => m?.GetValue<string>() is { } mid && burstActionIds.Contains(mid)));
            }
            foreach (var row in batch)
            {
                if (Text(row, "id") is { } rid && regularSeenIds.Add(rid))
                    regularItems.Add(row);
            }

            regularHasMore = regularData.Flag("has_more");
            if (regularData["after"] is JsonObject cutObj && Text(cutObj, "at") is { } cutStamp)
            {
                regularCutAt = ParseTime(cutStamp);
                regularCutId = Text(cutObj, "id");
            }
            int eligibleRegular = regularItems.Count(AfterOuter);
            int eligibleBursts = burstRowsById.Values.Count(WithinRegularHorizon);
            if (eligibleRegular + eligibleBursts >= limit + 1 || !regularHasMore) break;
            if (regularData["after"] is not JsonObject next) break;
            string? nextAt = Text(next, "at");
            string? nextId = Text(next, "id");
            if (nextAt is null || (nextAt == Text(regularCursor, "at") && nextId == Text(regularCursor, "id"))) break;
            regularCursor["at"] = nextAt;
            regularCursor["id"] = nextId;
        }
        var burstRows = burstRowsById.Values.Where(WithinRegularHorizon).ToList();

        JsonObject? checksData = null;
        if (accessChecks && !changes && operation is null or "access_check")
        {
            var checkOptions = options.Copy();
            checkOptions["mode"] = "checks";
            checksData = await Query(FastActionPageSql, "actions", from, to, exactPath, operation, checkOptions, limit);
        }

        var nativeOptions = options.Copy();
        nativeOptions["record_unit"] = "saved_event_group";
        nativeOptions["burst_partition"] = "regular";
        var nativeData = await Query(FileActionGroupsSql, "actions", from, to, exactPath, operation, nativeOptions, limit);

        var combined = regularItems
            .Concat(burstRows)
            .Concat(Array(checksData?["items"]).OfType<JsonObject>().Select(r => r.Copy()))
            .Concat(Array(nativeData["items"]).OfType<JsonObject>().Select(r => r.Copy())).ToArray();
        var page = BurstPage(combined, options, limit);
        bool fullScan = (lastRegularData?.Flag("scanned_full_window") == true || regularScannedFull)
            && (checksData is null || checksData.Flag("scanned_full_window"))
            && !regularHasMore && checksData?.Flag("has_more") != true
            && !nativeData.Flag("has_more") && Text(options, "at") is null;
        page["filtered_count"] = fullScan ? JsonValue.Create(combined.Length) : null;
        bool hasMore = page.Flag("has_more") || regularHasMore
            || checksData?.Flag("has_more") == true || nativeData.Flag("has_more");
        // Safety invariant: never claim has_more=true on an empty page with no cursor.
        if (Array(page["items"]).Count == 0)
        {
            hasMore = false;
            page["after"] = null;
        }
        page["has_more"] = hasMore;
        page["native_group_count"] = nativeData["native_group_count"]?.DeepClone();
        page["native_event_count"] = nativeData["native_event_count"]?.DeepClone();
        if (fullScan && accessChecks && page["native_event_count"] is JsonValue native)
        {
            long projectedTotal = regularItems.Sum(Observations)
                + burstRows.Sum(b => b["observation_count"]?.GetValue<long>() ?? Observations(b))
                + Array(checksData?["items"]).OfType<JsonObject>().Sum(Observations);
            page["action_observation_count"] = native.GetValue<long>() + projectedTotal;
        }
        await ResolveSubjectsAsync(session, context, Array(page["items"]), ct);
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
                .Select(item =>
                {
                    if (Text(item, "operation") is not null) return item;
                    var copy = item.Copy();
                    copy["operation"] = row["operation"]?.DeepClone();
                    return copy;
                })
                .GroupBy(item => Fold(OriginalPath(item)!)).Select(group => CollapseFile(group.ToArray()))
                .OrderBy(OriginalPath, StringComparer.OrdinalIgnoreCase).ToList();
            row["burst"] = BurstComposition(files);
        }
        var groups = new List<List<JsonObject>>();
        foreach (var row in published.OrderBy(row => ParseTime(Text(row["details"], "window_start")!)))
        {
            var group = groups.LastOrDefault(group => SameBurst(group[0], row));
            if (group is null) groups.Add([row]); else group.Add(row);
        }
        var result = new List<JsonObject>();
        foreach (var group in groups)
        {
            var representative = group.FirstOrDefault(row => Text(row, "operation") is "write" or "delete") ?? group[0];
            if (group.Count == 1) { result.Add(representative); continue; }
            var row = representative.Copy();
            var files = group.SelectMany(MassFiles).ToArray();
            var distinct = files.GroupBy(file => Fold(OriginalPath(file)!)).Select(path => CollapseFile(path.ToArray()))
                .OrderBy(OriginalPath, StringComparer.OrdinalIgnoreCase).ToList();
            row["burst"] = BurstComposition(distinct);
            row["burst"]!["operation_counts"] = new JsonObject(files.Where(file => Text(file, "operation") is not null)
                .GroupBy(file => Text(file, "operation")!).Select(key => new KeyValuePair<string, JsonNode?>(key.Key,
                    JsonValue.Create(key.Select(file => Fold(OriginalPath(file)!)).Distinct().Count()))));
            row["details"]!["window_start"] = group.Min(item => ParseTime(Text(item["details"], "window_start")!)).ToString("O", CultureInfo.InvariantCulture);
            row["details"]!["window_end"] = group.Max(item => ParseTime(Text(item["details"], "window_end")!)).ToString("O", CultureInfo.InvariantCulture);
            row["first_seen_utc"] = row["details"]!["window_start"]!.DeepClone();
            row["last_seen_utc"] = row["details"]!["window_end"]!.DeepClone();
            row["details"]!["distinct_files"] = Math.Max(distinct.Count, group.Max(item => item["details"]!["distinct_files"]!.GetValue<int>()));
            row["evidence"] = new JsonArray(group.SelectMany(item => Array(item["evidence"]))
                .DistinctBy(item => item?.ToJsonString()).Select(item => item?.DeepClone()).ToArray());
            row["burst"]!["conditions"] = new JsonArray(group.Select(item => item["details"]!)
                .Where(details => details["threshold"] is not null && details["window_seconds"] is not null)
                .DistinctBy(details => (details["threshold"]!.ToJsonString(), details["window_seconds"]!.ToJsonString()))
                .Select(details => (JsonNode)new JsonObject
                {
                    ["threshold"] = details["threshold"]!.DeepClone(), ["window_seconds"] = details["window_seconds"]!.DeepClone(),
                }).ToArray());
            row["mass_result_ids"] = new JsonArray(group.Select(item => item["id"]?.DeepClone()).ToArray());
            result.Add(row);
        }
        var mutations = groups.Where(group => group.Any(row => Text(row, "operation") is "write" or "delete"))
            .SelectMany(group => group).ToLookup(row => (ShareKey(row), Text(row, "subject_sid")));
        foreach (var burst in actions.Where(row => Text(row, "record_unit") == FileBurstUnit))
        {
            var paths = MassFiles(burst).Select(file => Fold(OriginalPath(file)!)).ToHashSet();
            if (mutations[(ShareKey(burst), Text(burst, "subject_sid"))].Any(saved =>
                Text(saved["details"], "window_start") is { } start && Text(saved["details"], "window_end") is { } end
                && ParseTime(start) <= LastSeen(burst) && ParseTime(end) >= FirstSeen(burst)
                && EqualPath(Text(burst["burst"], "folder") ?? "", Text(saved["burst"], "folder"))
                && SimilarPaths(paths, saved)))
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

    private static IEnumerable<JsonObject> MassFiles(JsonObject row) => Array(row["burst"]?["files"]).OfType<JsonObject>();
    private static bool SimilarPaths(HashSet<string> paths, JsonObject row)
    {
        var other = MassFiles(row).Select(file => Fold(OriginalPath(file)!)).ToHashSet();
        return other.Count > 0 && paths.Count > 0 && other.Count(paths.Contains) * 2 >= Math.Max(paths.Count, other.Count);
    }

    private static bool SameBurst(JsonObject first, JsonObject next) =>
        ShareKey(first) == ShareKey(next) && Text(first, "subject_sid") is { } subject && subject == Text(next, "subject_sid")
        && Generation(first) == Generation(next)
        && Text(first["burst"], "folder") is { } folder && EqualPath(folder, Text(next["burst"], "folder"))
        && ParseTime(Text(first["details"], "window_end")!) >= ParseTime(Text(next["details"], "window_start")!)
        && SimilarPaths(MassFiles(first).Select(file => Fold(OriginalPath(file)!)).ToHashSet(), next);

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
