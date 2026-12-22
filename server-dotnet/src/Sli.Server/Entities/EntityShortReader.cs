using System.Globalization;
using System.Text.Json.Nodes;
using Sli.Server.Storage.EventReports;

namespace Sli.Server.Entities;

public sealed partial class EntityReader
{
    DateTime Boundary => EventReadService.ShortBoundary(services.GetService<IConfiguration>()).UtcDateTime;

    internal async Task<(JsonArray Rows, string[] Keys, long? Domain)> ShortEvidenceCandidates(int id, EntityReadOptions options, int limit, CancellationToken ct, bool computerEvents = false, bool directoryEvents = false)
    {
        var lookup = await Read($"select domain_id,natural_keys from ({EntityShortSql.Keys("@id", computerEvents, directoryEvents)}) k",
            new() { ["id"] = id }, ct);
        if (lookup.FirstOrDefault() is not JsonObject row || row["natural_keys"] is not JsonArray { Count: > 0 } values)
            return (new JsonArray(), [], null);

        var keys = values.Select(value => value!.GetValue<string>()).ToArray();
        long? domain = row["domain_id"]?.GetValue<long>();
        var args = new Dictionary<string,object> {
            ["keys"] = keys, ["key_domain"] = (object?)domain ?? DBNull.Value, ["limit"] = limit, ["boundary"] = Boundary
        };
        var filters = new List<string> { "e.channel is not null and e.provider_name is not null" };
        string exactFilter = "", dailyFilter = "";
        if(options.BeforeTime is not null) {
            filters.Add("(e.time_created_utc,coalesce(e.id,0),e.summary_key)<(@before,@before_id,@before_group)");
            args["before"]=DateTimeOffset.Parse(options.BeforeTime,CultureInfo.InvariantCulture).UtcDateTime;
            args["before_id"]=options.BeforeId!.Value; args["before_group"]=options.BeforeSummaryKey ?? "";
            exactFilter += " and (h.time_created_utc,h.event_id)<=(@before,@before_id)";
            dailyFilter += " and d.day<=@before_day";
            args["before_day"] = DateOnly.FromDateTime((DateTime)args["before"]);
        }
        if (options.From is not null)
        {
            var start = DateTimeOffset.Parse(options.From, CultureInfo.InvariantCulture).UtcDateTime;
            exactFilter += " and h.time_created_utc>=@start";
            dailyFilter += " and d.day>=@first_day";
            args["start"] = start;
            args["first_day"] = DateOnly.FromDateTime(start);
        }
        if (options.To is not null)
        {
            var end = DateTimeOffset.Parse(options.To, CultureInfo.InvariantCulture).UtcDateTime;
            exactFilter += " and h.time_created_utc<@end";
            dailyFilter += end.TimeOfDay == TimeSpan.Zero ? " and d.day<@end_day" : " and d.day<=@end_day";
            args["end"] = end;
            args["end_day"] = DateOnly.FromDateTime(end);
        }
        if ((computerEvents || directoryEvents) && options.From is not null && options.To is not null)
        {
            // A busy recorder/account can fill the page from the latest journal leaf.
            // Only return early on a full page. Sparse matches use the entity GIN below.
            var recent = await Read(RecentCandidates(exactFilter, string.Join(" and ", filters)), args, ct);
            if (recent.Count == limit) return (recent, keys, domain);
        }
        var rows = await Read(CandidateSql(exactFilter, dailyFilter, string.Join(" and ", filters),
            computerEvents, directoryEvents, knownKeys: true), args, ct);
        return (rows, keys, domain);
    }

    internal static string CandidateSql(string exactFilter, string dailyFilter, string filter,
        bool computerEvents, bool directoryEvents, bool knownKeys) =>
        EntityShortSql.Cte("@boundary", "@id", exactFilter: exactFilter, dailyFilter: dailyFilter,
            computerEvents: computerEvents, directoryEvents: directoryEvents, knownKeys: knownKeys) + $"""
            select e.id as event_db_id,s.id as server_id,e.domain_id,e.channel,e.summary_key{(computerEvents || directoryEvents ? ",e.time_created_utc" : "")}
            from short_events e join servers s on s.id=e.server_id and s.domain_id=e.domain_id
            where {filter}
            order by e.time_created_utc desc,coalesce(e.id,0) desc,e.summary_key desc limit @limit
            """;

    internal static string RecentCandidates(string exactFilter, string filter)
    {
        string Slice(string table, string visibility) => $"""
            (
                select h.event_id as id,h.time_created_utc,h.domain_id,h.event_kind,h.actor,h.target,h.source,h.computer,
                       h.method,h.fields,(h.method->>'$server_id')::bigint as server_id,h.method->>'$channel' as channel,
                       h.method->>'$provider' as provider_name,''::text as summary_key
                from {table} h where h.time_created_utc>=@boundary {exactFilter} {visibility}
                order by h.time_created_utc desc,h.event_id desc limit 512
            )
            """;
        return $"""
            with recent as materialized (
                {Slice("event_hot", "")}
                union all
                {Slice("event_cold_facts", "and " + EntityShortSql.ColdFactVisibility("@boundary"))}
            )
            select e.id as event_db_id,s.id as server_id,e.domain_id,e.channel,e.summary_key,e.time_created_utc
            from recent e join servers s on s.id=e.server_id and s.domain_id=e.domain_id
            where {filter} and (@key_domain::bigint is null or e.domain_id=@key_domain)
              and public.short_event_entity_keys339(e.event_kind,e.actor,e.target,e.source,e.computer,e.method,e.fields) && @keys
            order by e.time_created_utc desc,e.id desc limit @limit
            """;
    }

    Task<JsonArray> ShortEvidence(string[] keys, long? domain, long[] eventIds, string[] summaryKeys, bool technical, bool security, int limit, bool objectFacade, CancellationToken ct, bool computerEvents, bool directoryEvents, DateTime[] times)
    {
        string columns = "e.id as event_db_id,e.summary_key,s.hostname as server,e.channel";
        if(security) columns += ",e.event_id,e.time_created_utc as time_utc,to_char(e.day,'YYYY-MM-DD') as day,e.event_count,e.first_seen_utc,e.last_seen_utc";
        if(technical) columns += ",e.provider_name,link.link_role,1.0 as confidence";
        if(technical && security) columns += ",e.method#>>'{$principals,SubjectUserName}' as actor,e.method#>>'{$principals,TargetUserName}' as target";
        // The candidate page has already passed the per-event resource check.
        // Fetch the admitted IDs before evaluating link roles. Applying the GIN
        // predicate again can read the entire posting list for a busy recorder.
        var args = new Dictionary<string, object> { ["keys"]=keys,["key_domain"]=(object?)domain ?? DBNull.Value,["event_ids"]=eventIds,["summary_keys"]=summaryKeys,["boundary"]=Boundary,["limit"]=limit };
        string cte;
        if (summaryKeys.Length == 0 && times.Length == eventIds.Length && (computerEvents || directoryEvents))
        {
            args["times"] = times;
            string Exact(string table, string visibility) => EventReadService.ShortIndividualSource(
                $"{table} h", $"h.time_created_utc=any(@times) and h.event_id=any(@event_ids) and {visibility}", false);
            cte = $"""
                with short_events as materialized (
                    {Exact("event_hot", "h.time_created_utc>=@boundary")}
                    union all
                    {Exact("event_cold_facts", EntityShortSql.ColdFactVisibility("@boundary"))}
                )
                """;
        }
        else cte = EntityShortSql.Cte("@boundary", "@id", daily: summaryKeys.Length > 0,
                exactFilter: " and h.event_id=any(@event_ids)", knownKeys: true);
        return Read(cte + $"""
            select distinct {columns},e.time_created_utc as sort_time_utc from short_events e
            join servers s on s.id=e.server_id and s.domain_id=e.domain_id
            cross join lateral public.short_event_entity_links339(e.event_id,e.actor,e.target,e.source,e.computer,e.method,e.fields) link
            where (e.id=any(@event_ids) or e.day is not null and e.summary_key=any(@summary_keys))
                and (@key_domain::bigint is null or e.domain_id=@key_domain)
                and link.natural_key=any(@keys)
            order by sort_time_utc desc,event_db_id desc,summary_key desc limit @limit
            """,args,ct);
    }
}
