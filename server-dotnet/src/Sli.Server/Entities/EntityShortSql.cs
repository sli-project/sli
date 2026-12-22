using Sli.Server.Storage.EventReports;

namespace Sli.Server.Entities;

// Shared SQL fragments follow the event reader's whole-UTC-day boundary.
// Facts remain individual after hot retention; daily groups never acquire IDs.
internal static class EntityShortSql
{
    internal static string FailedLogonCounts(string from, string to, string filter = "", bool journalSearch = false) => $$"""
        select null::bigint as id,c.last_at as time_created_utc,c.event_kind as event_id,c.domain_id,
               null::text as actor,null::text as target,nullif(c.source,'') as source,c.computer,
               jsonb_build_object('$server_id',c.server_id,'$origin',jsonb_build_object('plugin_id','sli.windows.ad-dc')) as method,
               case c.event_kind when 4625 then '{"Status":"0xc000006d","SubStatus":"0xc0000064"}'::jsonb
                    when 4776 then '{"Status":"0xc0000064","keywords":"audit failure"}'::jsonb
                    else '{"Status":"0x6"}'::jsonb end as outcome,
               jsonb_build_object('failed_logon_samples',c.samples,'failed_logon_finding_id',nullif(c.finding_id,0)) as fields,
               c.server_id,'Security'::text as channel,'Microsoft-Windows-Security-Auditing'::text as provider_name,
               (c.hour at time zone 'UTC')::date as day,c.attempts as event_count,c.first_at as first_seen_utc,c.last_at as last_seen_utc,
               encode(sha256(convert_to(jsonb_build_array(extract(epoch from c.hour),c.domain_id,c.computer,c.event_kind,c.source,c.finding_id)::text,'UTF8')),'hex') as summary_key{{(journalSearch ? ",c.journal_search" : "")}}
        from public.failed_logon_counts c
        where c.hour>=date_trunc('hour',{{from}}::timestamptz,'UTC') and c.hour<{{to}}::timestamptz
          and c.last_at>={{from}}::timestamptz and c.last_at<{{to}}::timestamptz {{filter}}
        """;

    internal static string Source(string boundary, bool daily = true, bool includeRecordId = false, bool journalSearch = false,
        Func<string, string>? leadingColumns = null)
        => string.Join("\nunion all\n", Sources(boundary, daily, includeRecordId, journalSearch, leadingColumns));

    internal static IEnumerable<string> Sources(string boundary, bool daily, bool includeRecordId = false, bool journalSearch = false,
        Func<string, string>? leadingColumns = null)
    {
        string exactColumns = leadingColumns?.Invoke("h") ?? "";
        yield return EventReadService.ShortIndividualSource("event_hot h", $"h.time_created_utc>={boundary}", includeRecordId, journalSearch, exactColumns);
        if (daily)
            // A dimension digest repeats on different days. Entity hydration uses
            // the key independently of the cursor time, so include the UTC day.
            yield return EventReadService.ShortDailySource(boundary, includeRecordId, journalSearch, leadingColumns?.Invoke("d") ?? "")
                .Replace("encode(d.grouping_key,'hex')",
                    "encode(sha256(convert_to(to_char(d.day,'YYYY-MM-DD')||':'||encode(d.grouping_key,'hex'),'UTF8')),'hex')", StringComparison.Ordinal);
        yield return EventReadService.ShortIndividualSource("event_cold_facts h", ColdFactVisibility(boundary), includeRecordId, journalSearch, exactColumns);
    }

    internal static string ColdFactVisibility(string boundary) =>
        $"(h.time_created_utc<{boundary} or not exists(select 1 from event_hot hot where hot.event_id=h.event_id and hot.time_created_utc>={boundary}))";

    internal static string Cte(string boundary, string entity, bool daily = true, string exactFilter = "", string dailyFilter = "", bool computerEvents = false, bool directoryEvents = false, bool knownKeys = false)
    {
        string domain = knownKeys ? "@key_domain" : "keys.domain_id";
        string keys = knownKeys ? "@keys" : "keys.natural_keys";
        string join = knownKeys ? "" : " cross join entity_keys keys";
        string lookup = knownKeys ? "" : $"entity_keys as materialized ({Keys(entity, computerEvents, directoryEvents)}),";
        string Filter(string alias, bool daily = false) => $"""
            ({domain}{(knownKeys ? "::bigint" : "")} is null or {alias}.domain_id={domain})
            and public.short_event_entity_keys339({alias}.event_kind,{alias}.actor,{alias}.target,{alias}.source,{alias}.computer,{alias}.method,{(daily ? "'{}'::jsonb" : alias+".fields")}) && {keys}
            """;
        string source = Source(boundary,daily)
            .Replace("from event_hot h where", "from event_hot h" + join + " where " + Filter("h") + exactFilter + " and", StringComparison.Ordinal)
            .Replace("from event_cold_facts h where", "from event_cold_facts h" + join + " where " + Filter("h") + exactFilter + " and", StringComparison.Ordinal)
            .Replace("from event_cold_daily d where", "from event_cold_daily d" + join + " where " + Filter("d",true) + dailyFilter + " and", StringComparison.Ordinal);
        return $"with {lookup}short_events as ({source}) ";
    }

    internal static string Keys(string entity, bool computerEvents, bool directoryEvents) =>
        computerEvents ? $$"""
            select keys.domain_id, keys.natural_keys || array(
                select distinct 'server:' || lower(host) from entities_v2_active computer
                left join lateral (
                    select attributes_json#>>'{attributes,dns_host_name}' as dns_name
                    from ad_context_entity_versions where entity_id=computer.id
                        and source_section='directory_accounts' and valid_to_utc is null
                    order by valid_from_utc desc,id desc limit 1
                ) directory on true
                cross join lateral unnest(array[computer.display_name, directory.dns_name]) host
                where computer.id={{entity}} and computer.domain_id=keys.domain_id
                    and host is not null and char_length(host) between 1 and 256
                    and strpos(host,chr(92))=0 and right(host,1)<>'$'
            ) as natural_keys from public.entity_event_keys339({{entity}}::integer) keys
            """ : directoryEvents ? $$"""
            select keys.domain_id, keys.natural_keys || array(
                select distinct k from ad_context_entity_versions v
                join domains d on d.id=keys.domain_id
                cross join lateral (select lower(v.attributes_json#>>'{attributes,sam_account_name}') as sam,
                    lower(v.attributes_json#>>'{identity,object_sid}') as sid) a
                cross join lateral unnest(array['sid:'||a.sid,'name:'||a.sam,
                    'sam:'||lower(d.netbios_name)||':'||a.sam,
                    'sam:'||lower(split_part(d.fqdn,'.',1))||':'||a.sam]) k
                where v.entity_id={{entity}} and v.valid_to_utc is null
                  and v.source_section in ('directory_accounts','directory_group_graph')
                  and k is not null and right(k,1)<>':'
            ) as natural_keys from public.entity_event_keys339({{entity}}::integer) keys
            """ : $"select * from public.entity_event_keys339({entity}::integer)";

    internal static string Matches(string entity, string alias = "event", bool allowGlobal = false) => $"""
        exists(select 1 from public.entity_event_keys339({entity}::integer) keys
            where {(allowGlobal ? $"(keys.domain_id is null or keys.domain_id={alias}.domain_id)" : $"keys.domain_id={alias}.domain_id")}
              and public.short_event_entity_keys339({alias}.event_id,{alias}.actor,{alias}.target,{alias}.source,{alias}.computer,{alias}.method,{alias}.fields) && keys.natural_keys)
        """;

    internal static string MatchesStored(string entity,string boundary,string alias="event") =>
        "exists("+Cte(boundary,entity,daily:false)+$"select 1 from short_events selected where selected.id={alias}.id and selected.domain_id={alias}.domain_id)";
}
