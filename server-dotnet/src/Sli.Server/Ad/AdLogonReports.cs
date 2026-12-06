using System.Globalization;
using System.Text.Json.Nodes;
using Sli.Server.Access;
using Sli.Server.Storage.Lifecycle;
using Npgsql;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Ad;

internal static class AdLogonReports
{
    internal static int RetentionDays(IConfiguration configuration) => Math.Min(365,
        LifecycleConfiguration.EventRetentionDays(key => configuration[key], "ColdRetentionDays", 365)
        ?? throw new InvalidOperationException("storage_retention_days_invalid"));

    // The registered journal server is the destination. A DC's client hint
    // never assigns an event to a workstation. Daily groups follow the same
    // whole-UTC-day split and full-group window as the workstation card.
    // Keep the event scan on the left through routing so PostgreSQL does not
    // spool and rescan the whole period for each destination.
    private const string StoredScope = """

        with stations as (
            select * from jsonb_to_recordset($4::jsonb->'stations') as station(entity_id bigint, domain_id bigint,
                display_name text, dns_host_name text, domain_name text, outside_ad boolean)
        ), destinations as not materialized (
            select * from jsonb_to_recordset($4::jsonb->'destinations') as destination(
                domain_id bigint, server_id text, entity_id bigint, outside_ad boolean, aliases text[])
        ), stored as not materialized (
            select e.event_id,e.time_created_utc,null::timestamptz as first_seen_utc,e.domain_id,e.computer,
                   e.method,e.fields,e.outcome,1::bigint as event_count,null::bytea as grouping_key,
                   null::text as actor,null::text as target,null::text as source
            from public.event_hot e
            where e.domain_id=any($1) and e.time_created_utc>=greatest($2,$8) and e.time_created_utc<$3
              and e.event_kind=4624
            union all
            select e.event_id,e.time_created_utc,null,e.domain_id,e.computer,
                   e.method,e.fields,e.outcome,1,null,e.actor,e.target,e.source
            from public.event_cold_facts e
            where e.domain_id=any($1) and e.time_created_utc>=$2 and e.time_created_utc<$3 and e.event_kind=4624
              and (e.time_created_utc<$8 or not exists (
                  select 1 from public.event_hot h
                  where h.time_created_utc=e.time_created_utc and h.event_id=e.event_id
                    and h.time_created_utc>=greatest($2,$8) and h.time_created_utc<$3
              ))
            union all
            select null,d.last_seen_utc,d.first_seen_utc,d.domain_id,d.computer,
                   d.method,null,d.outcome,d.event_count,d.grouping_key,d.actor,d.target,d.source
            from public.event_cold_daily d
            where d.domain_id=any($1) and d.day>=($2 at time zone 'UTC')::date
              and d.day<=($3 at time zone 'UTC')::date and d.day<($8 at time zone 'UTC')::date
              and d.first_seen_utc>=$2 and d.last_seen_utc<$3 and d.event_kind=4624
              and d.method#>>'{$origin,plugin_id}'='sli.workstations'
        ), routed as not materialized (
            select e.*,d.entity_id,d.server_id,d.outside_ad,d.aliases,
                   coalesce(e.outcome->>'LogonType', e.fields->>'LogonType', e.method->>'LogonType') as logon_type
            from stored e
            left join destinations d on d.domain_id=e.domain_id and d.server_id=e.method->>'$server_id'
              and (lower(rtrim(e.computer,'.') collate pg_catalog.pg_unicode_fast)=any(d.aliases)
                   or d.outside_ad and lower(split_part(e.computer,'.',1) collate pg_catalog.pg_unicode_fast)=any(d.aliases))
            where lower(e.method->>'$channel')='security'
              and lower(e.method->>'$provider')='microsoft-windows-security-auditing'
            offset 0
        ), bound as not materialized (
            select * from routed where entity_id is not null
        )
        """;

    // Keep account extraction above the storage filters and evaluate it once per candidate.
    internal const string StoredMatching = StoredScope + """
        , candidates as (
            select e.event_id,e.time_created_utc,e.first_seen_utc,e.entity_id,e.server_id::bigint as source_server_id,
                   e.domain_id,e.method->>'$channel' as channel,e.event_count,e.grouping_key,
                   case when not e.outside_ad
                        then $5::jsonb->>(e.domain_id::text||':'||upper(e.method#>>'{$principals,TargetUserSid}'))
                   end as user_display_name,
                   coalesce(nullif(nullif(e.method#>>'{$principals,TargetUserName}', '-'), ''),
                            nullif(nullif(e.fields->>'TargetUserName','-'),''),
                            case when strpos(e.target,chr(92))>0 or strpos(e.target,'@')>0 then e.target end,
                            case when e.actor !~* '^S-1-' then e.actor end) as account,
                   nullif(nullif(e.method#>>'{$principals,TargetDomainName}', '-'), '') as account_domain,
                   coalesce(nullif(nullif(e.method#>>'{$principals,WorkstationName}', '-'), ''),
                            nullif(nullif(e.method#>>'{$principals,Workstation}', '-'), '')) as workstation,
                   nullif(nullif(e.method#>>'{$principals,IpAddress}', '-'), '') as address,
                   e.logon_type,e.aliases,e.source
            from bound e
            where $7 or e.logon_type in ('2', '7', '10', '11')
            offset 0
        ), logons as (
            select e.event_id,e.time_created_utc,e.first_seen_utc,e.entity_id,e.source_server_id,
                   e.domain_id,e.channel,e.event_count,e.grouping_key,e.user_display_name,
                   coalesce(principal.qualifier || chr(92) || e.account, e.account) as user_name,
                   e.logon_type,
                   coalesce(nullif(concat_ws(' / ',
                       case when lower(rtrim(e.workstation,'.') collate pg_catalog.pg_unicode_fast)=any(e.aliases)
                            then null else e.workstation end, e.address), ''), e.source) as source
            from candidates e
            cross join lateral (
                select case when strpos(e.account,chr(92))=0 and strpos(e.account,'@')=0 then e.account_domain end as qualifier
            ) principal
            where $7 or (
                right(e.account, 1)<>'$'
                and lower(split_part(e.account, chr(92), -1)) not in
                    ('system', 'local service', 'network service', 'anonymous', 'anonymous logon')
                and lower(split_part(coalesce(principal.qualifier,e.account), chr(92), 1)) not in
                    ('virtual users', 'window manager', 'font driver host')
            )
        ), matching as (
            select * from logons
            where ($6='' or strpos(lower(user_name), lower($6))>0 or strpos(lower(user_display_name), lower($6))>0)
        )
        """;

    // Check collection only for stations on the requested page with no matching logons.
    private const string StoredStations = StoredMatching + """
        , counts as (
            select entity_id,sum(event_count)::bigint as login_count,max(time_created_utc) as last_observed_logon_at_utc
            from matching group by entity_id
        ), workstations as (
            select s.entity_id, case when s.entity_id>0 then s.entity_id::text else 'server:'||(-s.entity_id)::text end as computer_key,
                   case when not s.outside_ad then s.domain_id end as domain_id,
                   s.domain_name,s.outside_ad,s.display_name,s.dns_host_name,
                   'workstation' as computer_type, lower(coalesce(s.display_name, '')) collate "C" as sort_name,
                   c.login_count,c.last_observed_logon_at_utc,
                   count(*) over () as total
            from stations s left join counts c using (entity_id)
            where (not $9 and $6='') or c.entity_id is not null
        )
        select page.*,
               case when page.login_count is not null then 'observed'
                    when page.entity_id not in (select entity_id from destinations) then 'not_collected'
                    when page.entity_id in (select distinct entity_id from bound) then 'empty_unverified'
                    else 'not_collected' end as observation_state
        from (
        """;

    internal static string StoredStationPage(bool descending, bool hasCursor)
    {
        string direction = descending ? " desc" : " asc";
        string comparison = descending ? "<" : ">";
        string cursor = hasCursor ? $"where (sort_name, entity_id){comparison}($10,$11)" : "";
        string limit = hasCursor ? "$12" : "$10";
        return StoredStations + $"""
            select * from workstations
            {cursor}
            order by sort_name{direction}, entity_id{direction} limit {limit}
            ) page order by sort_name{direction}, entity_id{direction}
            """;
    }

    internal static async Task<JsonObject> ReadStoredAsync(NpgsqlConnection db, AdV2Request request,
        List<JsonObject> sources, List<JsonObject> users, CancellationToken ct, DateTimeOffset boundary)
    {
        var period = request.Params["period"]!;
        DateTimeOffset start = period.Time("from_utc"), end = period.Time("to_utc");
        string search = request.Params.Text("q") ?? "", user = request.Params.Text("user") ?? "";
        bool includeService = request.Params.Text("service_logons") == "yes";
        bool onlyObserved = request.Params.Text("with_logons") == "yes";
        bool detail = request.Row is not null;
        var inventoryState = AdV2Store.SourceState(sources, 0);
        var coverage = AdV2Store.Coverage(sources);
        coverage["inventory_state"] = inventoryState;
        JsonObject BuildResult(string state, List<JsonObject> rows)
        {
            var result = Result(request.Key, state, rows, coverage);
            result["window"] = new AdPeriod(start, end).Bounds;
            return result;
        }
        long entity = 0;
        if (request.Row is {} keyText)
        {
            bool registered = keyText.StartsWith("server:", StringComparison.Ordinal);
            if (!long.TryParse(registered ? keyText[7..] : keyText, NumberStyles.None, CultureInfo.InvariantCulture, out entity) || entity <= 0)
                throw new KeyNotFoundException();
            if (registered) entity = -entity;
        }

        var inventory = Inventory(sources);
        static IEnumerable<string> Aliases(JsonObject row) => new[] { row.Text("display_name"), row.Text("dns_host_name") }
            .Where(value => !string.IsNullOrWhiteSpace(value))
            .Select(value => value!.Trim().TrimEnd('.').ToLowerInvariant()).Where(value => value.Length > 0).Distinct();
        var domains = request.Domains.Concat(request.WorkgroupDomains).Distinct().Order().ToArray();
        var workgroup = request.WorkgroupDomains.ToHashSet();
        var registeredStations = await ReadAsync(db, """
            select s.id as server_id,s.domain_id,s.hostname as display_name,s.fqdn as dns_host_name,d.fqdn as domain_name
            from public.servers s join public.domains d on d.id=s.domain_id
            where s.domain_id=any($1) and s.role='workstation' order by s.id
            """, ct, domains);
        var byAlias = inventory.SelectMany(row => Aliases(row).Select(alias => (row, alias)))
            .ToLookup(pair => (pair.row.Int("domain_id"), pair.alias), pair => pair.row);
        var stationsById = inventory.Where(IsWorkstation).GroupBy(row => row.Int("entity_id"))
            .Where(group => group.Count() == 1).ToDictionary(group => group.Key, group => group.Single());
        var bindings = new Dictionary<long, List<JsonObject>>();
        foreach (var registered in registeredStations)
        {
            long domain = registered.Int("domain_id");
            var matches = Aliases(registered).SelectMany(alias => byAlias[(domain, alias)]).Distinct().ToArray();
            long id;
            if (!workgroup.Contains(domain) && matches is [var directory] && directory.Int("entity_id") > 0
                && directory.Text("computer_type") is "workstation" or "unknown")
            {
                id = directory.Int("entity_id");
                stationsById[id] = directory;
            }
            else
            {
                id = -registered.Int("server_id");
                registered["entity_id"] = id;
                stationsById[id] = registered;
            }
            if (!bindings.TryGetValue(id, out var servers)) bindings[id] = servers = [];
            servers.Add(registered);
        }
        var stations = stationsById.Values.Select(row =>
        {
            long id = row.Int("entity_id"), domain = row.Int("domain_id");
            var servers = bindings.GetValueOrDefault(id) ?? [];
            bool outsideAd = workgroup.Contains(domain);
            return new
            {
                entity_id = id, domain_id = domain, display_name = row.Text("display_name"),
                dns_host_name = outsideAd ? null : row.Text("dns_host_name"),
                domain_name = outsideAd ? null : row.Text("domain_name") ?? servers.FirstOrDefault()?.Text("domain_name"),
                outside_ad = outsideAd, aliases = Aliases(row).Concat(servers.SelectMany(Aliases)).Distinct().ToArray(),
                server_ids = servers.Select(server => server.Int("server_id")).ToArray()
            };
        }).Where(row => detail ? row.entity_id == entity
            : search.Length == 0 || row.aliases.Any(alias => alias.Contains(search, StringComparison.OrdinalIgnoreCase))).ToArray();
        if (detail && stations.Length != 1) throw new KeyNotFoundException();
        if (stations.Length == 0 && inventoryState is "not_collected" or "processing" or "error")
            return BuildResult(inventoryState, []);

        var names = users.SelectMany(source => ((JsonArray?)source["snapshot"]?["users"] ?? []).OfType<JsonObject>()
            .Where(row => row.Text("sid") is not null && row.Text("displayName") is not null)
            .Select(row => new { domain_id = source.Int("domain_id"), sid = row.Text("sid")!.ToUpperInvariant(), display_name = row.Text("displayName") }))
            .GroupBy(row => (row.domain_id, row.sid)).Where(group => group.Count() == 1).Select(group => group.Single())
            .ToDictionary(row => FormattableString.Invariant($"{row.domain_id}:{row.sid}"), row => row.display_name);
        var destinations = stations.SelectMany(station => station.server_ids.Select(serverId => new
        {
            station.domain_id, station.entity_id, station.aliases, station.outside_ad,
            server_id = serverId.ToString(CultureInfo.InvariantCulture)
        })).ToArray();
        // Previously issued detail cursors used digest-based row IDs and a different order.
        string kind = detail ? "station-event-observations" : "workstations";
        string binding = AdCursors.LogonBinding(kind, Obj(new
        {
            domains, workgroup = request.WorkgroupDomains.Order(), boundary = Iso(boundary), from = Iso(start), to = Iso(end), search, user, includeService,
            onlyObserved, request.Row, request.Descending
        }));
        var after = request.Cursor is null ? null : AdCursors.LogonDecode(request.Cursor, kind, binding);
        var eventDomains = destinations.Select(destination => destination.domain_id).Distinct().ToArray();
        object[] args = [eventDomains, start, end, Obj(new { stations, destinations }).ToJsonString(), Obj(names).ToJsonString(), user, includeService, boundary];
        string sql;
        if (detail)
        {
            // Collapse only exact repeats. Large bursts stay individually navigable and keep the response bounded.
            sql = StoredMatching + """
                , repeats as (
                    select *,
                           count(*) over (partition by time_created_utc, user_name, user_display_name, logon_type,
                                      source, source_server_id, domain_id, channel) as total_repeats
                    from matching where grouping_key is null
                ), exact_observations as (
                    select encode(sha256(convert_to('event:'||max(event_id)::text,'UTF8')),'hex') as row_id,
                           max(event_id) as source_event_id,
                           time_created_utc as observed_at_utc, user_name, user_display_name, logon_type, source,
                           source_server_id, domain_id, channel, count(*) as repeat_count,
                           case when count(*)>1 then array_agg(event_id order by event_id desc) end as source_event_ids,
                           null::timestamptz as first_seen_utc
                    from repeats
                    group by time_created_utc, user_name, user_display_name, logon_type, source,
                             source_server_id, domain_id, channel,
                             case when total_repeats>25 or user_name is null then event_id end
                )
                , observed as (
                    select * from exact_observations
                    union all
                    select encode(sha256(convert_to('daily:' || ((first_seen_utc at time zone 'UTC')::date-date '2000-01-01')::text
                         || ':' || encode(grouping_key,'hex'),'UTF8')),'hex'),
                         null,time_created_utc,user_name,user_display_name,logon_type,source,
                         source_server_id,domain_id,channel,event_count,null,first_seen_utc
                    from matching where grouping_key is not null
                ), observations as (
                    select *,count(*) over () as total from observed
                )
                select * from observations
                """;
            if (after is not null)
            {
                if (after.Text("row_id") is not { Length: 64 } key || !key.All(char.IsAsciiHexDigit)
                    || AdInventoryRows.Date(after["observed_at_utc"]) is not { } time)
                    throw new AdInputException("invalid_cursor");
                sql += " where (observed_at_utc, row_id)<($9,$10)";
                args = [..args, time, key];
            }
            sql += $" order by observed_at_utc desc, row_id desc limit ${args.Length + 1}";
        }
        else
        {
            sql = StoredStationPage(request.Descending, after is not null);
            args = [..args, onlyObserved];
            if (after is not null)
            {
                if (after.Int("entity_id") == 0 || after["sort_name"] is null) throw new AdInputException("invalid_cursor");
                args = [..args, after["sort_name"]!.GetValue<string>(), after.Int("entity_id")];
            }
        }
        var rows = await AdJson.ReadAsync(db, sql, ct, [..args, request.Limit + 1]);
        long? total = rows.Count > 0 ? rows[0].Int("total") : after is null ? 0L : null;
        bool more = rows.Count > request.Limit;
        if (more) rows.RemoveAt(rows.Count - 1);
        string? cursor = null;
        if (more)
        {
            var last = rows[^1];
            cursor = AdCursors.LogonEncode(kind, binding, detail
                ? Obj(new { observed_at_utc = last.Text("observed_at_utc"), row_id = last.Text("row_id") })
                : Obj(new { sort_name = last["sort_name"]?.DeepClone(), entity_id = last.Int("entity_id") }));
        }
        string state = rows.Count == 0 ? "empty" : "ok";
        if (detail && rows.Count == 0 && after is null)
        {
            var received = await AdJson.ReadAsync(db, StoredScope + """
                select exists(select 1 from bound) as received
                where $5::jsonb is not null and $6::text is not null and $7::boolean is not null
                """, ct, args);
            if (AdInventoryRows.Bool(received[0]["received"]) != true) state = "not_collected";
            coverage["observation_state"] = state == "empty" ? "empty_unverified" : state;
        }
        else if (!detail && inventoryState is "partial" or "stale") state = inventoryState;
        foreach (var row in rows)
        {
            row.Remove("total");
            row.Remove("sort_name");
            if (!detail)
            {
                if (row.Text("observation_state") == "empty_unverified") row["login_count"] = 0L;
                if (row.Int("entity_id") < 0) row["entity_id"] = null;
                continue;
            }
            if (!CanReadSourceEvent(request, row))
            {
                row["source_event_id"] = null;
                row["source_event_ids"] = null;
            }
            row.Remove("source_server_id");
            row.Remove("domain_id");
            row.Remove("channel");
        }
        var result = BuildResult(state, rows);
        result["filtered_count"] = state == "not_collected" ? null : total;
        result["has_more"] = more;
        result["next_cursor"] = cursor;
        return result;
    }

    private static bool CanReadSourceEvent(AdV2Request request, JsonObject row)
    {
        if (request.Access is not {} access) return request.Principal is null;
        IReadOnlyList<IReadOnlyList<AccessResource>> resources =
            [[new("server", row.Int("source_server_id")), new("domain", row.Int("domain_id")), new("channel", Value: row.Text("channel"))]];
        return ResourceAccessDecisions.Capability(access.Capabilities, "evidence.exact", resources).Allowed
            && (request.Principal?.RestrictedReportKey != true || ResourceAccessDecisions.ReportAction(access,
                "events.explorer", "view", resources, new HashSet<string> { "raw_evidence", "technical", "security" }).Allowed);
    }

    private static List<JsonObject> Inventory(List<JsonObject> sources)
    {
        var computers = new List<JsonObject>();
        foreach (var source in sources)
        {
            if (source["snapshot"]?["objects"] is not JsonArray objects || source.Text("observed_at_utc") is not {} observed)
                continue;
            foreach (var raw in objects.OfType<JsonObject>()) computers.Add(AdInventoryRows.Computer(raw, source, observed, new()));
        }
        return computers;
    }

    private static bool IsWorkstation(JsonObject row) => row.Text("computer_type") == "workstation" && row.Int("entity_id") > 0;

    internal static JsonObject Result(string key, string rawState, List<JsonObject> rows, JsonObject coverage)
    {
        string state = Sli.Server.Reporting.V2.ReportResult.SourceState(rawState);
        if (state == "ok" && rows.Count == 0) state = "empty";
        coverage = (JsonObject)coverage.DeepClone();
        coverage["state"] = coverage["observation_state"]?.DeepClone();
        coverage["inventory"] = coverage["inventory_state"]?.DeepClone();
        var result = AdV2Store.Result(key, state, rows, coverage);
        AdV2Result.Finish(result);
        return result;
    }
    internal static List<JsonObject> Population(List<JsonObject> sources) => Inventory(sources).Where(IsWorkstation).ToList();

}
