using System.Globalization;
using System.Text.Json.Nodes;
using Sli.Server.Access;
using Npgsql;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Ad;

internal static class AdLogonReports
{
    // A workstation journal record belongs to its registered destination. The
    // workstation field in a DC record is a client hint and never a logon destination.
    internal const string StoredScope = """

        with stations as (
            select * from jsonb_to_recordset($4::jsonb)
                as station(entity_id bigint, domain_id bigint, display_name text, dns_host_name text, aliases text[])
        ), destinations as materialized (
            select station.entity_id, station.domain_id, station.aliases, server.id as source_server_id,
                   server.id::text as source_key, host.name
            from stations station join public.servers server on server.domain_id=station.domain_id and server.role='workstation'
            cross join lateral unnest(station.aliases) host(name)
            where host.name in (lower(rtrim(server.hostname,'.') collate pg_catalog.pg_unicode_fast),
                                lower(rtrim(server.fqdn,'.') collate pg_catalog.pg_unicode_fast))
        ), names as (
            select * from jsonb_to_recordset($5::jsonb) as principal(domain_id bigint, sid text, display_name text)
        ), logons as (
            select e.event_id, e.time_created_utc, destination.entity_id, destination.source_server_id,
                   e.domain_id, e.method->>'$channel' as channel,
                   e.source_sha256,
                   names.display_name as user_display_name,
                   case when principal.account is null or principal.account_domain is null or strpos(principal.account, chr(92))>0
                        then principal.account else principal.account_domain || chr(92) || principal.account end as user_name,
                   coalesce(e.outcome->>'LogonType', e.fields->>'LogonType', e.method->>'LogonType') as logon_type,
                   nullif(concat_ws(' / ',
                       case when lower(rtrim(principal.workstation,'.') collate pg_catalog.pg_unicode_fast) = any(destination.aliases)
                            then null else principal.workstation end, principal.address), '') as source
            from public.event_hot e
            join destinations destination on destination.domain_id=e.domain_id
                and destination.source_key=e.method->>'$server_id'
                and lower(rtrim(e.computer,'.') collate pg_catalog.pg_unicode_fast)=destination.name
            cross join lateral (select
                nullif(nullif(e.method#>>'{$principals,TargetUserName}', '-'), '') as account,
                nullif(nullif(e.method#>>'{$principals,TargetDomainName}', '-'), '') as account_domain,
                coalesce(nullif(nullif(e.method#>>'{$principals,WorkstationName}', '-'), ''),
                         nullif(nullif(e.method#>>'{$principals,Workstation}', '-'), '')) as workstation,
                nullif(nullif(e.method#>>'{$principals,IpAddress}', '-'), '') as address
            ) principal
            left join names on names.domain_id=e.domain_id and names.sid=upper(e.method#>>'{$principals,TargetUserSid}')
            where e.domain_id=any($1) and e.time_created_utc >= $2 and e.time_created_utc < $3
              and e.event_kind=4624 and e.source_sha256 is not null
              and lower(e.method->>'$channel')='security'
              and lower(e.method->>'$provider')='microsoft-windows-security-auditing'
        ), matching as (
            select * from logons
            where ($6='' or strpos(lower(user_name), lower($6))>0 or strpos(lower(user_display_name), lower($6))>0)
              and ($7 or (
                  logon_type in ('2', '7', '10', '11')
                  and right(user_name, 1)<>'$'
                  and lower(split_part(user_name, chr(92), -1)) not in
                      ('system', 'local service', 'network service', 'anonymous', 'anonymous logon')
                  and lower(split_part(user_name, chr(92), 1)) not in
                      ('virtual users', 'window manager', 'font driver host')
              ))
        )
        """;

    internal static async Task<JsonObject> ReadStoredAsync(NpgsqlConnection db, AdV2Request request,
        List<JsonObject> sources, List<JsonObject> users, CancellationToken ct)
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
        var registeredStations = await ReadAsync(db, """
            select id as server_id,domain_id,hostname as display_name,fqdn as dns_host_name
            from servers where domain_id=any($1) and role='workstation' order by id
            """, ct, request.Domains);
        var byAlias = inventory.SelectMany(row => Aliases(row).Select(alias => (row, alias)))
            .ToLookup(pair => (pair.row.Int("domain_id"), pair.alias), pair => pair.row);
        var stationsById = inventory.Where(IsWorkstation).GroupBy(row => row.Int("entity_id"))
            .Where(group => group.Count() == 1).ToDictionary(group => group.Key, group => group.Single());
        foreach (var registered in registeredStations)
        {
            var matches = Aliases(registered).SelectMany(alias => byAlias[(registered.Int("domain_id"), alias)]).Distinct().ToArray();
            if (matches is [var directory] && directory.Int("entity_id") > 0 && directory.Text("computer_type") is "workstation" or "unknown")
                stationsById[directory.Int("entity_id")] = directory;
            else if (matches.Length == 0)
            {
                long id = -registered.Int("server_id");
                registered["entity_id"] = id;
                stationsById[id] = registered;
                inventory.Add(registered);
            }
        }
        var aliases = inventory.SelectMany(row => Aliases(row).Select(alias => (row.Int("domain_id"), alias)))
            .GroupBy(key => key).Where(group => group.Count() == 1).Select(group => group.Key).ToHashSet();
        var stations = stationsById.Values.Where(row => detail ? row.Int("entity_id") == entity
            : search.Length == 0 || Aliases(row).Any(alias => alias.Contains(search, StringComparison.OrdinalIgnoreCase)))
            .Select(row => new
            {
                entity_id = row.Int("entity_id"), domain_id = row.Int("domain_id"),
                display_name = row.Text("display_name"), dns_host_name = row.Text("dns_host_name"),
                aliases = Aliases(row).Where(alias => aliases.Contains((row.Int("domain_id"), alias))).ToArray()
            }).ToArray();
        if (detail && stations.Length != 1) throw new KeyNotFoundException();
        if (stations.Length == 0 && inventoryState is "not_collected" or "processing" or "error")
            return BuildResult(inventoryState, []);

        var names = users.SelectMany(source => ((JsonArray?)source["snapshot"]?["users"] ?? []).OfType<JsonObject>()
            .Where(row => row.Text("sid") is not null && row.Text("displayName") is not null)
            .Select(row => new { domain_id = source.Int("domain_id"), sid = row.Text("sid")!.ToUpperInvariant(), display_name = row.Text("displayName") }))
            .GroupBy(row => (row.domain_id, row.sid)).Where(group => group.Count() == 1).Select(group => group.Single());
        string kind = detail ? "station-observations" : "workstations";
        string binding = AdCursors.LogonBinding(kind, Obj(new
        {
            domains = request.Domains.Order(), from = Iso(start), to = Iso(end), search, user, includeService,
            onlyObserved, request.Row, request.Descending
        }));
        var after = request.Cursor is null ? null : AdCursors.LogonDecode(request.Cursor, kind, binding);
        object[] args = [request.Domains, start, end, Array(stations).ToJsonString(), Array(names).ToJsonString(), user, includeService];
        string sql;
        if (detail)
        {
            // Collapse only exact repeats. Large bursts stay individually navigable and keep the response bounded.
            sql = StoredScope + """
                , repeats as (
                    select *, encode(sha256(source_sha256 || convert_to(event_id::text,'UTF8')),'hex') as observation_key,
                           count(*) over (partition by time_created_utc, user_name, user_display_name, logon_type,
                                      source, source_server_id, domain_id, channel) as total_repeats
                    from matching
                ), observations as (
                    select max(observation_key) as row_id, max(event_id) as source_event_id,
                           time_created_utc as observed_at_utc, user_name, user_display_name, logon_type, source,
                           source_server_id, domain_id, channel, count(*) as repeat_count,
                           case when count(*)>1 then array_agg(event_id order by event_id desc) end as source_event_ids,
                           count(*) over () as total
                    from repeats
                    group by time_created_utc, user_name, user_display_name, logon_type, source,
                             source_server_id, domain_id, channel,
                             case when total_repeats>25 or user_name is null then event_id end
                )
                select * from observations
                """;
            if (after is not null)
            {
                if (after.Text("row_id") is not { Length: 64 } key || !key.All(char.IsAsciiHexDigit)
                    || AdInventoryRows.Date(after["observed_at_utc"]) is not { } time)
                    throw new AdInputException("invalid_cursor");
                sql += " where (observed_at_utc, row_id)<($8,$9)";
                args = [..args, time, key];
            }
            sql += " order by observed_at_utc desc, row_id desc";
        }
        else
        {
            sql = StoredScope + """
                , counts as (
                    select entity_id, count(*) as login_count, max(time_created_utc) as last_observed_logon_at_utc
                    from matching group by entity_id
                ), received as (
                    select distinct entity_id from logons
                ), workstations as (
                    select s.entity_id, case when s.entity_id>0 then s.entity_id::text else 'server:'||(-s.entity_id)::text end as computer_key,
                           s.domain_id, s.display_name, s.dns_host_name,
                           'workstation' as computer_type, lower(coalesce(s.display_name, '')) collate "C" as sort_name,
                           case when received.entity_id is not null then coalesce(c.login_count,0) end as login_count,
                           c.last_observed_logon_at_utc,
                           case when c.login_count>0 then 'observed'
                                when received.entity_id is not null then 'empty_unverified' else 'not_collected' end as observation_state,
                           count(*) over () as total
                    from stations s left join counts c using (entity_id) left join received using (entity_id)
                    where (not $8 and $6='') or c.login_count>0
                )
                select * from workstations
                """;
            args = [..args, onlyObserved];
            if (after is not null)
            {
                if (after.Int("entity_id") == 0 || after["sort_name"] is null) throw new AdInputException("invalid_cursor");
                sql += request.Descending ? " where (sort_name, entity_id)<($9,$10)" : " where (sort_name, entity_id)>($9,$10)";
                args = [..args, after["sort_name"]!.GetValue<string>(), after.Int("entity_id")];
            }
            sql += request.Descending ? " order by sort_name desc, entity_id desc" : " order by sort_name, entity_id";
        }
        var rows = await AdJson.ReadAsync(db, sql + $" limit ${args.Length + 1}", ct, [..args, request.Limit + 1]);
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
                select exists(select 1 from logons) as received where $6 is not null and $7 is not null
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
