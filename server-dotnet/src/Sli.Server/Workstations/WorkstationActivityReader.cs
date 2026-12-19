using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Entities;
using Sli.Server.Reporting.V2;
using Sli.Server.Storage.EventReports;

namespace Sli.Server.Workstations;

internal static partial class WorkstationActivityReader
{
    internal static async Task<WorkstationActivity> ReadAsync(NpgsqlConnection db, ReportQueryContext context,
        JsonObject station, DateTimeOffset boundary, CancellationToken ct, bool logonsOnly = false)
    {
        var activities = await ReadPageAsync(db, context, [station], boundary, ct, aggregateLaunches: false, logonsOnly: logonsOnly);
        return activities.GetValueOrDefault(station.Text("station_id")!) ?? WorkstationActivity.Rank([],
            Ws.Time(context.Params["period"].Text("from_utc")), Ws.Time(context.Params["period"].Text("to_utc")), "");
    }

    internal static async Task<WorkstationActivity> ReadDetailAsync(NpgsqlConnection db, ReportQueryContext context,
        JsonObject station, DateTimeOffset boundary, Func<string, Func<Task>, Task> readPart, CancellationToken ct)
    {
        var history = new List<StationObservation>();
        DateOnly[]? coldDays = null;
        foreach (string part in new[] { "important", "logons", "devices", "programs" })
        {
            await readPart(part, async () =>
            {
                if (part == "important")
                    coldDays = await ReadDetailColdDaysAsync(db, boundary, Ws.Time(context.Params["period"].Text("to_utc")), ct);
                var rows = await ReadObservationsAsync(db, context, [station], boundary, ct,
                    aggregateLaunches: true, highOnly: false, logonsOnly: false, detailPart: part, detailColdDays: coldDays);
                if (rows.TryGetValue(station.Text("station_id")!, out var observations))
                    history.AddRange(observations);
            });
        }
        // Logon observations can resolve the same account SID on another tab.
        return WorkstationActivity.Rank(history, Ws.Time(context.Params["period"].Text("from_utc")),
            Ws.Time(context.Params["period"].Text("to_utc")), station.Text("host_name") ?? station.Text("display_name") ?? "");
    }

    internal static async Task<Dictionary<string, WorkstationActivity>> ReadPageAsync(NpgsqlConnection db, ReportQueryContext context,
        List<JsonObject> stations, DateTimeOffset boundary, CancellationToken ct, bool aggregateLaunches = true, bool highOnly = false, bool logonsOnly = false)
    {
        var histories = await ReadObservationsAsync(db, context, stations, boundary, ct, aggregateLaunches, highOnly, logonsOnly);
        var from = Ws.Time(context.Params["period"].Text("from_utc"));
        var to = Ws.Time(context.Params["period"].Text("to_utc"));
        return stations.Where(station => histories.ContainsKey(station.Text("station_id")!))
            .ToDictionary(station => station.Text("station_id")!, station => WorkstationActivity.Rank(
                histories[station.Text("station_id")!], from, to,
                station.Text("host_name") ?? station.Text("display_name") ?? ""));
    }

    private static async Task<Dictionary<string, List<StationObservation>>> ReadObservationsAsync(NpgsqlConnection db,
        ReportQueryContext context, List<JsonObject> stations, DateTimeOffset boundary, CancellationToken ct,
        bool aggregateLaunches, bool highOnly, bool logonsOnly, string? detailPart = null, DateOnly[]? detailColdDays = null)
    {
        var from = Ws.Time(context.Params["period"].Text("from_utc"));
        var to = Ws.Time(context.Params["period"].Text("to_utc"));
        bool securityOnly = detailPart is "logons" or "devices" or "programs";
        string[] channels = securityOnly ? ["Security"] : WorkstationWorkspaceReader.JournalChannels;
        var scope = stations.SelectMany(station => channels
            .Where(channel => WorkstationWorkspaceReader.CanReadChannel(context.Access, station, channel))
            .Select(channel => new
            {
                station_key = station.Text("station_id")!, domain_id = Ws.Number(station, "domain_id"),
                server_id = Ws.Number(station, "server_id").ToString(System.Globalization.CultureInfo.InvariantCulture),
                source_id = station.Text("source_instance_id"), channel,
                identities = channel == "Security" && WorkstationWorkspaceReader.CanReadChannel(context.Access, station, channel, identities: true)
            })).ToArray();
        if (scope.Length == 0) return [];

        // A detail has one binding. Keep its source and time predicates visible
        // to the planner so the hot source/time index can be used directly.
        bool singleStation = !highOnly && stations.Count == 1;
        bool localAccounts = singleStation && !logonsOnly && detailPart is null or "important"
            && WorkstationWorkspaceReader.CanReadLocalAccounts(context.Access, stations[0]);
        string Channel(string alias) => $"{alias}.method->>'$channel'";
        string ChannelFilter(string alias) => securityOnly ? Channel(alias) + "='Security'"
            : Channel(alias) + "=any(array(select jsonb_object_keys(@p0->'channels')))";
        string Identities(string alias) => securityOnly ? "(@p0->'channels'->>'Security')::boolean"
            : $"((@p0->'channels'->>({Channel(alias)}))::boolean" +
                (localAccounts ? $" or ({alias}.event_kind in (4720,4722,4725,4726,4781) and {Channel(alias)}='Security' and {alias}.method->>'$provider'='Microsoft-Windows-Security-Auditing')" : "") + ")";
        string ScopeColumns(string alias) => singleStation ? $$"""
            @p0->>'station_key' as station_key,
            {{Identities(alias)}} as identities,
            """ : "s.station_key,s.identities,";
        string BoundScope(string alias) => singleStation ? $$"""
            where {{alias}}.domain_id=(@p0->>'domain_id')::bigint
                and {{alias}}.method->>'$server_id'=@p0->>'server_id'
                and {{alias}}.method#>>'{$origin,source_instance_id}'=@p0->>'source_id'
                and {{ChannelFilter(alias)}}
                and {{alias}}.method#>>'{$origin,plugin_id}'='sli.workstations' and
            """ : $$"""
            cross join lateral jsonb_to_recordset(@p0 -> (
                {{alias}}.domain_id::text||':'||({{alias}}.method->>'$server_id')||':'||
                ({{alias}}.method#>>'{$origin,source_instance_id}')||':'||({{alias}}.method->>'$channel')
            )) as s(station_key text,identities boolean)
            where {{alias}}.method#>>'{$origin,plugin_id}'='sli.workstations' and
            """;
        const string period = "h.time_created_utc>=@p1 and h.time_created_utc<@p2";
        bool groupLaunches = aggregateLaunches && !highOnly && !logonsOnly && (detailPart is null or "programs");
        bool dailyPrograms = detailPart == "programs";
        bool historyPrograms = groupLaunches && !dailyPrograms;
        bool detailHistory = detailPart == "devices";
        bool detailOlderFacts = from < boundary || detailHistory;
        if (detailColdDays is not null && !detailHistory && !dailyPrograms)
            detailColdDays = detailColdDays.Where(day => day >= DateOnly.FromDateTime(from.UtcDateTime)).ToArray();
        bool detailRecentColdFacts = detailColdDays is null || detailColdDays.Length > 0;
        string kinds = detailPart switch
        {
            "important" => "1102,4719,4720,4732,7045",
            "logons" => "4624,4625",
            "devices" => "6416",
            "programs" => "4688",
            _ => logonsOnly ? "4624,4625" : groupLaunches ? "1102,4624,4625,4719,4720,4732,6416,7045"
                : "1102,4624,4625,4688,4719,4720,4732,6416,7045"
        };
        if (!logonsOnly && detailPart is not ("devices" or "programs" or "logons"))
            kinds += ",4722,4725,4726,4781,1117,1118,1119,5001,5010,5012,5013,8004,8007,8022,8025,3077";
        string periodSelection = $"{period} and h.event_kind in ({kinds})";
        if (detailPart == "devices")
            periodSelection = """
                h.time_created_utc<@p2 and h.event_kind in (6416) and
                (h.time_created_utc>=@p1 or h.method->>'$provider'='Microsoft-Windows-Security-Auditing')
                """;
        string dailyKinds = detailPart switch
        {
            "important" => "1102,4719,4720",
            "logons" => "4624,4625",
            _ => logonsOnly ? "4624,4625" : "1102,4624,4625,4719,4720"
        };
        const string historySelection = """
            h.time_created_utc<@p1 and h.time_created_utc<@p2 and h.event_kind in (4688,6416)
                and h.method->>'$channel'='Security' and h.method->>'$provider'='Microsoft-Windows-Security-Auditing'
            """;
        string BindSource(string source, string selection) => source
            .Replace("from event_hot h where ", $"from event_hot h {BoundScope("h")} {selection} and ", StringComparison.Ordinal)
            .Replace("from event_cold_facts h where ", $"from event_cold_facts h {BoundScope("h")} {selection} and ", StringComparison.Ordinal)
            .Replace("from event_cold_daily d where ", $$"""
                from event_cold_daily d {{BoundScope("d")}}
                d.first_seen_utc>=@p1 and d.last_seen_utc<@p2
                    and d.day>=(@p1 at time zone 'UTC')::date and d.day<=(@p2 at time zone 'UTC')::date
                    and d.event_kind in ({{dailyKinds}}) and
                """ + " ", StringComparison.Ordinal);
        string Source(string selection, bool daily, bool history = false)
        {
            string DetailSource(string source)
            {
                if (source.Contains(ColdCopyFilter, StringComparison.Ordinal))
                    return DetailColdFacts(BindSource(source.Replace(ColdCopyFilter, "true", StringComparison.Ordinal), selection),
                        detailOlderFacts, detailRecentColdFacts);
                string bound = BindSource(source, selection);
                if (detailPart != "logons" || !source.Contains("from event_hot h", StringComparison.Ordinal)) return bound;
                return bound + " and not " + LocalLogon;
            }
            if (detailPart is not null)
                return string.Join("\nunion all\n", EntityShortSql.Sources("@p3", daily, leadingColumns: ScopeColumns)
                    .Where(source => detailOlderFacts || detailRecentColdFacts || !source.Contains(ColdCopyFilter, StringComparison.Ordinal))
                    .Select(DetailSource));

            return BindSource(EntityShortSql.Source("@p3", daily, leadingColumns: ScopeColumns)
            // The archive copies the hot row with its full storage key. The window
            // check also avoids per-event probes when only archived rows remain.
            .Replace(ColdCopyFilter,
                """
                case when h.time_created_utc>=@p3
                    and exists(select 1 from event_hot hot where hot.time_created_utc>=@p3 and hot.time_created_utc<@p2)
                    then not exists(select 1 from event_hot hot where hot.event_id=h.event_id
                        and hot.time_created_utc=h.time_created_utc and hot.time_created_utc>=@p3 and hot.time_created_utc<@p2)
                    else true end
                """,
                StringComparison.Ordinal)
            .Replace("hot.time_created_utc<@p2", history ? "hot.time_created_utc<least(@p1,@p2)"
                : "hot.time_created_utc<@p2 and hot.time_created_utc>=@p1", StringComparison.Ordinal), selection);
        }
        JsonObject DetailScope() => singleStation
            ? new JsonObject
            {
                ["station_key"] = scope[0].station_key, ["domain_id"] = scope[0].domain_id,
                ["server_id"] = scope[0].server_id, ["source_id"] = scope[0].source_id,
                ["program_station_key"] = FormattableString.Invariant($"{scope[0].domain_id}:{scope[0].server_id}:{scope[0].source_id}"),
                ["channels"] = new JsonObject(scope.Select(row =>
                    new KeyValuePair<string, JsonNode?>(row.channel, JsonValue.Create(row.identities))))
            }
            : new JsonObject(scope.GroupBy(row => FormattableString.Invariant(
                    $"{row.domain_id}:{row.server_id}:{row.source_id}:{row.channel}"), StringComparer.Ordinal)
                .Select(group => new KeyValuePair<string, JsonNode?>(group.Key,
                    System.Text.Json.JsonSerializer.SerializeToNode(group.Select(row => new { row.station_key, row.identities })))));
        var scopeJson = highOnly ? System.Text.Json.JsonSerializer.SerializeToNode(scope) : DetailScope();
        object?[] args = [scopeJson, from, to, boundary];
        if (dailyPrograms) args = [..args, detailColdDays ?? []];
        else if (detailColdDays is not null && detailRecentColdFacts) args = [..args, detailColdDays];
        if (highOnly)
        {
            // Older and signed launches still determine when a candidate program was first seen.
            var cutoff = to - DateTimeOffset.MinValue >= WorkstationActivity.HighProgramAge
                ? to - WorkstationActivity.HighProgramAge : DateTimeOffset.MinValue;
            var recent = cutoff > from ? cutoff : from;
            var candidates = await Ws.Rows(db, FleetCandidates, ct, scopeJson, recent, to, boundary);
            var programs = candidates.Where(row => Clean(row, "path") is { } path
                    && WorkstationActivity.IsSuspiciousProgramLocation(path, Clean(row, "drive_type")))
                .Select(row => (Station: row.Text("station_key")!, Bucket: row.Text("bucket")!, Key: row.Text("program_key")!)).Distinct();
            args = [..args, new JsonArray(programs.Select(row => (JsonNode)new JsonObject
                { ["station_key"] = row.Station, ["bucket"] = row.Bucket, ["program_key"] = row.Key }).ToArray()), cutoff];
        }

        string sourceSql = dailyPrograms ? "" : highOnly ? FleetSource(from < boundary)
            : Source(periodSelection, daily: from < boundary && detailPart != "devices");
        if (!highOnly && !logonsOnly && detailPart is null)
            sourceSql += "\nunion all\n" + Source(groupLaunches ? historySelection + " and h.event_kind=6416" : historySelection,
                daily: false, history: true);
        string programKey = dailyPrograms ? "null::text" : WorkstationActivity.ProgramKeySql("btrim(fields->>'NewProcessName')");
        string currentProgramKey = WorkstationActivity.ProgramKeySql("path");
        // The activity view needs the first and last launch and the total for
        // each executable and principal. Only the legacy combined view uses
        // the individual event IDs for journal severity.
        // Project the launch keys before sorting to keep the raw event JSON out of the sort.
        const string process = """
            h.event_kind=4688 and h.method->>'$channel'='Security'
                and h.method->>'$provider'='Microsoft-Windows-Security-Auditing'
            """;
        const string launchKeys = """
            path,station_key,identities,actor,principals,signature_status,drive_type,
            target_name,target_domain,target_sid,subject_name,subject_domain,subject_sid
            """;
        string LaunchGroups(string source) => $$"""
            select {{launchKeys}},min(id) as id,min(first_seen_utc) as first_seen_utc,
                max(first_seen_utc) as last_seen_utc,count(*) as event_count
            from (
                select station_key,identities,id,first_seen_utc,
                    case when identities then actor end as actor,
                    case when identities then method->'$principals' end as principals,
                    fields->>'NewProcessName' as path,fields->>'ProcessSignatureStatus' as signature_status,fields->>'ProcessDriveType' as drive_type,
                    case when identities then fields->>'TargetUserName' end as target_name,
                    case when identities then fields->>'TargetDomainName' end as target_domain,
                    case when identities then fields->>'TargetUserSid' end as target_sid,
                    case when identities then fields->>'SubjectUserName' end as subject_name,
                    case when identities then fields->>'SubjectDomainName' end as subject_domain,
                    case when identities then fields->>'SubjectUserSid' end as subject_sid
                from ({{source}}) launches_in_period
            ) launches
            group by {{launchKeys}}{{(dailyPrograms ? ", (first_seen_utc>=@p1)" : "")}}
            """;
        const string programFields = """
            jsonb_build_object('NewProcessName',path,'ProcessSignatureStatus',signature_status,'ProcessDriveType',drive_type,
                'TargetUserName',target_name,'TargetDomainName',target_domain,'TargetUserSid',target_sid,
                'SubjectUserName',subject_name,'SubjectDomainName',subject_domain,'SubjectUserSid',subject_sid)
            """;
        string activitySource = dailyPrograms ? DetailProgramActivity(programFields)
            : groupLaunches ? $$"""
            select * from source union all
            select station_key,identities,id,4688,'Security','Microsoft-Windows-Security-Auditing',
                first_seen_utc,last_seen_utc,event_count,''::text,
                actor,null::text,null::text,jsonb_build_object('$principals',principals),'{}'::jsonb,
                {{programFields}}
            from ({{LaunchGroups(Source(period + " and " + process, daily: false))}}) program_groups
            """ : "select * from source";

        const string validPath = "nullif(nullif(btrim(h.fields->>'NewProcessName'),'-'),'') is not null";
        string ProgramFacts(string table) => $"from {table} h {BoundScope("h")} {process}";
        string FirstLaunch(string match)
        {
            // LIMIT goes inside each storage branch so its ordered index
            // scan can stop on the first matching launch. A copied row has
            // the same timestamp in both stores and history adds no counts.
            string Seek(string table) => $$"""
                select {{ScopeColumns("h")}}h.event_id as id,4688 as event_id,'Security'::text as channel,
                    'Microsoft-Windows-Security-Auditing'::text as provider_name,h.time_created_utc as first_seen_utc,
                    h.time_created_utc as last_seen_utc,1::bigint as event_count,''::text as summary_key,
                    h.actor,h.target,h.source,h.method,h.outcome,h.fields
                from {{table}} h {{BoundScope("h")}} {{process}} and h.time_created_utc<@p1 and {{match}}
                """;
            const string order = "order by h.time_created_utc limit 1";
            string cold = $"({Seek("event_cold_facts")} {order})";
            return $$"""
                ({{Seek("event_hot")}} and h.time_created_utc>=@p3 {{order}})
                union all {{cold}}
                order by first_seen_utc,id limit 1
                """;
        }
        string historicalProgramKey = WorkstationActivity.ProgramKeySql("btrim(h.fields->>'NewProcessName')");
        string programHistory = historyPrograms ? $$"""
            , first_launch as materialized (
                {{FirstLaunch(validPath)}}
            ), wanted as (
                select distinct public.workstation_program_bucket492(fields->>'NewProcessName') as bucket,
                    lower({{programKey}}) as program_key
                from activity_source where event_id=4688 and first_seen_utc>=@p1 and nullif(nullif(btrim(fields->>'NewProcessName'),'-'),'') is not null
                    and exists (select 1 from first_launch)
            ), launch_history as (
                select * from first_launch
                union all
                select previous.* from wanted cross join lateral (
                    {{FirstLaunch(Bucket + "=wanted.bucket and lower(" + historicalProgramKey + ")=wanted.program_key")}}
                ) previous
            )
            """ : "";

        // Raw and stored day variants already share the normalized dimensions
        // from workstation_program_dimensions562. Read them directly.
        string AccountField(string field, string dimension) =>
            dailyPrograms ? Present($"event.fields->>'{dimension}'") : Principal(field);
        // First-launch lookup includes history before the report period.
        string fleetScope = highOnly ? ScopeRows + "," + FleetColdDays("@p3") + "," : "";
        if (dailyPrograms)
            fleetScope += DetailProgramCoverage(ProgramFacts("event_hot"), ProgramFacts("event_cold_facts"),
                ScopeColumns("h"), LaunchGroups) + ",";
        else if (detailPart is not null && detailRecentColdFacts)
            fleetScope += (detailColdDays is not null
                ? DetailColdDays
                : FleetColdDays(detailHistory ? "@p3" : "@p1")) + ",";
        string programFirst = $$"""
            , first_process as (
                select distinct on (station_key) * from observations where first_seen_utc<@p1 and event_id=4688 and path is not null and path<>''
                    and channel='Security' and provider_name='Microsoft-Windows-Security-Auditing'
                order by station_key,first_seen_utc,id
            ),
            first_program_starts as (
                select distinct on (station_key,program_key) * from observations
                where first_seen_utc<@p1 and event_id=4688 and channel='Security'
                    and provider_name='Microsoft-Windows-Security-Auditing'
                    and (station_key,program_key) in (
                        select station_key,lower({{currentProgramKey}}) from (
                            select distinct station_key,path from observations
                            where first_seen_utc>=@p1 and event_id=4688
                        ) current_paths)
                order by station_key,program_key,first_seen_utc,id
            )
            """;
        const string deviceFirst = """
            , previous_devices as (
                select distinct on (station_key,lower(device_id)) * from observations
                where first_seen_utc<@p1 and event_id=6416 and device_id is not null
                    and channel='Security' and provider_name='Microsoft-Windows-Security-Auditing'
                order by station_key,lower(device_id),first_seen_utc,id
            )
            """;
        bool includeProgramFirst = detailPart is null && !logonsOnly;
        bool includeDeviceFirst = (detailPart is null or "devices") && !logonsOnly;
        bool pairLogons = !highOnly && (detailPart is null or "logons");
        string pairFields = pairLogons ? StationLogonPairs.Fields("event",
            "coalesce(p.account_sid, case when p.account_name is not null then concat_ws(chr(92), p.account_domain, p.account_name) end)") : "";
        string pairSql = pairLogons ? """
            , pair_entries as not materialized (
                select station_key,id,last_seen_utc as stamp,target_logon_id,linked_logon_id,
                       source_instance,pair_principals,pair_account,logon_type,pair_source
                from observations
                where id is not null and first_seen_utc>=@p1 and event_id=4624
                  and channel='Security' and provider_name='Microsoft-Windows-Security-Auditing'
                  and logon_type in ('2','10','11','12')
            )
            """ + StationLogonPairs.FromEntries : "";
        string duplicate = pairLogons ? """
            exists (select 1 from logon_pairs p where p.station_key=o.station_key
                and p.older_id=o.id and p.older_stamp=o.first_seen_utc)
            """ : "false";
        string readObservations = dailyPrograms ? "select *,false as linked_logon_duplicate from observations"
            : highOnly ? "select * from observations\n" + FleetPresence(from < boundary) : $$"""
            {{(includeProgramFirst ? programFirst : "")}}
            {{(includeDeviceFirst ? deviceFirst : "")}}
            select o.*,{{duplicate}} as linked_logon_duplicate from observations o where first_seen_utc>=@p1
            {{(includeProgramFirst ? "union all select *,false from first_process union all select *,false from first_program_starts" : "")}}
            {{(includeDeviceFirst ? "union all select *,false from previous_devices" : "")}}
            """;
        bool logonDetails = !highOnly && !logonsOnly && (detailPart is null or "logons");
        string workstationCondition = detailPart == "logons" ? "event_id=4625 or kind.logon_type='10'" : "event_id in (4624,4625)";
        string logonFields = logonDetails ? $$"""
            ,case when event.identities and ({{workstationCondition}})
                then left(coalesce({{Principal("WorkstationName")}},{{Principal("Workstation")}}),256) end as source_workstation,
             case when event_id=4625 then left(coalesce({{Present("fields->>'Status'")}},outcome->>'Status'),16) end as status,
             case when event_id=4625 then left(coalesce({{Present("fields->>'SubStatus'")}},outcome->>'SubStatus'),16) end as substatus
            """ : "";
        string sourceCte = dailyPrograms ? "" : $$"""
            source as not materialized (
                select {{ActivityColumns}}
                from ({{sourceSql}}) scoped
            ),
            """;
        const string accountColumns = """
            case when event.identities then coalesce(
                case when p.account_name is not null and p.account_domain is not null
                          and strpos(p.account_name,chr(92))=0 and strpos(p.account_name,'@')=0
                     then left(p.account_domain||chr(92)||p.account_name,256) else p.account_name end,
                p.account_sid) end as account,
            case when event.identities then p.account_sid end as account_sid
            """;
        string failureSource = $$"""
            coalesce({{Principal("IpAddress")}},{{Principal("ClientAddress")}},{{Principal("SourceNetworkAddress")}},
                     {{Principal("WorkstationName")}},{{Principal("Workstation")}},nullif(nullif(event.source,'-'),''))
            """;
        string sql = detailPart == "logons"
            ? DetailLogons(fleetScope + sourceCte, accountColumns,
                $"case when event.identities then {failureSource} end as failure_source{logonFields}", pairFields,
                pairSql, duplicate, $"from event_hot h {BoundScope("h")} {periodSelection} and h.time_created_utc>=@p3")
            : $$"""
            with {{fleetScope}} {{sourceCte}}
            activity_source({{ActivityColumns}}) as ({{activitySource}}){{programHistory}},
            observations as materialized (
                select event.station_key,event.id,nullif(summary_key,'') as summary_key,event_id,event.channel,provider_name,first_seen_utc,last_seen_utc,event_count,
                       case event_id when 4688 then nullif(btrim(fields->>'{{(dailyPrograms ? "path" : "NewProcessName")}}'),'-')
                                     when 7045 then nullif(btrim(coalesce(fields->>'ImagePath',fields->>'ServiceFileName')),'-') end as path,
                       case when event_id=4688 and first_seen_utc<@p1 then lower({{programKey}}) end as program_key,
                       fields->>'{{(dailyPrograms ? "signature" : "ProcessSignatureStatus")}}' as signature_status,
                       case when event_id=1117 then fields->>'ActionFailed'
                            else fields->>'{{(dailyPrograms ? "drive" : "ProcessDriveType")}}' end as drive_type,
                       case event_id when 6416 then fields->>'DeviceDescription'
                                     when 7045 then coalesce(fields->>'ServiceName',target)
                                     when 4732 then case when event.identities then coalesce(fields->>'MemberName',fields->>'MemberSid') end
                                     else coalesce(fields->>'ThreatName',fields->>'SourceFile') end as name,
                       {{accountColumns}},
                       case when event.identities and event_id in (4720,4722,4725,4726,4781) then
                           coalesce(case when subject_domain is not null and strpos(subject_name,chr(92))=0 and strpos(subject_name,'@')=0
                                then left(subject_domain||chr(92)||subject_name,256) else subject_name end,subject_sid,reported_actor)
                       when event.identities and event_id=4688 and subject_name is not null then
                           case when subject_domain is not null and strpos(subject_name,chr(92))=0 and strpos(subject_name,'@')=0
                                then left(subject_domain||chr(92)||subject_name,256) else subject_name end
                       end as process_user,
                       case when event.identities and event_id in (4624,4625) then
                          {{failureSource}}
                       end as failure_source,
                       coalesce(outcome->>'LogonType',method->>'LogonType',fields->>'LogonType') as logon_type,
                       fields->>'DeviceId' as device_id,coalesce(fields->>'ClassName',fields->>'ClassId') as device_class,
                       coalesce(method#>>'{$principals,TargetSid}',method#>>'{$principals,TargetUserSid}') as group_sid,
                       method#>>'{$principals,TargetDomainName}' as target_domain{{logonFields}}{{(pairLogons ? ", " + pairFields : "")}}
                from (select * from activity_source{{(historyPrograms ? " union all select * from launch_history" : "")}}) event
                cross join lateral (
                    select {{AccountField("TargetUserName","target_name")}} as target_name,
                        {{AccountField("SubjectUserName","subject_name")}} as subject_name,
                        {{AccountField("SubjectDomainName","subject_domain")}} as subject_domain,
                        {{AccountField("TargetDomainName","target_domain")}} as account_target_domain,
                        nullif({{AccountField("TargetUserSid","target_sid")}},'S-1-0-0') as target_sid,
                        nullif({{AccountField("SubjectUserSid","subject_sid")}},'S-1-0-0') as subject_sid,
                        nullif({{Present("event.actor")}},'S-1-0-0') as reported_actor,
                        case when strpos(event.target,chr(92))>0 or strpos(event.target,'@')>0
                            then btrim(event.target) end as legacy_account_target
                    offset 0
                ) principal
                cross join lateral (
                    select case when event_id=4688 and target_name is null and target_sid is null
                                then coalesce(subject_name,case when reported_actor !~* '^S-1-' then reported_actor end)
                                when event_id in (4624,4625) then coalesce(target_name,legacy_account_target,
                                    case when reported_actor !~* '^S-1-' then reported_actor end)
                                else target_name end as account_name,
                           case when event_id=4688 and target_name is null and target_sid is null
                                then subject_domain else account_target_domain end as account_domain,
                           case when event_id=4688 and target_name is null and target_sid is null
                                then coalesce(subject_sid,case when reported_actor ~* '^S-1-' then reported_actor end)
                                else coalesce(target_sid,case when event_id in (4624,4625) and reported_actor ~* '^S-1-' then reported_actor end)
                           end as account_sid
                    offset 0
                ) p
            ){{pairSql}}
            {{readObservations}}
            """;

        var histories = new Dictionary<string, List<StationObservation>>(StringComparer.Ordinal);
        // The combined activity path still aggregates raw process launches.
        if (historyPrograms)
            sql = "set local enable_sort=off;\n" + sql;
        await using var command = Ws.Command(db, sql, args);
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            int sourceWorkstation = logonDetails ? reader.GetOrdinal("source_workstation") : -1;
            int status = logonDetails ? reader.GetOrdinal("status") : -1;
            int substatus = logonDetails ? reader.GetOrdinal("substatus") : -1;
            int linkedDuplicate = pairLogons ? reader.GetOrdinal("linked_logon_duplicate") : -1;
            while (await reader.ReadAsync(ct))
            {
                string key = reader.GetString(0);
                if (!histories.TryGetValue(key, out var history)) histories[key] = history = [];
                history.Add(Observation(reader, sourceWorkstation, status, substatus, linkedDuplicate));
            }
        }
        if (!highOnly)
            foreach (var row in scope)
                histories.TryAdd(row.station_key, []);
        return histories;
    }

    private static string Present(string value) => $"nullif(nullif(nullif(btrim({value}),''),'-'),'—')";

    private static string Principal(string field) =>
        $"coalesce({Present($"event.method#>>'{{$principals,{field}}}'")},{Present($"event.fields->>'{field}'")}," +
        $"{Present($"event.method->>'{field}'")})";

    private static StationObservation Observation(NpgsqlDataReader row, int sourceWorkstation, int status, int substatus,
        int linkedDuplicate) =>
        new(row.IsDBNull(1) ? null : row.GetInt64(1), Clean(row, 2), row.GetInt32(3),
            Clean(row, 4) ?? "", Clean(row, 5) ?? "", row.GetFieldValue<DateTimeOffset>(6), row.GetFieldValue<DateTimeOffset>(7), row.GetInt64(8))
        {
            Path = Clean(row, 9), Name = Clean(row, 13), Account = Clean(row, 14),
            AccountSid = Clean(row, 15), ProcessUser = Clean(row, 16), Source = Clean(row, 17),
            Signed = Clean(row, 11) switch { "signed" => true, "unsigned" => false, _ => null },
            DriveType = row.GetInt32(3) == 1117 ? null : Clean(row, 12),
            ActionFailed = row.GetInt32(3) == 1117 && Clean(row, 12) == "true",
            LogonType = Clean(row, 18), DeviceId = Clean(row, 19), DeviceClass = Clean(row, 20),
            GroupSid = Clean(row, 21), TargetDomain = Clean(row, 22),
            SourceWorkstation = sourceWorkstation >= 0 ? Clean(row, sourceWorkstation) : null,
            FailureStatus = status >= 0 ? WorkstationEventDetails.FailureCode(Clean(row, status), Clean(row, substatus)) : null,
            IsLinkedLogonDuplicate = linkedDuplicate >= 0 && row.GetBoolean(linkedDuplicate),
        };

    private static string? Clean(JsonObject row, string field) =>
        row.Text(field)?.Trim() is { Length: > 0 } text && text is not ("-" or "—" or "S-1-0-0") ? text : null;

    private static string? Clean(NpgsqlDataReader row, int field) =>
        !row.IsDBNull(field) && row.GetString(field).Trim() is { Length: > 0 } text && text is not ("-" or "—" or "S-1-0-0")
            ? field == 9 ? text : text[..Math.Min(text.Length, 512)] : null;
}
