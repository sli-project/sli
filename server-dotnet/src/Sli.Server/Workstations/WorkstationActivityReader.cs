using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Entities;
using Sli.Server.Reporting.V2;

namespace Sli.Server.Workstations;

internal static partial class WorkstationActivityReader
{
    internal static async Task<WorkstationActivity> ReadAsync(NpgsqlConnection db, ReportQueryContext context,
        JsonObject station, DateTimeOffset boundary, CancellationToken ct, bool aggregateLaunches = false, bool logonsOnly = false)
    {
        var activities = await ReadPageAsync(db, context, [station], boundary, ct, aggregateLaunches, logonsOnly: logonsOnly);
        return activities.GetValueOrDefault(station.Text("station_id")!) ?? WorkstationActivity.Rank([],
            Ws.Time(context.Params["period"].Text("from_utc")), Ws.Time(context.Params["period"].Text("to_utc")), "");
    }

    internal static async Task<Dictionary<string, WorkstationActivity>> ReadPageAsync(NpgsqlConnection db, ReportQueryContext context,
        List<JsonObject> stations, DateTimeOffset boundary, CancellationToken ct, bool aggregateLaunches = true, bool highOnly = false, bool logonsOnly = false)
    {
        var from = Ws.Time(context.Params["period"].Text("from_utc"));
        var to = Ws.Time(context.Params["period"].Text("to_utc"));
        var scope = stations.SelectMany(station => new[] { "Security", "System" }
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
        string ScopeColumns(string alias) => singleStation ? $$"""
            @p0->>'station_key' as station_key,
            (@p0->'channels'->>({{alias}}.method->>'$channel'))::boolean as identities,
            """ : "s.station_key,s.identities,";
        string BoundScope(string alias) => singleStation ? $$"""
            where {{alias}}.domain_id=(@p0->>'domain_id')::bigint
                and {{alias}}.method->>'$server_id'=@p0->>'server_id'
                and {{alias}}.method#>>'{$origin,source_instance_id}'=@p0->>'source_id'
                and {{alias}}.method->>'$channel'=any(array(select jsonb_object_keys(@p0->'channels')))
                and {{alias}}.method#>>'{$origin,plugin_id}'='sli.workstations' and
            """ : $$"""
            cross join lateral jsonb_to_recordset(@p0 -> (
                {{alias}}.domain_id::text||':'||({{alias}}.method->>'$server_id')||':'||
                ({{alias}}.method#>>'{$origin,source_instance_id}')||':'||({{alias}}.method->>'$channel')
            )) as s(station_key text,identities boolean)
            where {{alias}}.method#>>'{$origin,plugin_id}'='sli.workstations' and
            """;
        const string period = "h.time_created_utc>=@p1 and h.time_created_utc<@p2";
        bool groupLaunches = aggregateLaunches && !highOnly && !logonsOnly;
        string kinds = logonsOnly ? "4624,4625" : groupLaunches ? "1102,4624,4625,4719,4720,4732,6416,7045"
            : "1102,4624,4625,4688,4719,4720,4732,6416,7045";
        string periodSelection = $"{period} and h.event_kind in ({kinds})";
        string dailyKinds = logonsOnly ? "4624,4625" : "1102,4624,4625,4719,4720";
        const string historySelection = """
            h.time_created_utc<@p1 and h.time_created_utc<@p2 and h.event_kind in (4688,6416)
                and h.method->>'$channel'='Security' and h.method->>'$provider'='Microsoft-Windows-Security-Auditing'
            """;
        string Source(string selection, bool daily, bool history = false) => EntityShortSql.Source("@p3", daily)
            // The archive copies the hot row with its full storage key. The window
            // check also avoids per-event probes when only archived rows remain.
            .Replace("(h.time_created_utc<@p3 or not exists(select 1 from event_hot hot where hot.event_id=h.event_id and hot.time_created_utc>=@p3))",
                """
                case when h.time_created_utc>=@p3
                    and exists(select 1 from event_hot hot where hot.time_created_utc>=@p3 and hot.time_created_utc<@p2)
                    then not exists(select 1 from event_hot hot where hot.event_id=h.event_id
                        and hot.time_created_utc=h.time_created_utc and hot.time_created_utc>=@p3 and hot.time_created_utc<@p2)
                    else true end
                """,
                StringComparison.Ordinal)
            .Replace("hot.time_created_utc<@p2", history ? "hot.time_created_utc<least(@p1,@p2)"
                : "hot.time_created_utc<@p2 and hot.time_created_utc>=@p1", StringComparison.Ordinal)
            .Replace("select h.event_id as id", $"select {ScopeColumns("h")}h.event_id as id", StringComparison.Ordinal)
            .Replace("select null::bigint,d.day", $"select {ScopeColumns("d")}null::bigint,d.day", StringComparison.Ordinal)
            .Replace("from event_hot h where ", $"from event_hot h {BoundScope("h")} {selection} and ", StringComparison.Ordinal)
            .Replace("from event_cold_facts h where ", $"from event_cold_facts h {BoundScope("h")} {selection} and ", StringComparison.Ordinal)
            .Replace("from event_cold_daily d where ", $$"""
                from event_cold_daily d {{BoundScope("d")}}
                d.first_seen_utc>=@p1 and d.last_seen_utc<@p2
                    and d.day>=(@p1 at time zone 'UTC')::date and d.day<=(@p2 at time zone 'UTC')::date
                    and d.event_kind in ({{dailyKinds}}) and
                """ + " ", StringComparison.Ordinal);
        JsonObject DetailScope() => singleStation
            ? new JsonObject
            {
                ["station_key"] = scope[0].station_key, ["domain_id"] = scope[0].domain_id,
                ["server_id"] = scope[0].server_id, ["source_id"] = scope[0].source_id,
                ["channels"] = new JsonObject(scope.Select(row =>
                    new KeyValuePair<string, JsonNode?>(row.channel, JsonValue.Create(row.identities))))
            }
            : new JsonObject(scope.GroupBy(row => FormattableString.Invariant(
                    $"{row.domain_id}:{row.server_id}:{row.source_id}:{row.channel}"), StringComparer.Ordinal)
                .Select(group => new KeyValuePair<string, JsonNode?>(group.Key,
                    System.Text.Json.JsonSerializer.SerializeToNode(group.Select(row => new { row.station_key, row.identities })))));
        var scopeJson = highOnly ? System.Text.Json.JsonSerializer.SerializeToNode(scope) : DetailScope();
        object?[] args = [scopeJson, from, to, boundary];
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

        string sourceSql = highOnly ? FleetSource(from < boundary) : Source(periodSelection, daily: from < boundary);
        if (!highOnly && !logonsOnly)
            sourceSql += "\nunion all\n" + Source(groupLaunches ? historySelection + " and h.event_kind=6416" : historySelection,
                daily: false, history: true);
        string programKey = WorkstationActivity.ProgramKeySql("btrim(fields->>'NewProcessName')");
        string currentProgramKey = WorkstationActivity.ProgramKeySql("path");
        // The activity view needs the first and last launch and the total for
        // each executable and principal. Only the legacy combined view uses
        // the individual event IDs for journal severity.
        // Project the launch keys before sorting to keep the raw event JSON out of the sort.
        const string process = """
            h.event_kind=4688 and h.method->>'$channel'='Security'
                and h.method->>'$provider'='Microsoft-Windows-Security-Auditing'
            """;
        string activitySource = groupLaunches ? $$"""
            select * from source
            union all
            select station_key,identities,min(id),4688,'Security','Microsoft-Windows-Security-Auditing',
                min(first_seen_utc),max(first_seen_utc),count(*),''::text,
                actor,null::text,null::text,jsonb_build_object('$principals',principals),'{}'::jsonb,
                jsonb_build_object('NewProcessName',path,'ProcessSignatureStatus',signature_status,'ProcessDriveType',drive_type,
                    'TargetUserName',target_name,'TargetDomainName',target_domain,'TargetUserSid',target_sid,
                    'SubjectUserName',subject_name,'SubjectDomainName',subject_domain,'SubjectUserSid',subject_sid)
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
                from ({{Source(period + " and " + process, daily: false)}}) launches_in_period
                offset 0
            ) launches
            group by path,station_key,identities,actor,principals,signature_status,drive_type,
                target_name,target_domain,target_sid,subject_name,subject_domain,subject_sid
            """ : "select * from source";

        const string validPath = "nullif(nullif(btrim(h.fields->>'NewProcessName'),'-'),'') is not null";
        string FirstLaunch(string match)
        {
            // LIMIT goes inside each storage branch so its ordered index
            // scan can stop on the first matching launch. A copied row has
            // the same timestamp in both stores and history adds no counts.
            string Seek(string table, string retention) => $$"""
                (select {{ScopeColumns("h")}}h.event_id as id,4688 as event_id,'Security'::text as channel,
                        'Microsoft-Windows-Security-Auditing'::text as provider_name,h.time_created_utc as first_seen_utc,
                        h.time_created_utc as last_seen_utc,1::bigint as event_count,''::text as summary_key,
                        h.actor,h.target,h.source,h.method,h.outcome,h.fields
                 from {{table}} h {{BoundScope("h")}} {{process}} and h.time_created_utc<@p1 {{retention}} and {{match}}
                 order by h.time_created_utc limit 1)
                """;
            return $$"""
                {{Seek("event_hot", "and h.time_created_utc>=@p3")}}
                union all {{Seek("event_cold_facts", "")}}
                order by first_seen_utc,id limit 1
                """;
        }
        string programHistory = groupLaunches ? $$"""
            , first_launch as materialized (
                {{FirstLaunch(validPath)}}
            ), wanted as (
                select distinct public.workstation_program_bucket492(fields->>'NewProcessName') as bucket,
                    lower({{programKey}}) as program_key
                from activity_source where event_id=4688 and nullif(nullif(btrim(fields->>'NewProcessName'),'-'),'') is not null
                    and exists (select 1 from first_launch)
            ), launch_history as (
                select * from first_launch
                union all
                select previous.* from wanted cross join lateral (
                    {{FirstLaunch(Bucket + "=wanted.bucket and lower(" +
                        WorkstationActivity.ProgramKeySql("btrim(h.fields->>'NewProcessName')") + ")=wanted.program_key")}}
                ) previous
            )
            """ : "";

        static string Present(string value) => $"nullif(nullif(nullif(btrim({value}),''),'-'),'—')";
        static string Principal(string field) =>
            $"coalesce({Present($"event.method#>>'{{$principals,{field}}}'")},{Present($"event.fields->>'{field}'")}," +
            $"{Present($"event.method->>'{field}'")})";
        // First-launch lookup includes history before the report period.
        string fleetScope = highOnly ? ScopeRows + "," + FleetColdDays("@p3") + "," : "";
        string sql = $$"""
            with {{fleetScope}} source as not materialized (
                select {{ActivityColumns}}
                from ({{sourceSql}}) scoped
            ),
            activity_source as ({{activitySource}}){{programHistory}},
            observations as materialized (
                select event.station_key,event.id,nullif(summary_key,'') as summary_key,event_id,event.channel,provider_name,first_seen_utc,last_seen_utc,event_count,
                       case event_id when 4688 then nullif(btrim(fields->>'NewProcessName'),'-')
                                     when 7045 then nullif(btrim(coalesce(fields->>'ImagePath',fields->>'ServiceFileName')),'-') end as path,
                       case when event_id=4688 and first_seen_utc<@p1 then lower({{programKey}}) end as program_key,
                       fields->>'ProcessSignatureStatus' as signature_status, fields->>'ProcessDriveType' as drive_type,
                       case event_id when 6416 then fields->>'DeviceDescription'
                                     when 7045 then coalesce(fields->>'ServiceName',target)
                                     when 4732 then case when event.identities then coalesce(fields->>'MemberName',fields->>'MemberSid') end end as name,
                       case when event.identities then coalesce(
                           case when p.account_name is not null and p.account_domain is not null
                                     and strpos(p.account_name,chr(92))=0 and strpos(p.account_name,'@')=0
                                then left(p.account_domain||chr(92)||p.account_name,256) else p.account_name end,
                           p.account_sid) end as account,
                       case when event.identities then p.account_sid end as account_sid,
                       case when event.identities and event_id=4688 and subject_name is not null then
                           case when subject_domain is not null and strpos(subject_name,chr(92))=0 and strpos(subject_name,'@')=0
                                then left(subject_domain||chr(92)||subject_name,256) else subject_name end
                       end as process_user,
                       case when event.identities and event_id in (4624,4625) then
                          coalesce({{Principal("IpAddress")}},{{Principal("ClientAddress")}},{{Principal("SourceNetworkAddress")}},
                                   {{Principal("WorkstationName")}},{{Principal("Workstation")}},nullif(nullif(event.source,'-'),''))
                       end as failure_source,
                       coalesce(outcome->>'LogonType',method->>'LogonType',fields->>'LogonType') as logon_type,
                       fields->>'DeviceId' as device_id,coalesce(fields->>'ClassName',fields->>'ClassId') as device_class,
                       coalesce(method#>>'{$principals,TargetSid}',method#>>'{$principals,TargetUserSid}') as group_sid,
                       method#>>'{$principals,TargetDomainName}' as target_domain
                from (select * from activity_source{{(groupLaunches ? " union all select * from launch_history" : "")}}) event
                cross join lateral (
                    select {{Principal("TargetUserName")}} as target_name, {{Principal("SubjectUserName")}} as subject_name,
                        {{Principal("SubjectDomainName")}} as subject_domain,
                        {{Principal("TargetDomainName")}} as account_target_domain,
                        nullif({{Principal("TargetUserSid")}},'S-1-0-0') as target_sid,
                        nullif({{Principal("SubjectUserSid")}},'S-1-0-0') as subject_sid,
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
            )
            {{(highOnly ? """
            select * from observations
            """ + "\n" + FleetPresence(from < boundary) : $$"""
            , first_process as (
                select distinct on (station_key) * from observations where first_seen_utc<@p1 and event_id=4688 and path is not null and path<>''
                    and channel='Security' and provider_name='Microsoft-Windows-Security-Auditing'
                order by station_key,first_seen_utc,id
            ),
            first_program_starts as (
                select distinct on (station_key,program_key) * from observations
                where first_seen_utc<@p1 and event_id=4688 and channel='Security'
                    and provider_name='Microsoft-Windows-Security-Auditing'
                    and (station_key,program_key) in (select station_key,lower({{currentProgramKey}}) from observations
                        where first_seen_utc>=@p1 and event_id=4688)
                order by station_key,program_key,first_seen_utc,id
            ),
            previous_devices as (
                select distinct on (station_key,lower(device_id)) * from observations
                where first_seen_utc<@p1 and event_id=6416 and device_id is not null
                    and channel='Security' and provider_name='Microsoft-Windows-Security-Auditing'
                order by station_key,lower(device_id),first_seen_utc,id
            )
            select * from observations where first_seen_utc>=@p1
            union all select * from first_process
            union all select * from first_program_starts
            union all select * from previous_devices
            """)}}
            """;

        var histories = new Dictionary<string, List<StationObservation>>(StringComparer.Ordinal);
        // The planner underestimates the filtered launch stream. Prefer hashing
        // its groups instead of sorting the stream on disk in the detail transaction.
        if (groupLaunches)
            await Ws.Exec(db, "set local enable_sort=off", ct);
        await using var command = Ws.Command(db, sql, args);
        await using (var reader = await command.ExecuteReaderAsync(ct))
            while (await reader.ReadAsync(ct))
            {
                string key = reader.GetString(0);
                if (!histories.TryGetValue(key, out var history)) histories[key] = history = [];
                history.Add(Observation(reader));
            }
        var readable = highOnly ? histories.Keys.ToHashSet(StringComparer.Ordinal) : scope.Select(row => row.station_key).ToHashSet(StringComparer.Ordinal);
        return stations.Where(station => readable.Contains(station.Text("station_id")!))
            .ToDictionary(station => station.Text("station_id")!, station => WorkstationActivity.Rank(
                histories.GetValueOrDefault(station.Text("station_id")!) ?? [], from, to,
                station.Text("host_name") ?? station.Text("display_name") ?? ""));
    }

    private static StationObservation Observation(NpgsqlDataReader row) =>
        new(row.IsDBNull(1) ? null : row.GetInt64(1), Clean(row, 2), row.GetInt32(3),
            Clean(row, 4) ?? "", Clean(row, 5) ?? "", row.GetFieldValue<DateTimeOffset>(6), row.GetFieldValue<DateTimeOffset>(7), row.GetInt64(8))
        {
            Path = Clean(row, 9), Name = Clean(row, 13), Account = Clean(row, 14),
            AccountSid = Clean(row, 15), ProcessUser = Clean(row, 16), Source = Clean(row, 17),
            Signed = Clean(row, 11) switch { "signed" => true, "unsigned" => false, _ => null },
            DriveType = Clean(row, 12),
            LogonType = Clean(row, 18), DeviceId = Clean(row, 19), DeviceClass = Clean(row, 20),
            GroupSid = Clean(row, 21), TargetDomain = Clean(row, 22),
        };

    private static string? Clean(JsonObject row, string field) =>
        row.Text(field)?.Trim() is { Length: > 0 } text && text is not ("-" or "—" or "S-1-0-0") ? text : null;

    private static string? Clean(NpgsqlDataReader row, int field) =>
        !row.IsDBNull(field) && row.GetString(field).Trim() is { Length: > 0 } text && text is not ("-" or "—" or "S-1-0-0")
            ? field == 9 ? text : text[..Math.Min(text.Length, 512)] : null;
}
