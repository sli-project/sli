using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Entities;
using Sli.Server.Reporting.V2;

namespace Sli.Server.Workstations;

internal static class WorkstationActivityReader
{
    internal static async Task<WorkstationActivity> ReadAsync(NpgsqlConnection db, ReportQueryContext context,
        JsonObject station, DateTimeOffset boundary, CancellationToken ct, bool aggregateLaunches = false)
    {
        var activities = await ReadPageAsync(db, context, [station], boundary, ct, aggregateLaunches);
        return activities.GetValueOrDefault(station.Text("station_id")!) ?? WorkstationActivity.Rank([],
            Ws.Time(context.Params["period"].Text("from_utc")), Ws.Time(context.Params["period"].Text("to_utc")), "");
    }

    internal static async Task<Dictionary<string, WorkstationActivity>> ReadPageAsync(NpgsqlConnection db, ReportQueryContext context,
        List<JsonObject> stations, DateTimeOffset boundary, CancellationToken ct, bool aggregateLaunches = true, bool highOnly = false)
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

        // Look up each row's exact admitted source instead of joining every
        // candidate event against a fleet-wide recordset with unknown statistics.
        string BoundScope(string alias) => $$"""
            cross join lateral jsonb_to_recordset(@p0 -> (
                {{alias}}.domain_id::text||':'||({{alias}}.method->>'$server_id')||':'||
                ({{alias}}.method#>>'{$origin,source_instance_id}')||':'||({{alias}}.method->>'$channel')
            )) as s(station_key text,identities boolean)
            where {{alias}}.method#>>'{$origin,plugin_id}'='sli.workstations' and
            """;
        const string timedSelection = """
            h.time_created_utc<@p2 and
            (h.event_kind in (4688,6416) or h.time_created_utc>=@p1 and h.event_kind in (1102,4624,4625,4719,4720,4732,7045))
            """;
        string source = EntityShortSql.Source("@p3", daily: from < boundary)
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
            .Replace("select h.event_id as id", "select s.station_key,s.identities,h.event_id as id", StringComparison.Ordinal)
            .Replace("select null::bigint,d.day", "select s.station_key,s.identities,null::bigint,d.day", StringComparison.Ordinal)
            .Replace("from event_hot h where ", $"from event_hot h {BoundScope("h")} {timedSelection} and ", StringComparison.Ordinal)
            .Replace("from event_cold_facts h where ", $"from event_cold_facts h {BoundScope("h")} {timedSelection} and ", StringComparison.Ordinal)
            .Replace("from event_cold_daily d where ", $$"""
                from event_cold_daily d {{BoundScope("d")}}
                d.first_seen_utc>=@p1 and d.last_seen_utc<@p2
                    and d.day>=(@p1 at time zone 'UTC')::date and d.day<=(@p2 at time zone 'UTC')::date
                    and d.event_kind in (1102,4624,4625,4719,4720) and
                """ + " ", StringComparison.Ordinal);
        JsonObject ScopeMap() => new(scope.GroupBy(row => FormattableString.Invariant(
                $"{row.domain_id}:{row.server_id}:{row.source_id}:{row.channel}"), StringComparer.Ordinal)
            .Select(group => new KeyValuePair<string, JsonNode?>(group.Key,
                System.Text.Json.JsonSerializer.SerializeToNode(group.Select(row => new { row.station_key, row.identities })))));
        var presentStations = new HashSet<string>(StringComparer.Ordinal);
        if (highOnly)
        {
            // Only unsigned launches from the last 24 hours and the high
            // security changes can contribute to the fleet rank.
            var possibleHigh = await Ws.Rows(db, $$"""
                select station_key, coalesce(bool_or(event_id in (1102,4719,4732,7045) or
                    event_id=4688 and first_seen_utc>@p2-interval '24 hours' and fields->>'ProcessSignatureStatus'='unsigned'),false) as candidate
                from ({{source.Replace(timedSelection, "h.time_created_utc>=@p1 and " + timedSelection, StringComparison.Ordinal)}}) event
                where first_seen_utc>=@p1
                group by station_key
                """, ct, ScopeMap(), from, to, boundary);
            presentStations.UnionWith(possibleHigh.Select(row => row.Text("station_key")!));
            var candidates = possibleHigh.Where(row => row["candidate"]!.GetValue<bool>()).Select(row => row.Text("station_key")).ToHashSet();
            scope = scope.Where(row => candidates.Contains(row.station_key)).ToArray();
            if (scope.Length == 0)
                return presentStations.ToDictionary(id => id, _ => WorkstationActivity.Rank([], from, to, ""));
        }
        string programKey = WorkstationActivity.ProgramKeySql("btrim(fields->>'NewProcessName')");
        // Only the feed needs a rank bound to every individual event ID.
        // A UTC day is shorter than the seven-day program reappearance window.
        const string process = """
            event_id=4688 and channel='Security' and provider_name='Microsoft-Windows-Security-Auditing' and first_seen_utc>=@p1
            """;
        string activitySource = aggregateLaunches ? $$"""
            select * from source where ({{process}}) is not true
            union all
            select station_key,identities,min(id),4688,'Security','Microsoft-Windows-Security-Auditing',
                min(first_seen_utc),max(last_seen_utc),sum(event_count)::bigint,''::text,
                actor,null::text,null::text,jsonb_build_object('$principals',principals),'{}'::jsonb,
                jsonb_build_object('NewProcessName',path,'ProcessSignatureStatus',signature_status,'ProcessDriveType',drive_type,
                    'TargetUserName',target_name,'TargetDomainName',target_domain,'TargetUserSid',target_sid,
                    'SubjectUserName',subject_name,'SubjectDomainName',subject_domain,'SubjectUserSid',subject_sid)
            from (
                select station_key,identities,id,first_seen_utc,last_seen_utc,event_count,
                    date_trunc('day',first_seen_utc,'UTC') as utc_day,
                    case when identities then actor end as actor,
                    case when identities then method->'$principals' end as principals,
                    fields->>'NewProcessName' as path,fields->>'ProcessSignatureStatus' as signature_status,fields->>'ProcessDriveType' as drive_type,
                    case when identities then fields->>'TargetUserName' end as target_name,
                    case when identities then fields->>'TargetDomainName' end as target_domain,
                    case when identities then fields->>'TargetUserSid' end as target_sid,
                    case when identities then fields->>'SubjectUserName' end as subject_name,
                    case when identities then fields->>'SubjectDomainName' end as subject_domain,
                    case when identities then fields->>'SubjectUserSid' end as subject_sid
                from source where {{process}}
            ) launches
            group by station_key,identities,utc_day,actor,principals,path,signature_status,drive_type,
                target_name,target_domain,target_sid,subject_name,subject_domain,subject_sid
            """ : "select * from source";

        static string Principal(string field) =>
            $"coalesce(nullif(nullif(nullif(btrim(event.method#>>'{{$principals,{field}}}'),''),'-'),'—')," +
            $"nullif(nullif(nullif(btrim(event.fields->>'{field}'),''),'-'),'—'))";
        string sql = $$"""
            with source as materialized (
                select station_key,identities,id,event_id,channel,provider_name,first_seen_utc,last_seen_utc,event_count,summary_key,
                    actor,target,source,method,outcome,fields
                from ({{source}}) scoped
            ),
            activity_source as ({{activitySource}}),
            observations as materialized (
                select event.station_key,event.id,nullif(summary_key,'') as summary_key,event_id,event.channel,provider_name,first_seen_utc,last_seen_utc,event_count,
                       case event_id when 4688 then nullif(btrim(fields->>'NewProcessName'),'-')
                                     when 7045 then nullif(btrim(coalesce(fields->>'ImagePath',fields->>'ServiceFileName')),'-') end as path,
                       case when event_id=4688 then lower({{programKey}}) end as program_key,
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
                       case when event.identities and event_id=4625 then
                          coalesce({{Principal("IpAddress")}},{{Principal("ClientAddress")}},{{Principal("SourceNetworkAddress")}},
                                   {{Principal("WorkstationName")}},{{Principal("Workstation")}},nullif(nullif(event.source,'-'),''))
                       end as failure_source,
                       coalesce(outcome->>'LogonType',method->>'LogonType',fields->>'LogonType') as logon_type,
                       fields->>'DeviceId' as device_id,coalesce(fields->>'ClassName',fields->>'ClassId') as device_class,
                       coalesce(method#>>'{$principals,TargetSid}',method#>>'{$principals,TargetUserSid}') as group_sid,
                       method#>>'{$principals,TargetDomainName}' as target_domain
                from activity_source event
                cross join lateral (
                    select {{Principal("TargetUserName")}} as target_name, {{Principal("SubjectUserName")}} as subject_name,
                        {{Principal("SubjectDomainName")}} as subject_domain,
                        nullif({{Principal("TargetUserSid")}},'S-1-0-0') as target_sid,
                        nullif({{Principal("SubjectUserSid")}},'S-1-0-0') as subject_sid,
                        nullif(nullif(nullif(btrim(event.actor),''),'-'),'S-1-0-0') as reported_actor,
                        case when strpos(event.target,chr(92))>0 or strpos(event.target,'@')>0
                            then btrim(event.target) end as reported_target
                ) principal
                cross join lateral (
                    select case when event_id=4688 and target_name is null and target_sid is null
                                then coalesce(subject_name,case when reported_actor !~* '^S-1-' then reported_actor end)
                                when event_id in (4624,4625) then coalesce(target_name,reported_target,case when reported_actor !~* '^S-1-' then reported_actor end)
                                else target_name end as account_name,
                           case when event_id=4688 and target_name is null and target_sid is null
                                then subject_domain else {{Principal("TargetDomainName")}} end as account_domain,
                           case when event_id=4688 and target_name is null and target_sid is null
                                then coalesce(subject_sid,case when reported_actor ~* '^S-1-' then reported_actor end)
                                else coalesce(target_sid,case when event_id in (4624,4625) and reported_actor ~* '^S-1-' then reported_actor end)
                           end as account_sid
                ) p
            ),
            first_process as (
                select distinct on (station_key) * from observations where first_seen_utc<@p1 and event_id=4688 and path is not null and path<>''
                    and channel='Security' and provider_name='Microsoft-Windows-Security-Auditing'
                order by station_key,first_seen_utc,id
            ),
            previous_programs as (
                select distinct on (station_key,program_key) * from observations
                where first_seen_utc>=@p1-@p4 and first_seen_utc<@p1 and event_id=4688 and path is not null
                    and channel='Security' and provider_name='Microsoft-Windows-Security-Auditing'
                order by station_key,program_key,first_seen_utc desc,id desc
            ),
            first_program_starts as (
                select distinct on (station_key,program_key) * from observations
                where first_seen_utc<@p1 and event_id=4688 and channel='Security'
                    and provider_name='Microsoft-Windows-Security-Auditing'
                    and (station_key,program_key) in (select station_key,program_key from observations where first_seen_utc>=@p1 and event_id=4688)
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
            union all select * from previous_programs
            union all select * from first_program_starts
            union all select * from previous_devices
            """;

        var histories = new Dictionary<string, List<StationObservation>>(StringComparer.Ordinal);
        await using var command = Ws.Command(db, sql, ScopeMap(),
            from, to, boundary, WorkstationActivity.ProgramHistory);
        await using (var reader = await command.ExecuteReaderAsync(ct))
            while (await reader.ReadAsync(ct))
            {
                string key = reader.GetString(0);
                if (!histories.TryGetValue(key, out var history)) histories[key] = history = [];
                history.Add(Observation(reader));
            }
        var readable = highOnly ? presentStations : scope.Select(row => row.station_key).ToHashSet(StringComparer.Ordinal);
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

    private static string? Clean(NpgsqlDataReader row, int field) =>
        !row.IsDBNull(field) && row.GetString(field).Trim() is { Length: > 0 } text && text is not ("-" or "—" or "S-1-0-0") ? text : null;
}
