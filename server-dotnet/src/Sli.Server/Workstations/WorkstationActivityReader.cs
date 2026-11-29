using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Entities;
using Sli.Server.Reporting.V2;

namespace Sli.Server.Workstations;

internal static partial class WorkstationActivityReader
{
    internal static async Task<WorkstationActivity> ReadAsync(NpgsqlConnection db, ReportQueryContext context,
        JsonObject station, DateTimeOffset boundary, CancellationToken ct)
    {
        var activities = await ReadPageAsync(db, context, [station], boundary, ct);
        return activities.GetValueOrDefault(station.Text("station_id")!) ?? WorkstationActivity.Rank([],
            Ws.Time(context.Params["period"].Text("from_utc")), Ws.Time(context.Params["period"].Text("to_utc")), "");
    }

    internal static async Task<Dictionary<string, WorkstationActivity>> ReadPageAsync(NpgsqlConnection db, ReportQueryContext context,
        List<JsonObject> stations, DateTimeOffset boundary, CancellationToken ct, bool highOnly = false)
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

        string ScopeMatch(string alias) => $$"""
            {{alias}}.domain_id=s.domain_id and {{alias}}.method->>'$server_id'=s.server_id
            and {{alias}}.method#>>'{$origin,source_instance_id}'=s.source_id
            and {{alias}}.method#>>'{$origin,plugin_id}'='sli.workstations' and {{alias}}.method->>'$channel'=s.channel
            """;
        string SourceScope(string alias) => $"exists (select 1 from scopes s where {ScopeMatch(alias)})";
        string Selection = $"""
            h.time_created_utc<@p2 and
            (h.event_kind in (4688,6416) or h.time_created_utc>=@p1 and h.event_kind in (1102,4624,4625,4719,4720,4732,7045)) and
            {SourceScope("h")}
            """;
        string source = highOnly ? FleetSource(from < boundary) : EntityShortSql.Source("@p3", daily: from < boundary)
            .Replace("from event_hot h where ", "from event_hot h where " + Selection + " and ", StringComparison.Ordinal)
            .Replace("from event_cold_facts h where ", "from event_cold_facts h where " + Selection + " and ", StringComparison.Ordinal)
            .Replace("from event_cold_daily d where ", $$"""
                from event_cold_daily d where d.first_seen_utc>=@p1 and d.last_seen_utc<@p2
                    and d.day>=(@p1 at time zone 'UTC')::date and d.day<=(@p2 at time zone 'UTC')::date
                    and d.event_kind in (1102,4624,4625,4719,4720) and
                """ + " " + SourceScope("d") + " and ", StringComparison.Ordinal);
        string programKey = WorkstationActivity.ProgramKeySql("btrim(fields->>'NewProcessName')");

        static string Principal(string field) =>
            $"nullif(nullif(nullif(btrim(coalesce(event.method#>>'{{$principals,{field}}}',event.fields->>'{field}')),''),'-'),'—')";
        var scopeJson = System.Text.Json.JsonSerializer.SerializeToNode(scope);
        object?[] args = [scopeJson, from, to, boundary, WorkstationActivity.ProgramHistory];
        if (highOnly)
        {
            // Older and signed launches still determine when a candidate program was first seen.
            var recent = to - from > WorkstationActivity.HighProgramAge ? to - WorkstationActivity.HighProgramAge : from;
            var candidates = await Ws.Rows(db, FleetCandidates, ct, scopeJson, recent, to, boundary);
            var buckets = candidates.Where(row => Clean(row, "path") is { } path
                    && WorkstationActivity.IsSuspiciousProgramLocation(path, Clean(row, "drive_type")))
                .Select(row => (Station: row.Text("station_key")!, Bucket: row.Text("bucket")!)).Distinct();
            args = [..args, new JsonArray(buckets.Select(row => (JsonNode)new JsonObject
                { ["station_key"] = row.Station, ["bucket"] = row.Bucket }).ToArray())];
        }
        var rows = await Ws.Rows(db, $$"""
            with {{ScopeRows}}, source as ({{source}}),
            observations as materialized (
                select s.station_key,event.id,nullif(summary_key,'') as summary_key,event_id,event.channel,provider_name,first_seen_utc,last_seen_utc,event_count,
                       case event_id when 4688 then nullif(btrim(fields->>'NewProcessName'),'-')
                                     when 7045 then nullif(btrim(coalesce(fields->>'ImagePath',fields->>'ServiceFileName')),'-') end as path,
                       case when event_id=4688 then lower({{programKey}}) end as program_key,
                       fields->>'ProcessSignatureStatus' as signature_status, fields->>'ProcessDriveType' as drive_type,
                       case event_id when 6416 then fields->>'DeviceDescription'
                                     when 7045 then coalesce(fields->>'ServiceName',target)
                                     when 4732 then case when s.identities then coalesce(fields->>'MemberName',fields->>'MemberSid') end end as name,
                       case when s.identities then coalesce(
                           case when p.account_name is not null and p.account_domain is not null
                                     and strpos(p.account_name,chr(92))=0 and strpos(p.account_name,'@')=0
                                then left(p.account_domain||chr(92)||p.account_name,256) else p.account_name end,
                           p.account_sid) end as account,
                       case when s.identities then p.account_sid end as account_sid,
                       case when s.identities and event_id=4688 and subject_name is not null then
                           case when subject_domain is not null and strpos(subject_name,chr(92))=0 and strpos(subject_name,'@')=0
                                then left(subject_domain||chr(92)||subject_name,256) else subject_name end
                       end as process_user,
                       case when s.identities and event_id=4625 then
                          coalesce({{Principal("IpAddress")}},{{Principal("ClientAddress")}},{{Principal("SourceNetworkAddress")}},
                                   {{Principal("WorkstationName")}},{{Principal("Workstation")}},nullif(nullif(event.source,'-'),''))
                       end as failure_source,
                       coalesce(outcome->>'LogonType',method->>'LogonType',fields->>'LogonType') as logon_type,
                       fields->>'DeviceId' as device_id,coalesce(fields->>'ClassName',fields->>'ClassId') as device_class,
                       coalesce(method#>>'{$principals,TargetSid}',method#>>'{$principals,TargetUserSid}') as group_sid,
                       method#>>'{$principals,TargetDomainName}' as target_domain
                from source event join scopes s on {{ScopeMatch("event")}}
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
            {{(highOnly ? FleetPresence : "")}}
            """, ct, args);

        var histories = rows.ToLookup(row => row.Text("station_key"));
        var readable = scope.Select(row => row.station_key).ToHashSet(StringComparer.Ordinal);
        return stations.Where(station => readable.Contains(station.Text("station_id")!))
            .ToDictionary(station => station.Text("station_id")!, station => WorkstationActivity.Rank(
                histories[station.Text("station_id")].Select(Observation), from, to,
                station.Text("host_name") ?? station.Text("display_name") ?? ""));
    }

    private static StationObservation Observation(JsonObject row) =>
        new(row["id"]?.GetValue<long>(),
            row.Text("summary_key"), (int)row.Number("event_id"), row.Text("channel") ?? "", row.Text("provider_name") ?? "",
            Ws.Time(row.Text("first_seen_utc")), Ws.Time(row.Text("last_seen_utc")), row.Number("event_count"))
        {
            Path = Clean(row, "path"), Name = Clean(row, "name"), Account = Clean(row, "account"),
            AccountSid = Clean(row, "account_sid"), ProcessUser = Clean(row, "process_user"), Source = Clean(row, "failure_source"),
            Signed = row.Text("signature_status") switch { "signed" => true, "unsigned" => false, _ => null },
            DriveType = Clean(row, "drive_type"),
            LogonType = Clean(row, "logon_type"), DeviceId = Clean(row, "device_id"), DeviceClass = Clean(row, "device_class"),
            GroupSid = Clean(row, "group_sid"), TargetDomain = Clean(row, "target_domain"),
        };

    private static string? Clean(JsonObject row, string field) =>
        row.Text(field)?.Trim() is { Length: > 0 } text && text is not ("-" or "—" or "S-1-0-0") ? text : null;
}
