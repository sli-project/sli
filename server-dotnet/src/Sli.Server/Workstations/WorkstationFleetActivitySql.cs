using Sli.Server.Entities;

namespace Sli.Server.Workstations;

internal static partial class WorkstationActivityReader
{
    private const string ScopeRows = """
        scopes as (
            select * from jsonb_to_recordset(@p0) as scope(station_key text,domain_id bigint,server_id text,source_id text,channel text,identities boolean)
        )
        """;
    private const string Bucket = "public.workstation_program_bucket492(h.fields->>'NewProcessName')";
    private const string Process = """
        h.event_kind=4688 and s.channel='Security'
        and h.method->>'$provider'='Microsoft-Windows-Security-Auditing'
        """;

    private static string FleetPartitionSource(string facts, string? daily = null)
    {
        static string Match(string alias) => $$"""
            {{alias}}.domain_id=s.domain_id and {{alias}}.method#>>'{$origin,source_instance_id}'=s.source_id
            and {{alias}}.method->>'$server_id'=s.server_id and {{alias}}.method->>'$channel'=s.channel
            and {{alias}}.method#>>'{$origin,plugin_id}'='sli.workstations'
            """;
        return EntityShortSql.Source("@p3", daily: daily is not null)
            .Replace("from event_hot h where ", "from event_hot h where " + Match("h") + " and " + facts + " and ", StringComparison.Ordinal)
            .Replace("from event_cold_facts h where ", "from event_cold_facts h where " + Match("h") + " and " + facts + " and ", StringComparison.Ordinal)
            .Replace("from event_cold_daily d where ", "from event_cold_daily d where " + Match("d") + " and " + daily + " and ", StringComparison.Ordinal);
    }

    private static readonly string FleetCandidates = $$"""
        with {{ScopeRows}}
        select s.station_key,candidate.bucket,candidate.fields->>'NewProcessName' as path,candidate.fields->>'ProcessDriveType' as drive_type
        from scopes s cross join lateral (
            select distinct public.workstation_program_bucket492(fields->>'NewProcessName') as bucket,
                jsonb_build_object('NewProcessName',fields->>'NewProcessName','ProcessDriveType',fields->>'ProcessDriveType') as fields
            from ({{FleetPartitionSource(Process + " and h.fields->>'ProcessSignatureStatus'='unsigned'" +
                " and h.time_created_utc>=@p1 and h.time_created_utc<@p2")}}) event
        ) candidate
        """;

    private static string FleetSource(bool includeDaily) => $$"""
        select s.station_key,s.identities,event.* from scopes s
        cross join lateral (
            select * from ({{FleetPartitionSource("h.event_kind in (1102,4719,4732,7045) and h.time_created_utc>=@p1 and h.time_created_utc<@p2", includeDaily ? """
                d.event_kind in (1102,4719) and d.first_seen_utc>=@p1 and d.last_seen_utc<@p2
                and d.day>=(@p1 at time zone 'UTC')::date and d.day<=(@p2 at time zone 'UTC')::date
                """ : null)}}) recent offset 0
        ) event
        union all
        select s.station_key,s.identities,event.* from scopes s join jsonb_to_recordset(@p4) as wanted(station_key text,bucket text) using (station_key)
        cross join lateral (
            select * from ({{FleetPartitionSource(Process + " and " + Bucket + "=wanted.bucket and h.time_created_utc<@p2")}}) history offset 0
        ) event
        union all
        select s.station_key,s.identities,first.* from scopes s cross join lateral (
            select * from ({{FleetPartitionSource(Process + " and h.time_created_utc<@p1" +
                " and nullif(btrim(h.fields->>'NewProcessName'),'-')<>''")}}) history
            order by first_seen_utc,id limit 1
        ) first
        where exists (select 1 from jsonb_to_recordset(@p4) as wanted(station_key text,bucket text)
                      where wanted.station_key=s.station_key)
        """;

    // Check for observations without loading the events that cannot affect severity.
    private static string FleetPresence(bool includeDaily) => $$"""
        union all
        select s.station_key,null,null,0,null,null,@p1,@p1,1::bigint,
               null,null,null,null,null,null,null,null,null,null,null,null,null,null
        from scopes s
        where not exists (
            select 1 from observations event where event.station_key=s.station_key and event.first_seen_utc>=@p1
        ) and exists (
            select 1 from ({{FleetPartitionSource("h.event_kind in (4624,4625,4688,4720,6416) and h.time_created_utc>=@p1 and h.time_created_utc<@p2", includeDaily ? """
                d.event_kind in (4624,4625,4720) and d.first_seen_utc>=@p1 and d.last_seen_utc<@p2
                and d.day>=(@p1 at time zone 'UTC')::date and d.day<=(@p2 at time zone 'UTC')::date
                """ : null)}}) presence
        )
        """;
}
