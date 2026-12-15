using Sli.Agent.Core;
using Sli.Server.Entities;

namespace Sli.Server.Workstations;

internal static partial class WorkstationActivityReader
{
    // Match each authorized channel to its possible High findings before
    // probing the fleet indexes. Process launches use a separate bucket seek.
    private const string ScopeRows = $$"""
        scopes as (
            select scope.*, kinds.high_ids
            from jsonb_to_recordset(@p0) as scope(station_key text,domain_id bigint,server_id text,source_id text,channel text,identities boolean)
            join (values
                ('Security', array[1102,4719,4732]),
                ('System', array[7045]),
                ('{{WorkstationDefender.Channel}}', array[1117,1118,1119,5001,5010,5012,5013])
            ) as kinds(channel, high_ids) using (channel)
        )
        """;
    private const string Bucket = "public.workstation_program_bucket492(h.fields->>'NewProcessName')";
    private const string ProgramOrder = $"order by {Bucket},h.time_created_utc";
    private const string ProgramPath = "h.fields->>'NewProcessName'";
    private const string Signature = "h.fields->>'ProcessSignatureStatus'";
    private const string ColdCopyFilter = "(h.time_created_utc<@p3 or not exists(select 1 from event_hot hot where hot.event_id=h.event_id and hot.time_created_utc>=@p3))";
    private const string Whitespace = """U&'\0009\000A\000B\000C\000D\0020\0085\00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000'""";
    private const string Process = """
        h.event_kind=4688 and s.channel='Security'
        and h.method->>'$provider'='Microsoft-Windows-Security-Auditing'
        """;

    // At or after the retention boundary, read cold facts only on UTC days with no hot rows.
    // A retired day that receives a late hot event after retention grows is read from hot only.
    // Keep the existence probe correlated so PostgreSQL can seek each day's time range.
    private static string FleetColdDays(string start, string end = "@p2", string name = "cold_days", string filter = "",
        string boundary = "@p3") => $$"""
        {{name}} as materialized (
            select d at time zone 'UTC' as starts_at, (d + interval '1 day') at time zone 'UTC' as ends_at
            from generate_series(date_trunc('day', greatest({{start}}, {{boundary}}) at time zone 'UTC'),
                date_trunc('day', {{end}} at time zone 'UTC'), interval '1 day') as day(d)
            where (d at time zone 'UTC') < {{end}}
            {{filter}}
            and not exists (
                select 1 from event_hot hot
                where hot.time_created_utc >= (d at time zone 'UTC')
                and hot.time_created_utc < ((d + interval '1 day') at time zone 'UTC')
                and hot.time_created_utc >= date_trunc('day', greatest({{start}}, {{boundary}}), 'UTC')
                and hot.time_created_utc < date_trunc('day', {{end}}, 'UTC') + interval '24 hours'
                offset 0
            )
        )
        """;

    private static string FleetTimeBound(string comparison, string time, string? programBucket, bool prune = false)
    {
        string timeBound = $"h.time_created_utc{comparison}{time}";
        if (programBucket is null) return timeBound;
        string programBound = $"({Bucket},h.time_created_utc){comparison}({programBucket},{time})";
        // PostgreSQL needs scalar time bounds to prune partitions on time_created_utc.
        return prune ? timeBound + " and " + programBound : programBound;
    }

    private static string FleetColdFacts(string source, string orderAndLimit = "", string? programBucket = null,
        string days = "cold_days", string older = "true") => $$"""
        (
            ({{source}} and {{FleetTimeBound("<", "@p3", programBucket, prune: true)}} and {{older}}
                {{(programBucket is null ? "" : $"and {Bucket}>={programBucket}")}} {{orderAndLimit}})
            union all
            select cold.* from {{days}} d cross join lateral (
                {{source}} and {{FleetTimeBound(">=", "greatest(d.starts_at,@p3)", programBucket, prune: true)}}
                and h.time_created_utc>=@p3
                and {{FleetTimeBound("<", "d.ends_at", programBucket, prune: true)}}
                {{orderAndLimit}} offset 0
            ) cold
        )
        """;

    private const string ActivityColumns = """
        station_key,identities,id,event_id,channel,provider_name,first_seen_utc,last_seen_utc,event_count,summary_key,
        actor,target,source,method,outcome,fields
        """;

    private static string FleetBinding(string alias) => $$"""
        {{alias}}.domain_id=s.domain_id and {{alias}}.method#>>'{$origin,source_instance_id}'=s.source_id
        and {{alias}}.method->>'$server_id'=s.server_id and {{alias}}.method->>'$channel'=s.channel
        and {{alias}}.method#>>'{$origin,plugin_id}'='sli.workstations'
        """;

    private static string FleetPartitionSource(string facts, string? daily = null)
    {
        string factFilter = FleetBinding("h") + " and " + facts;
        return string.Join("\nunion all\n", EntityShortSql.Sources("@p3", daily: daily is not null).Select(source =>
            source.Contains(ColdCopyFilter, StringComparison.Ordinal)
                ? FleetColdFacts(source.Replace(ColdCopyFilter, factFilter, StringComparison.Ordinal))
                : source.Replace("from event_hot h where ", "from event_hot h where " + factFilter + " and ", StringComparison.Ordinal)
                    .Replace("from event_cold_daily d where ", "from event_cold_daily d where " + FleetBinding("d") + " and " + daily + " and ", StringComparison.Ordinal)));
    }

    private static string FleetProgramKey(string path)
    {
        // Simple uppercase matches OrdinalIgnoreCase, including its exceptions for long s and dotless i.
        string key = WorkstationActivity.ProgramKeySql($"btrim({path},{Whitespace})");
        return $$"""replace(replace(upper(replace(replace({{key}},U&'\0131',chr(1)),U&'\017F',chr(2)) collate pg_catalog.pg_c_utf8),chr(1),U&'\0131'),chr(2),U&'\017F')""";
    }

    private static string FleetProcesses(string table, string columns, string selection, string orderAndLimit = "", string? programBucket = null)
    {
        string source = $$"""
            select {{columns}} from {{table}} h
            where {{FleetBinding("h")}} and {{Process}} and {{selection}}
            """;
        return table == "event_hot"
            ? source + " and " + FleetTimeBound(">=", "@p3", programBucket) + " " + orderAndLimit
            : FleetColdFacts(source, orderAndLimit, programBucket);
    }

    internal static readonly string FleetCandidates = $$"""
        with {{ScopeRows}}, {{FleetColdDays("@p1")}}
        select s.station_key,public.workstation_program_bucket492(candidate.path) as bucket,
            candidate.path,candidate.drive_type,{{FleetProgramKey("candidate.path")}} as program_key
        from scopes s cross join lateral (
            {{FleetProcesses("event_hot", ProgramPath + " as path,h.fields->>'ProcessDriveType' as drive_type",
                Signature + "='unsigned' and h.time_created_utc>=@p1 and h.time_created_utc<@p2")}}
            union
            {{FleetProcesses("event_cold_facts", ProgramPath + ",h.fields->>'ProcessDriveType'",
                Signature + "='unsigned' and h.time_created_utc>=@p1 and h.time_created_utc<@p2")}}
        ) candidate
        """;

    private static string FleetProgramSelection(string alias) =>
        $"{FleetProgramKey(ProgramPath)}={alias}.program_key";

    // The range bounds already confine the scan to one bucket. Keep that bucket
    // in the ordering so a time-ordered event index cannot provide ordered input.
    private static string FleetFirstLaunch(string table) => $$"""
        ({{FleetProcesses(table, $"h.time_created_utc,h.event_id as id,{ProgramPath} as path,btrim({Signature},{Whitespace}) as signature_status",
            FleetTimeBound("<", "@p2", "wanted.bucket") + " and " + FleetProgramSelection("wanted"),
            ProgramOrder + " limit 1", "wanted.bucket")}})
        """;

    // Medium launches of a young program can contribute to the same High finding.
    private static string FleetPeriodLaunches(string table) => $$"""
        ({{FleetProcesses(table, $"""
            h.time_created_utc,h.event_id as id,{ProgramPath} as path,btrim({Signature},{Whitespace}) as signature_status,
            h.fields->>'ProcessDriveType' as drive_type
            """, FleetTimeBound(">=", "greatest(@p1,s.time_created_utc)", "s.bucket", prune: true) + " and "
            + FleetTimeBound("<", "@p2", "s.bucket", prune: true) + $" and btrim({Signature},{Whitespace}) is distinct from 'signed' and "
            + FleetProgramSelection("s"), ProgramOrder, "s.bucket")}})
        """;

    private static string FleetSource(bool includeDaily) => $$"""
        with programs as materialized (
            select s.*,wanted.bucket,wanted.program_key,first.*
            from scopes s
            join jsonb_to_recordset(@p4) as wanted(station_key text,bucket text,program_key text) using (station_key)
            cross join lateral (
                {{FleetFirstLaunch("event_hot")}}
                union all
                {{FleetFirstLaunch("event_cold_facts")}}
                order by time_created_utc limit 1
            ) first
            where s.channel='Security' and first.time_created_utc>@p5
        ), launches as (
            select s.station_key,launch.*
            from programs s
            cross join lateral (
                select path,signature_status,drive_type,min(time_created_utc) as first_seen_utc,
                    max(time_created_utc) as last_seen_utc,count(*) as event_count,
                    (min(array[extract(epoch from time_created_utc),id]))[2]::bigint as first_id,
                    (max(array[extract(epoch from time_created_utc),id]))[2]::bigint as last_id
                from (
                    {{FleetPeriodLaunches("event_hot")}}
                    union
                    {{FleetPeriodLaunches("event_cold_facts")}}
                ) period
                group by path,signature_status,drive_type
            ) launch
        ), launch_observations as (
            select station_key,path,signature_status,drive_type,first_id as id,first_seen_utc,last_seen_utc,event_count
            from launches
            union all
            -- Preserve the last displayed path when several versions of one executable interleave.
            select station_key,path,signature_status,drive_type,last_id,last_seen_utc,last_seen_utc,0::bigint
            from launches where last_seen_utc<>first_seen_utc or last_id<>first_id
            union all
            -- First launches already covered by a period group need no extra row.
            select station_key,path,signature_status,null,id,time_created_utc,time_created_utc,1::bigint
            from programs where time_created_utc<@p1 or signature_status='signed'
        )
        select {{ActivityColumns}} from (select s.station_key,s.identities,event.* from scopes s
        cross join lateral (
            select * from ({{FleetPartitionSource("h.event_kind=any(s.high_ids) and h.time_created_utc>=@p1 and h.time_created_utc<@p2", includeDaily ? """
                s.channel='Security' and d.event_kind in (1102,4719) and d.first_seen_utc>=@p1 and d.last_seen_utc<@p2
                and d.day>=(@p1 at time zone 'UTC')::date and d.day<=(@p2 at time zone 'UTC')::date
                """ : null)}}) recent offset 0
        ) event) recent_events
        union all
        select station_key,false,id,4688,'Security','Microsoft-Windows-Security-Auditing',
            first_seen_utc,last_seen_utc,event_count,'',null,null,null,'{}'::jsonb,'{}'::jsonb,
            jsonb_build_object('NewProcessName',path,'ProcessSignatureStatus',signature_status,'ProcessDriveType',drive_type)
        from launch_observations
        """;

    // Check for observations without loading the events that cannot affect severity.
    private static string FleetPresence(bool includeDaily) => $$"""
        union all
        select s.station_key,null,null,0,null,null,@p1,@p1,1::bigint,
               null,null,null,null,null,null,null,null,null,null,null,null,null,null
        from scopes s
        where s.channel='Security' and not exists (
            select 1 from observations event where event.station_key=s.station_key and event.first_seen_utc>=@p1
        ) and exists (
            select 1 from ({{FleetPartitionSource("h.event_kind in (4624,4625,4688,4720,6416) and h.time_created_utc>=@p1 and h.time_created_utc<@p2", includeDaily ? """
                d.event_kind in (4624,4625,4720) and d.first_seen_utc>=@p1 and d.last_seen_utc<@p2
                and d.day>=(@p1 at time zone 'UTC')::date and d.day<=(@p2 at time zone 'UTC')::date
                """ : null)}}) presence
        )
        """;
}
