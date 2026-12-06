using Npgsql;

namespace Sli.Server.Workstations;

internal static partial class WorkstationActivityReader
{
    private static async Task<DateOnly[]> ReadDetailColdDaysAsync(
        NpgsqlConnection db, DateTimeOffset boundary, DateTimeOffset to, CancellationToken ct)
    {
        // Each probe exposes a constant partition range at planning time.
        // An outer day join would plan a parametrized scan of every child.
        int count = (int)Math.Ceiling((to - boundary).TotalDays);
        if (count <= 0) return [];
        string sql;
        object?[] args;
        if (count <= 31)
        {
            const int daysPerStatement = 8;
            var firstDay = DateOnly.FromDateTime(boundary.UtcDateTime);
            var dates = Enumerable.Range(0, count).Select(firstDay.AddDays).ToArray();
            var statements = new List<string>();
            foreach (var indexes in Enumerable.Range(1, count).Reverse().Chunk(daysPerStatement))
            {
                string probes = string.Join("\nunion all\n", indexes.Select(index =>
                {
                    string day = $"(@p0::date[])[{index}]";
                    return $$"""
                        select {{day}} where not exists (
                            select 1 from event_hot h
                            where h.time_created_utc>={{day}}::timestamp at time zone 'UTC'
                            and h.time_created_utc<({{day}}+1)::timestamp at time zone 'UTC')
                        """;
                }));
                statements.Add($"with detail_cold_probes(day) as ({probes}) select day from detail_cold_probes");
            }
            sql = string.Join(";\n", statements);
            args = [dates];
        }
        else
        {
            // Keep query size fixed for reports spanning older or future dates.
            sql = $"with {FleetColdDays("@p0", "@p1", "detail_cold_probes", boundary: "@p0")} " +
                "select (starts_at at time zone 'UTC')::date from detail_cold_probes";
            args = [boundary, to];
        }
        await using var cmd = Ws.Command(db, sql, args);
        await using var rows = await cmd.ExecuteReaderAsync(ct);
        var days = new List<DateOnly>();
        do
        {
            while (await rows.ReadAsync(ct)) days.Add(rows.GetFieldValue<DateOnly>(0));
        } while (await rows.NextResultAsync(ct));
        return days.ToArray();
    }

    private const string DetailColdDays = """
        cold_days as materialized (
            select d::timestamp at time zone 'UTC' as starts_at, (d+1)::timestamp at time zone 'UTC' as ends_at
            from unnest(@p4::date[]) as d
        )
        """;

    private static string DetailColdFacts(string source, bool includeOlder, bool includeRecent)
    {
        string older = source + " and h.time_created_utc<@p3";
        if (!includeRecent) return older;
        return $$"""
        (
        {{(includeOlder ? older + " union all" : "")}}
        select facts.* from cold_days d cross join lateral (
            {{source}}
            and h.time_created_utc>=@p3
            and h.time_created_utc>=d.starts_at and h.time_created_utc<d.ends_at
            offset 0
        ) facts
        )
        """;
    }

    private const string ProgramRawStart = """
        greatest(date_trunc('day',@p1 at time zone 'UTC')-interval '1 day',
                 date_trunc('day',@p2 at time zone 'UTC')-interval '30 days')
        """;

    private static string DetailProgramCoverage(string hot, string cold, Func<string, string> groupLaunches)
    {
        // Full covered days use their summaries. A rolling window can cut
        // through a covered day, so probe just the requested portion at
        // either edge. An over-budget probe contributes stored variants.
        string raw = $$"""
            select station_key,identities,id,first_seen_utc,actor,method,fields from (
                select page.*,count(*) over () as page_count from (
                    ({{hot}} and not d.cold
                        and h.time_created_utc>=greatest(@p3,({{ProgramRawStart}}) at time zone 'UTC')
                        and h.time_created_utc<@p2
                        and h.time_created_utc>=d.starts_at and h.time_created_utc<d.ends_at
                        order by h.time_created_utc,h.event_id limit d.probe_limit+1)
                    union all
                    ({{cold}} and d.cold
                        and h.time_created_utc>=({{ProgramRawStart}}) at time zone 'UTC' and h.time_created_utc<@p2
                        and h.time_created_utc>=d.starts_at and h.time_created_utc<d.ends_at
                        order by h.time_created_utc,h.event_id limit d.probe_limit+1)
                ) page
            ) bounded where page_count<=d.probe_limit
            """;
        return $$"""
        program_summaries as materialized (
            select s.day,s.first_at,s.last_at,s.variants
            from public.workstation_program_daily562 s
            where s.station_key=@p0->>'program_station_key'
              and s.first_at<@p2
        ), raw_program_days as materialized (
            select d::date as day,
                case when c.day is null then d at time zone 'UTC'
                    else greatest(@p1,d at time zone 'UTC') end as starts_at,
                least(@p2,(d+interval '1 day') at time zone 'UTC') as ends_at,
                d at time zone 'UTC'<@p3 or d::date=any(@p4::date[]) as cold,
                c.day is not null as clipped_summary,
                case when c.day is null then 10000 else 131072 end as probe_limit
            from generate_series({{ProgramRawStart}},
                date_trunc('day',@p2 at time zone 'UTC'),interval '1 day') d
            left join public.workstation_program_coverage562 c
                on c.day=d::date and (c.retired or d at time zone 'UTC'>=@p3)
            where d at time zone 'UTC'<@p2
              and (c.day is null
                or exists (select 1 from program_summaries s where s.day=d::date
                    and (s.first_at<@p1 and s.last_at>=@p1 or s.last_at>=@p2)))
        ), raw_program_groups as materialized (
            select d.day,d.clipped_summary,launches.* from raw_program_days d cross join lateral (
                {{groupLaunches(raw)}}
            ) launches
        ), raw_program_complete as (
            select distinct day,clipped_summary from raw_program_groups
        )
        """;
    }

    private static string DetailProgramActivity(string programFields) => $$"""
        select @p0->>'station_key',(@p0->'channels'->>'Security')::boolean,
            id,4688,'Security','Microsoft-Windows-Security-Auditing',first_at,last_at,launch_count,''::text,
            dimensions->>'actor',null::text,null::text,'{}'::jsonb,'{}'::jsonb,
            jsonb_build_object(
                'NewProcessName',dimensions->>'path',
                'ProcessSignatureStatus',dimensions->>'signature',
                'ProcessDriveType',dimensions->>'drive',
                'TargetUserName',dimensions->>'target_name',
                'TargetDomainName',dimensions->>'target_domain',
                'TargetUserSid',dimensions->>'target_sid',
                'SubjectUserName',dimensions->>'subject_name',
                'SubjectDomainName',dimensions->>'subject_domain',
                'SubjectUserSid',dimensions->>'subject_sid')
        from (
            select dimensions,min(id) as id,min(first_at) as first_at,max(last_at) as last_at,sum(launch_count)::bigint as launch_count
            from (
                select public.workstation_program_dimensions562(
                    {{programFields}},jsonb_build_object('$principals',principals),actor) as dimensions,
                    id,first_seen_utc,last_seen_utc,event_count
                from raw_program_groups raw
                union all
                select case when (@p0->'channels'->>'Security')::boolean then v.dimensions
                    else v.dimensions-array['actor','target_name','target_domain','target_sid','subject_name','subject_domain','subject_sid']
                    end,v.id,v.first_at,v.last_at,v.launch_count
                from program_summaries s
                cross join lateral jsonb_to_recordset(s.variants) as v(
                    dimensions jsonb,id bigint,first_at timestamptz,last_at timestamptz,launch_count bigint)
                where not exists(select 1 from raw_program_complete r where r.day=s.day
                    and (not r.clipped_summary or v.first_at>=@p1))
                    and (v.first_at<@p1 or v.last_at<@p2)
            ) variants(dimensions,id,first_at,last_at,launch_count)
            group by dimensions,(first_at>=@p1)
        ) programs
        """;
}
