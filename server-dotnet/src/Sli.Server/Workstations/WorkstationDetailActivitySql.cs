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

    private static string DetailColdDays(string filter) => $$"""
        cold_days as materialized (
            select d::timestamp at time zone 'UTC' as starts_at, (d+1)::timestamp at time zone 'UTC' as ends_at
            from unnest(@p4::date[]) as d where true {{filter}}
        )
        """;

    private static string DetailColdFacts(string source, bool includeOlder, bool includeRecent, bool programs)
    {
        string older = programs ? $$"""
            select facts.* from raw_program_archive g cross join lateral (
                {{source}} and h.time_created_utc<@p3
                and h.time_created_utc>=lower(g.span) and h.time_created_utc<upper(g.span)
                offset 0
            ) facts
            """ : source + " and h.time_created_utc<@p3";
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

    private static string DetailProgramHotFacts(string source) => $$"""
        select launches.* from raw_program_days d cross join lateral (
            {{source}}
            and h.time_created_utc>=d.starts_at and h.time_created_utc<d.ends_at
            offset 0
        ) launches
        """;

    private static string DetailRawFirstLaunch(string hot, string cold, bool recentCold, bool matchingProgram)
    {
        string first = matchingProgram ? ProgramOrder + " limit 1" : "order by h.time_created_utc limit 1";
        string Bounds(string start, string end) =>
            $"and h.time_created_utc>={start} and h.time_created_utc<{end}" +
            (matchingProgram ? $" and ({Bucket},h.time_created_utc)>=(wanted.bucket,{start})" +
                $" and ({Bucket},h.time_created_utc)<(wanted.bucket,{end})" : "");
        string recent = recentCold ? $$"""
            union all
            select launch.* from cold_days d cross join lateral (
                {{cold}} and h.time_created_utc>=@p3
                {{Bounds("d.starts_at", "d.ends_at")}}
                {{first}}
            ) launch where d.starts_at<@p1
            """ : "";
        return $$"""
            select launch.* from raw_program_history g cross join lateral (
                {{hot}} and h.time_created_utc>=@p3
                {{Bounds("lower(g.span)", "upper(g.span)")}}
                {{first}}
            ) launch
            union all
            select launch.* from raw_program_archive g cross join lateral (
                {{cold}} and h.time_created_utc<@p3
                {{Bounds("lower(g.span)", "upper(g.span)")}}
                {{(matchingProgram ? "and exists(select 1 from first_launch where first_seen_utc<@p3)" : "")}}
                {{first}}
            ) launch where lower(g.span)<@p1
            {{recent}}
            order by first_seen_utc,id limit 1
            """;
    }

    // A daily aggregate cannot be split at an intraday report boundary.
    private const string ProgramCoverage = """
        covered_days as materialized (
            select day from public.workstation_program_coverage562
            where day<(@p2 at time zone 'UTC')::date
            and (day<(@p1 at time zone 'UTC')::date or day::timestamp at time zone 'UTC'>=@p1)
            and (retired or day>=(@p3 at time zone 'UTC')::date)
        ), raw_program_days as materialized (
            select d at time zone 'UTC' as starts_at, (d+interval '1 day') at time zone 'UTC' as ends_at
            from generate_series(@p3 at time zone 'UTC',date_trunc('day',@p2 at time zone 'UTC'),interval '1 day') d
            where d at time zone 'UTC'<@p2
            and d::date <> all(array(select day from covered_days))
        ), raw_program_archive as materialized (
            select span
            from unnest(tstzmultirange(tstzrange('-infinity',least(@p3,@p2),'[)'))
                - coalesce((select range_agg(tstzrange(day::timestamp at time zone 'UTC',
                    (day+1)::timestamp at time zone 'UTC','[)')) from covered_days
                    where day<(@p3 at time zone 'UTC')::date), '{}'::tstzmultirange)) g(span)
        ), raw_program_history as materialized (
            select span
            from unnest(tstzmultirange(tstzrange(least(@p3,@p1),@p1,'[)'))
                - coalesce((select range_agg(tstzrange(day::timestamp at time zone 'UTC',
                    (day+1)::timestamp at time zone 'UTC','[)')) from covered_days
                    where day>=(@p3 at time zone 'UTC')::date), '{}'::tstzmultirange)) g(span)
        )
        """;

    private static string DetailProgramActivity(string rawGroups, string programFields) => $$"""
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
                from ({{rawGroups}}) raw
                union all
                select case when (@p0->'channels'->>'Security')::boolean then v.dimensions
                    else v.dimensions-array['actor','target_name','target_domain','target_sid','subject_name','subject_domain','subject_sid']
                    end,v.id,v.first_at,v.last_at,v.launch_count
                from public.workstation_program_daily562 s
                join covered_days c on c.day=s.day
                cross join lateral jsonb_to_recordset(s.variants) as v(
                    dimensions jsonb,id bigint,first_at timestamptz,last_at timestamptz,launch_count bigint)
                where s.station_key=@p0->>'program_station_key'
                    and (s.first_at>=@p1 or v.first_at=s.first_at)
            ) variants(dimensions,id,first_at,last_at,launch_count)
            group by dimensions,(first_at>=@p1)
        ) programs
        """;
}
