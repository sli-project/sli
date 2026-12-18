using Npgsql;
using NpgsqlTypes;

namespace Sli.Server.Workstations;

internal static partial class WorkstationActivityReader
{
    private static async Task<DateOnly[]> ReadDetailColdDaysAsync(
        NpgsqlConnection db, DateTimeOffset boundary, DateTimeOffset to, CancellationToken ct)
    {
        // Each probe binds scalar UTC day bounds directly so PostgreSQL prunes
        // event_hot partitions at plan time without expanding every child.
        int count = (int)Math.Ceiling((to - boundary).TotalDays);
        if (count <= 0) return [];
        var days = new List<DateOnly>();
        if (count <= 31)
        {
            const int daysPerStatement = 4;
            var firstDay = DateOnly.FromDateTime(boundary.UtcDateTime);
            await using var batch = new NpgsqlBatch(db) { Timeout = 0 };
            foreach (var chunk in Enumerable.Range(0, count).Chunk(daysPerStatement).Reverse())
            {
                string probes = string.Join("\nunion all\n", Enumerable.Range(0, chunk.Length).Select(i => $$"""
                    select (@p{{i}} at time zone 'UTC')::date where not exists (
                        select 1 from event_hot h
                        where h.time_created_utc>=@p{{i}}
                        and h.time_created_utc<@p{{i + 1}})
                    """));
                var command = new NpgsqlBatchCommand($"with detail_cold_probes(day) as ({probes}) select day from detail_cold_probes");
                for (int i = 0; i <= chunk.Length; i++)
                {
                    var bound = new DateTimeOffset(firstDay.AddDays(chunk[0] + i).ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc), TimeSpan.Zero);
                    command.Parameters.Add(new NpgsqlParameter("p" + i, NpgsqlDbType.TimestampTz) { Value = bound });
                }
                batch.BatchCommands.Add(command);
            }
            await using var rows = await batch.ExecuteReaderAsync(ct);
            do
            {
                while (await rows.ReadAsync(ct)) days.Add(rows.GetFieldValue<DateOnly>(0));
            } while (await rows.NextResultAsync(ct));
            return days.ToArray();
        }
        // Keep query size fixed for reports spanning older or future dates.
        string sql = $"with {FleetColdDays("@p0", "@p1", "detail_cold_probes", boundary: "@p0")} " +
            "select (starts_at at time zone 'UTC')::date from detail_cold_probes";
        await using var cmd = Ws.Command(db, sql, boundary, to);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) days.Add(reader.GetFieldValue<DateOnly>(0));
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

    // Paging follows grouping. All failures and interactive successes
    // contribute to totals or notable facts. Other successes only resolve SIDs
    // (including on other tabs), with the earliest spelling winning in Rank.
    private static string DetailLogons(string source, string accountColumns, string details,
        string pairSql, string duplicate) => $$"""
        with {{source}}
        logon_keys as materialized (
            select event.id,nullif(summary_key,'') as summary_key,event_id,
                provider_name,first_seen_utc,last_seen_utc,event_count,kind.logon_type,shown.visible,
                {{accountColumns}},details.*
            from source event
            cross join lateral (
                select coalesce(outcome->>'LogonType',method->>'LogonType',fields->>'LogonType') as logon_type
                offset 0
            ) kind
            cross join lateral (
                -- The common network success needs SID resolution only.
                select event_id=4625 or coalesce(kind.logon_type<>'3' and btrim(kind.logon_type,
                    U&'\0009\000A\000B\000C\000D\0020\0085\00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000')
                    in ('2','10','11','12'),false) as visible
                offset 0
            ) shown
            cross join lateral (
                select nullif({{Present("event.actor")}},'S-1-0-0') as reported_actor,
                    nullif({{Principal("TargetUserSid")}},'S-1-0-0') as target_sid
                offset 0
            ) identity_key
            cross join lateral (
                select coalesce(target_sid,case when reported_actor ~* '^S-1-' then reported_actor end) as account_sid
                offset 0
            ) sid
            cross join lateral (
                select sid.account_sid,
                    case when shown.visible or sid.account_sid is not null then
                        coalesce({{Principal("TargetUserName")}},
                            case when strpos(event.target,chr(92))>0 or strpos(event.target,'@')>0 then btrim(event.target) end,
                            case when reported_actor !~* '^S-1-' then reported_actor end) end as account_name,
                    case when shown.visible or sid.account_sid is not null then
                        {{Principal("TargetDomainName")}} end as account_domain
                offset 0
            ) p
            left join lateral (
                select {{details}}
                where shown.visible
                offset 0
            ) details on true
        ), first_names as (
            select provider_name,account_sid,account,min(first_seen_utc) as first_seen_utc
            from logon_keys
            where not visible and account_sid is not null and account is not null
            group by provider_name,account_sid,account
        ), observations as materialized (
            select @p0->>'station_key' as station_key,'Security'::text as channel,k.*
            from logon_keys k where visible or (provider_name,account_sid,account,first_seen_utc) in
                (select provider_name,account_sid,account,first_seen_utc from first_names)
            union all
            -- Preserve HasObservations even for a period of anonymous network logons.
            (select @p0->>'station_key','Security',k.* from logon_keys k
             where not visible and (account_sid is null or account is null or provider_name is null) limit 1)
        ){{pairSql}}
        select station_key,id,summary_key,event_id,channel,provider_name,first_seen_utc,last_seen_utc,event_count,
            null::text as path,null::text as program_key,null::text as signature_status,null::text as drive_type,
            null::text as name,account,account_sid,null::text as process_user,failure_source,logon_type,
            null::text as device_id,null::text as device_class,null::text as group_sid,null::text as target_domain,
            source_workstation,status,substatus,{{duplicate}} as linked_logon_duplicate
        from observations o
        """;

    private const string ProgramRawStart = """
        greatest(date_trunc('day',@p1 at time zone 'UTC')-interval '1 day',
                 date_trunc('day',@p2 at time zone 'UTC')-interval '30 days')
        """;

    private static string DetailProgramCoverage(string hot, string cold, string scope, Func<string, string> groupLaunches)
    {
        // Read uncovered days and clipped edges in station/time index order.
        // Only one storage branch applies per day. One extra launch signals overflow.
        string columns = scope + "h.event_id as id,h.time_created_utc as first_seen_utc,h.actor,h.method,h.fields";
        const string readLimit = "order by h.time_created_utc,h.event_id limit d.probe_limit+1";
        string raw = $$"""
            (select {{columns}} {{hot}} and not d.cold
                and h.time_created_utc>=greatest(@p3,({{ProgramRawStart}}) at time zone 'UTC')
                and h.time_created_utc<@p2
                and h.time_created_utc>=d.starts_at and h.time_created_utc<d.ends_at {{readLimit}})
            union all
            (select {{columns}} {{cold}} and d.cold
                and h.time_created_utc>=({{ProgramRawStart}}) at time zone 'UTC' and h.time_created_utc<@p2
                and h.time_created_utc>=d.starts_at and h.time_created_utc<d.ends_at {{readLimit}})
            """;
        return $$"""
        program_summaries as materialized (
            select s.day,s.first_at,s.last_at,s.variants,s.launch_count
            from public.workstation_program_daily562 s
            where s.station_key=@p0->>'program_station_key'
              and s.first_at<@p2
        ), over_budget as materialized (
            -- Capture and backfill count disjoint launches. Even before coverage
            -- is published, captured launches alone can exceed the raw budget.
            select day from program_summaries
            where last_at<@p2 and day>=(@p3 at time zone 'UTC')::date
              and not (day=any(@p4::date[]))
            group by day having sum(launch_count)>10000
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
              and (c.day is not null or not exists (select 1 from over_budget b where b.day=d::date))
              and (c.day is null
                or exists (select 1 from program_summaries s where s.day=d::date
                    and (s.first_at<@p1 and s.last_at>=@p1 or s.last_at>=@p2)))
        ), raw_program_groups as materialized (
            select d.day,d.clipped_summary,launches.* from raw_program_days d cross join lateral (
                -- Reuse the compact groups to detect overflow. Never replace
                -- stored variants with a truncated day's counts.
                with grouped as materialized (
                    {{groupLaunches(raw)}}
                )
                select * from grouped where (select sum(event_count) from grouped)<=d.probe_limit
            ) launches
        ), raw_program_complete as (
            select distinct day,clipped_summary from raw_program_groups
        )
        """;
    }

    private static string DetailProgramActivity(string programFields) => $$"""
        select @p0->>'station_key',(@p0->'channels'->>'Security')::boolean,
            id,4688,'Security','Microsoft-Windows-Security-Auditing',first_at,last_at,launch_count,''::text,
            dimensions->>'actor',null::text,null::text,'{}'::jsonb,'{}'::jsonb,dimensions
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
