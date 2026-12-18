using Npgsql;

namespace Sli.Server.Workstations;

internal static partial class WorkstationActivityReader
{
    private static async Task<DateOnly[]> ReadDetailColdDaysAsync(
        NpgsqlConnection db, DateTimeOffset boundary, DateTimeOffset to, CancellationToken ct)
    {
        if (to <= boundary) return [];
        // Cold facts are partitioned by month. Only plan probes against
        // the much wider hot index set for days that have a cold copy.
        var days = new List<DateOnly>();
        const string sql = """
            with detail_cold_probes(day) as (
                select d::date
                from generate_series(date_trunc('day',@p0 at time zone 'UTC'),
                    date_trunc('day',@p1 at time zone 'UTC'),interval '1 day') d
                where exists (
                    select 1 from event_cold_facts c
                    where c.time_created_utc>=@p0 and c.time_created_utc<@p1
                      and c.time_created_utc>=d at time zone 'UTC'
                      and c.time_created_utc<(d+interval '1 day') at time zone 'UTC'
                    offset 0)
            ) select day from detail_cold_probes
            """;
        await using (var cmd = Ws.Command(db, sql, boundary, to))
        await using (var reader = await cmd.ExecuteReaderAsync(ct))
            while (await reader.ReadAsync(ct)) days.Add(reader.GetFieldValue<DateOnly>(0));
        if (days.Count == 0) return [];

        await using var batch = new NpgsqlBatch(db) { Timeout = 0 };
        foreach (var chunk in days.Chunk(4))
        {
            // Bind scalar bounds for plan-time partition pruning.
            string probes = string.Join("\nunion all\n", chunk.Select((_, i) => $$"""
                select @p{{i}}::date where not exists (
                    select 1 from event_hot h
                    where h.time_created_utc>=@p{{i}}::timestamp at time zone 'UTC'
                      and h.time_created_utc<(@p{{i}}::date+1)::timestamp at time zone 'UTC')
                """));
            var command = new NpgsqlBatchCommand(probes);
            for (int i = 0; i < chunk.Length; i++) command.Parameters.AddWithValue("p" + i, chunk[i]);
            batch.BatchCommands.Add(command);
        }
        var cold = new List<DateOnly>();
        await using var rows = await batch.ExecuteReaderAsync(ct);
        do
        {
            while (await rows.ReadAsync(ct)) cold.Add(rows.GetFieldValue<DateOnly>(0));
        } while (await rows.NextResultAsync(ct));
        return cold.ToArray();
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

    private const string LocalLogon = "public.ws_card_local653(h.event_kind,h.method,h.fields,h.outcome,h.source)";

    // Paging follows grouping. All failures and interactive successes
    // contribute to totals or notable facts. Other successes only resolve SIDs
    // (including on other tabs), with the earliest spelling winning in Rank.
    private static string DetailLogons(string source, string accountColumns, string details, string pairFields,
        string pairSql, string duplicate, string hot) => $$"""
        with {{source}}
        logon_keys as materialized (
            select event.id,nullif(summary_key,'') as summary_key,event_id,
                provider_name,first_seen_utc,last_seen_utc,event_count,kind.logon_type,shown.visible,
                {{accountColumns}},details.*,tokens.*
            from source event
            cross join lateral (
                select coalesce(outcome->>'LogonType',method->>'LogonType',fields->>'LogonType') as logon_type
                offset 0
            ) kind
            cross join lateral (
                -- The common network success needs SID resolution only.
                select event_id=4625 or coalesce(kind.logon_type in ('2','10','11','12')
                    or length(kind.logon_type)>1 and btrim(kind.logon_type,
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
            left join lateral (
                -- A missing link can still match a legacy neighbor. Explicit zero
                -- links cannot, so leave the wide principals out of the working set.
                select {{pairFields}}
                where event_id=4624 and event.id is not null
                  and provider_name='Microsoft-Windows-Security-Auditing'
                  and kind.logon_type in ('2','10','11','12')
                  and fields->>'TargetLogonId' is not null
                  and (fields->>'TargetLinkedLogonId' is null or fields->>'TargetLinkedLogonId' not in ('','-','0','0x0'))
                offset 0
            ) tokens on true
        ), first_names as (
            select provider_name,account_sid,account,min(first_seen_utc) as first_seen_utc
            from logon_keys
            where not visible and account_sid is not null and account is not null
            group by provider_name,account_sid,account
        ), observations as materialized (
            select @p0->>'station_key' as station_key,'Security'::text as channel,k.*
            from logon_keys k
            where (visible and (event_id=4625 or logon_type<>'2' or target_logon_id is not null))
               or (not visible and (provider_name,account_sid,account,first_seen_utc) in
                (select provider_name,account_sid,account,first_seen_utc from first_names))
            union all
            -- Group exact spellings only. Preserve the first event's ID for
            -- Rank's tie break when two names share the same timestamp.
            select @p0->>'station_key','Security',
                (array_agg(id order by first_seen_utc,id nulls first))[1],null,4624,provider_name,
                min(first_seen_utc),max(last_seen_utc),sum(event_count)::bigint,'2',true,
                account,account_sid,failure_source,null,null,null,null,null,null,null,null,null
            from logon_keys
            where event_id=4624 and logon_type='2' and target_logon_id is null
            group by provider_name,account,account_sid,failure_source
            union all
            -- The partial index guarantees a full native name and either a
            -- native IP or no source. Aggregate before the general resolver.
            select @p0->>'station_key','Security',first_id,null,4624,'Microsoft-Windows-Security-Auditing',
                first_at,last_at,total,p.logon_type,p.logon_type='2',{{accountColumns}},
                case when event.identities then ip end,null,null,null,null,null,null,null,null,null
            from (
                -- A lexicographic minimum keeps just one (timestamp, ID)
                -- per group. EXTRACT returns exact numeric microseconds.
                select (min(array[extract(epoch from h.time_created_utc),h.event_id]))[2]::bigint as first_id,
                    min(h.time_created_utc) as first_at,max(h.time_created_utc) as last_at,count(*) as total,
                    btrim(h.method#>>'{$principals,TargetUserName}') as account_name,
                    btrim(h.method#>>'{$principals,TargetDomainName}') as account_domain,
                    btrim(h.method#>>'{$principals,TargetUserSid}') as account_sid,
                    btrim(h.method#>>'{$principals,IpAddress}') as ip,
                    coalesce(h.outcome->>'LogonType',h.method->>'LogonType',h.fields->>'LogonType') as logon_type
                {{hot}} and {{LocalLogon}}
                group by account_name,account_domain,account_sid,ip,logon_type
            ) p cross join (select (@p0->'channels'->>'Security')::boolean as identities) event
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
        // On an uncovered hot day the summary may straddle the window end.
        // Check the raw limit before extracting and grouping thousands of
        // JSON dimensions that would be discarded on overflow.
        string columns = scope + "h.event_id as id,h.time_created_utc as first_seen_utc,h.actor,h.method,h.fields";
        string hotWindow = $$"""
            {{hot}} and not d.cold
                and h.time_created_utc>=greatest(@p3,({{ProgramRawStart}}) at time zone 'UTC')
                and h.time_created_utc<@p2
                and h.time_created_utc>=d.starts_at and h.time_created_utc<d.ends_at
            """;
        string launches = $$"""
            select {{columns}} {{hotWindow}}
            union all
            select {{columns}} {{cold}} and d.cold
                and h.time_created_utc>=({{ProgramRawStart}}) at time zone 'UTC' and h.time_created_utc<@p2
                and h.time_created_utc>=d.starts_at and h.time_created_utc<d.ends_at
            limit d.probe_limit + 1
            """;
        return $$"""
        program_summaries as materialized (
            select s.day,s.program_key,s.first_at,s.last_at,s.variants,s.launch_count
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
        ), eligible_days as materialized (
            select * from raw_program_days d
            where d.cold or d.clipped_summary or not exists (
                select 1 {{hotWindow}} offset d.probe_limit limit 1)
        ), raw_program_groups as materialized (
            select d.day,d.clipped_summary,launches.* from eligible_days d cross join lateral (
                with grouped as materialized ({{groupLaunches(launches)}})
                select * from grouped where (select sum(event_count) from grouped)<=d.probe_limit
            ) launches
        ), raw_program_complete as (
            select distinct day,clipped_summary from raw_program_groups
        )
        """;
    }

    private static string DetailProgramActivity(string programFields) => $$"""
        with raw_variants as materialized (
            select public.workstation_program_dimensions562(
                {{programFields}},jsonb_build_object('$principals',principals),actor) as dimensions,
                id,first_seen_utc as first_at,last_seen_utc as last_at,event_count as launch_count
            from raw_program_groups
        ), stored as materialized (
            select s.*,r.clipped_summary
            from program_summaries s left join raw_program_complete r using(day)
            where r.day is null or r.clipped_summary and s.first_at<@p1
        ), wanted as (
            select program_key from stored where last_at>=@p1 and clipped_summary is null
            union
            select public.workstation_program_key562(dimensions->>'path') from raw_variants where first_at>=@p1
        ), history as (
            -- Retain the first launch on the station even if that program
            -- never ran again. Expand all variants tied at a first timestamp.
            select program_key,min(first_at) as first_at from stored
            where first_at<@p1 and (program_key in (select program_key from wanted)
                or first_at=(select min(first_at) from stored))
            group by program_key
        ), selected as (
            select s.* from stored s
            where (s.last_at>=@p1 and s.clipped_summary is null)
                or (s.program_key,s.first_at) in (select program_key,first_at from history)
        ), variants(dimensions,id,first_at,last_at,launch_count,program_key) as (
            select *,public.workstation_program_key562(dimensions->>'path') from raw_variants
            union all
            select case when (@p0->'channels'->>'Security')::boolean then v.dimensions
                else v.dimensions-array['actor','target_name','target_domain','target_sid','subject_name','subject_domain','subject_sid']
                end,v.id,v.first_at,v.last_at,v.launch_count,s.program_key
            from selected s
            cross join lateral jsonb_to_recordset(s.variants) as v(
                dimensions jsonb,id bigint,first_at timestamptz,last_at timestamptz,launch_count bigint)
            where v.first_at<@p1 or s.clipped_summary is null and v.last_at<@p2
        ), programs as materialized (
            select program_key,dimensions,min(id) as id,min(first_at) as first_at,
                max(last_at) as last_at,sum(launch_count)::bigint as launch_count
            from variants group by program_key,dimensions,(first_at>=@p1)
        ), prior as (
            select distinct on (program_key) * from programs
            where first_at<@p1 and dimensions->>'path' not in ('','-')
            order by program_key,first_at,id
        )
        select @p0->>'station_key',(@p0->'channels'->>'Security')::boolean,
            id,4688,'Security','Microsoft-Windows-Security-Auditing',first_at,last_at,launch_count,''::text,
            dimensions->>'actor',null::text,null::text,'{}'::jsonb,'{}'::jsonb,dimensions
        from (
            select * from programs where first_at>=@p1
            union all
            select * from prior where program_key in (select program_key from programs where first_at>=@p1)
                or (first_at,id)=(select first_at,id from prior order by first_at,id limit 1)
        ) ranked
        """;
}
