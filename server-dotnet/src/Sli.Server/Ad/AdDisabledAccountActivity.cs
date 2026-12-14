using System.Globalization;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Storage.EventReports;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Ad;

internal static class AdDisabledAccountActivity
{
    private const string Channel = """
        h.method->>'$channel'='Security' and h.method->>'$provider'='Microsoft-Windows-Security-Auditing'
        """;
    private const string DisabledNtStatus = "('0xc0000072','0xC0000072','0Xc0000072','0XC0000072','c0000072','C0000072')";
    private static readonly string Refused = $"""
        case when h.event_kind in (4625,4776) then
            h.outcome->>'Status' in {DisabledNtStatus} or h.outcome->>'SubStatus' in {DisabledNtStatus}
        when h.event_kind in (4768,4771) then
            lower(coalesce(h.outcome->>'ResultCode',h.outcome->>'FailureCode',h.outcome->>'Status'))
                ~ '^(0x)?0*12$'
        else false end
        """;
    private const string Successful = """
        h.event_kind in (4624,6272) or (h.event_kind=4769 and
            lower(coalesce(h.outcome->>'Status',h.outcome->>'ResultCode',h.outcome->>'FailureCode'))
                ~ '^(0x)?0+$')
        """;
    private const string NullTargetSid = """
        coalesce(lower(coalesce(h.method#>>'{$principals,TargetUserSid}',h.method#>>'{$principals,TargetSid}'))='s-1-0-0',false)
        """;

    private static string Source(AdPeriod period, DateTimeOffset cutoff)
    {
        string boundary = $"timestamptz '{Iso(cutoff)}'";
        string Keys(string fields) => $"""
            and public.short_event_entity_keys339(h.event_kind,h.actor,h.target,h.source,h.computer,h.method,{fields})
                && array(select key from candidate_keys)
            """;
        string Exact(string table, string comparison) => $"""
            select h.event_id::text as event_key,h.event_kind,h.domain_id,h.time_created_utc as first_at,
                   h.time_created_utc as last_at,1::bigint as event_count,h.actor,h.target,h.source,h.computer,h.method,h.outcome
            from {table} h
            where h.domain_id=any($1) and {Channel}
                and h.time_created_utc{comparison}{boundary} and h.time_created_utc<$3
                and h.time_created_utc >= $2
                and (({Successful}) or (({Refused}) and not {NullTargetSid})) {Keys("h.fields")}
            """;
        var sources = new List<string>();
        if (period.End > cutoff) sources.Add(Exact("event_hot", ">="));
        if (period.Start < cutoff) sources.Add(Exact("event_cold_facts", "<"));
        // Older summary kinds preserve group bounds and counts, but have no per-event timestamp.
        if (period.Start < cutoff)
            sources.Add(Daily($"""
                ({Successful}) and ({Channel}) and {DailyOverlap}
                and h.day<({boundary} at time zone 'UTC')::date {Keys("'{}'::jsonb")}
                """));
        return string.Join("\nunion all\n", sources);
    }

    private static string Daily(string predicate) => $"""
        select encode(h.grouping_key,'hex') as event_key,h.event_kind,h.domain_id,
               h.first_seen_utc as first_at,h.last_seen_utc as last_at,h.event_count,h.actor,h.target,h.source,h.computer,h.method,h.outcome
        from event_cold_daily h
        where h.domain_id=any($1)
            and h.day between ($2 at time zone 'UTC')::date and (($3-interval '1 microsecond') at time zone 'UTC')::date
            and ({predicate})
        """;

    private const string DailyOverlap = "h.last_seen_utc >= $2 and h.first_seen_utc < $3";

    private static string DailyRefusals(AdPeriod period, DateTimeOffset cutoff)
    {
        string boundary = $"timestamptz '{Iso(cutoff)}'";
        string hot = $"""
            select h.event_id::text,h.event_kind,h.domain_id,h.time_created_utc,h.time_created_utc,
                   1::bigint,h.actor,h.target,h.source,h.computer,h.method,h.outcome
            from matched_refusals r cross join lateral (
                select h.* from event_hot h
                where h.domain_id=r.domain_id and h.event_kind=r.event_kind
                  and h.time_created_utc >= {boundary} and h.time_created_utc >= $2 and h.time_created_utc < $3
                  and h.time_created_utc between r.first_at and r.last_at
                  and h.method=r.method and h.outcome=r.outcome
                  and (h.actor,h.target,h.source,h.computer) is not distinct from (r.actor,r.target,r.source,r.computer)
                offset 0
            ) h where r.last_at >= {boundary} and r.null_target_sid
            """;
        string cold = $"""
            select event_key,event_kind,domain_id,first_at,last_at,event_count,actor,target,source,computer,method,outcome
            from matched_refusals where last_at < {boundary}
            """;
        return "\nunion all\n" + (period.End <= cutoff ? cold
            : period.Start >= cutoff ? hot : hot + "\nunion all\n" + cold);
    }

    private static string Principals(string source) => $"""
        select e.*, parsed.sid, parsed.sam, lower(parsed.sam) as name_key,
               lower(split_part(coalesce(parsed.realm,d.fqdn),'.',1)) as realm,
               lower(split_part(d.fqdn,'.',1)) as recorder_realm,
               parsed.realm is not null as qualified,
               coalesce(nullif(concat_ws(chr(92),
                   p.data->>'SubjectDomainName', p.data->>'SubjectUserName'),''), e.actor) as disabled_by,
               case when address.ip in ('127.0.0.1','::1','::ffff:127.0.0.1')
                        or e.source in ('127.0.0.1','::1','::ffff:127.0.0.1')
                    then coalesce(s.fqdn,s.hostname,e.computer)
                    else coalesce(address.workstation,address.ip,nullif(e.source,'-')) end as address
        from {source} e
        join servers s on s.id=(e.method->>'$server_id')::bigint and s.domain_id=e.domain_id
            and (s.role='domain_controller' or e.event_kind=6272)
        join domains d on d.id=e.domain_id
        cross join lateral (select e.method->'$principals' as data,
            case when e.event_kind in (4722,4725) then e.target else e.actor end as legacy,
            case when e.event_kind=6272 then 'SubjectUserName' else 'TargetUserName' end as name_field,
            case when e.event_kind=6272 then 'SubjectDomainName' else 'TargetDomainName' end as domain_field,
            case when e.event_kind=6272 then 'SubjectUserSid' else 'TargetUserSid' end as sid_field) p
        cross join lateral (select
            coalesce(nullif(btrim(p.data->>p.name_field),'-'),
                case when p.legacy not ilike 's-1-%' then nullif(btrim(p.legacy),'-') end) as account,
            coalesce(nullif(btrim(p.data->>p.sid_field),'-'),
                case when e.event_kind<>6272 then nullif(btrim(p.data->>'TargetSid'),'-') end,
                case when p.legacy ilike 's-1-%' then btrim(p.legacy) end) as sid) identity
        cross join lateral (select
            case when identity.sid ~* '^s-1-[0-9]+(-[0-9]+)+$' and lower(identity.sid)<>'s-1-0-0' then lower(identity.sid) end as sid,
            nullif(case when strpos(identity.account,chr(92))>0 then split_part(identity.account,chr(92),2)
                        else split_part(identity.account,'@',1) end,'') as sam,
            coalesce(case when strpos(identity.account,chr(92))>0 then split_part(identity.account,chr(92),1)
                          when strpos(identity.account,'@')>0 then split_part(identity.account,'@',2) end,
                     nullif(nullif(btrim(p.data->>p.domain_field),'-'),'')) as realm) parsed
        cross join lateral (select nullif(coalesce(p.data->>'WorkstationName',p.data->>'Workstation'),'-') as workstation,
            nullif(coalesce(p.data->>'IpAddress',p.data->>'ClientAddress',p.data->>'SourceNetworkAddress'),'-') as ip) address
        where parsed.sid is not null or parsed.sam is not null
        """;

    private static string ResolveNames(string source) => $"""
        select e.*,
            coalesce(e.sid, scoped.sid, unqualified.sid, e.realm||':'||e.name_key) as account_key
        from {source} e
        left join scoped_aliases scoped on e.sid is null and scoped.domain_id=e.domain_id
            and scoped.realm=e.realm and scoped.name_key=e.name_key
        left join unqualified_aliases unqualified on e.sid is null and not e.qualified
            and unqualified.domain_id=e.domain_id and unqualified.name_key=e.name_key
        where e.sid is not null or scoped.sid is not null or unqualified.sid is not null
          or not exists (select 1 from known_names k where k.domain_id=e.domain_id and k.name_key=e.name_key
              and (not e.qualified or k.realm=e.realm))
        """;

    internal static string Sql(AdPeriod period, IConfiguration? config, bool detail, bool indexedLifecycle = true)
    {
        var cutoff = EventReadService.ShortBoundary(config);
        return $"""
            -- Account changes are mirrored into the exact facts table in the ingestion transaction.
            with raw_lifecycle as materialized (
                select h.event_id::text as event_key,h.event_kind,h.domain_id,h.time_created_utc as last_at,
                       h.actor,h.target,h.source,h.computer,h.method
                from event_cold_facts h where h.domain_id=any($1) and {Channel}
                    {(indexedLifecycle ? "and public.journal_domain_change_kind550(h.event_kind)" : "")}
                    and h.event_kind in (4722,4725) and h.time_created_utc<$3
            ),
            lifecycle as materialized ({Principals("raw_lifecycle")}),
            -- Keep the refusal and source predicates visible to the partial index on daily groups.
            raw_refused as materialized ({Daily($"({Refused}) and ({Channel}) and {DailyOverlap}")}),
            refusals as materialized ({Principals("raw_refused")}),
            known_names as materialized (
                select domain_id,sid,realm,name_key from lifecycle where sid is not null and name_key is not null
                union
                select domain_id,sid,realm,name_key from refusals where sid is not null and name_key is not null
            ), scoped_aliases as materialized (
                select domain_id,realm,name_key,min(sid) as sid from known_names
                group by domain_id,realm,name_key having count(distinct sid)=1
            ), unqualified_aliases as materialized (
                select domain_id,name_key,min(sid) as sid from known_names
                group by domain_id,name_key having count(distinct sid)=1
            ), lifecycle_keys as ({ResolveNames("lifecycle")}),
            refusal_keys as materialized ({ResolveNames("refusals")}),
            latest_lifecycle as (
                select distinct on (domain_id,account_key) domain_id,account_key,event_kind,last_at,disabled_by
                from lifecycle_keys order by domain_id,account_key,last_at desc,event_key::bigint desc
            ), refused_accounts as (
                select distinct domain_id,account_key from refusal_keys
            ), account_names as (
                select distinct on (domain_id,account_key) domain_id,account_key,sam,realm
                from (select domain_id,account_key,sam,realm,last_at from lifecycle_keys where event_kind=4725
                      union all
                      select domain_id,account_key,sam,realm,last_at from refusal_keys) names
                where sam is not null order by domain_id,account_key,last_at desc,sam
            ), accounts as materialized (
                select domain_id,account_key, domain_id||':'||md5(account_key) as id,
                       coalesce(n.sam,account_key) as sam, n.realm,
                       l.last_at as disabled_at,l.disabled_by
                from latest_lifecycle l full join refused_accounts r using (domain_id,account_key)
                left join account_names n using (domain_id,account_key)
                where (l.event_kind=4725 or l.event_kind is null)
                  and ($4='' or $4=domain_id||':'||md5(account_key))
            ), candidate_keys as materialized (
                select 'sid:'||account_key as key from accounts where account_key like 's-1-%'
                union select 'name:'||lower(sam) from accounts
                union select 'name:'||lower(sam)||'@'||lower(d.fqdn) from accounts a join domains d on d.id=a.domain_id
                union select 'sam:'||realm||':'||lower(sam) from accounts where realm is not null
                union select 'sam:'||a.realm||':'||lower(a.sam)||'@'||lower(d.fqdn)
                    from accounts a join domains d on d.id=a.domain_id where a.realm is not null
                union select 'sam:'||k.realm||':'||k.name_key from known_names k
                    join accounts a on a.domain_id=k.domain_id and a.account_key=k.sid
                union select 'name:'||k.name_key from known_names k
                    join accounts a on a.domain_id=k.domain_id and a.account_key=k.sid
            ), matched_refusals as materialized (
                -- Reuse the cold summaries after identity resolution. For retained hot data,
                -- the matching summary also locates events indexed under the shared Windows Null SID.
                select h.*,{NullTargetSid} as null_target_sid from refusal_keys h
                join accounts a on a.domain_id=h.domain_id and a.account_key=h.account_key
            ), raw_attempts as materialized (
                {Source(period, cutoff)}
                {DailyRefusals(period, cutoff)}
            ),
            parsed_attempts as materialized ({Principals("raw_attempts")}),
            resolved_attempts as ({ResolveNames("parsed_attempts")}),
            attempts as (
                select domain_id,account_key,event_key,event_kind,first_at,last_at,event_count,address,method,
                       case when event_kind in (4624,4769,6272) then 'successful' else 'refused' end as outcome
                from resolved_attempts
                where event_kind<>4624 or
                    (coalesce(name_key,'') not like '%$' and coalesce(sid,'') not in ('s-1-5-18','s-1-5-19','s-1-5-20'))
            ), earliest_refusal as (
                select domain_id,account_key,min(case when first_at >= $2 then first_at else last_at end) as refused_at
                from attempts where outcome='refused'
                    and (first_at >= $2 or last_at < $3) group by domain_id,account_key
            ), activity as (
                select a.id, e.event_key,e.event_kind,e.outcome,e.address,e.method->>'LogonType' as logon_type,
                       case when e.last_at < $3 then e.last_at else e.first_at end as observed_at,
                       case when e.first_at >= $2 and e.last_at < $3
                            and (a.disabled_at is null and e.first_at >= r.refused_at or e.first_at > a.disabled_at)
                            then e.event_count end as event_count
                from accounts a join attempts e using (domain_id,account_key)
                left join earliest_refusal r using (domain_id,account_key)
                where (case when e.last_at < $3 then e.last_at else e.first_at end) >= $2
                  and (a.disabled_at is null and
                       (case when e.last_at < $3 then e.last_at else e.first_at end) >= r.refused_at
                       or (case when e.last_at < $3 then e.last_at else e.first_at end) > a.disabled_at)
            )
            """ + (detail ? """

            select event_key as id,observed_at,event_kind as event,outcome,address,logon_type,event_count
            from activity order by observed_at desc,length(event_key) desc,event_key desc
            offset $5 limit $6
            """ : """

            , totals as (
                select id, max(observed_at) as last_attempt_at,
                       case when count(*) filter (where outcome='successful' and event_count is null)=0
                            then coalesce(sum(event_count) filter (where outcome='successful'),0)::bigint end as successful_count,
                       case when count(*) filter (where outcome='refused' and event_count is null)=0
                            then coalesce(sum(event_count) filter (where outcome='refused'),0)::bigint end as refused_count,
                       bool_or(outcome='successful') as has_success
                from activity group by id
            ), latest_attempt as (
                select distinct on (id) id,address from activity
                order by id, observed_at desc,length(event_key) desc,event_key desc
            )
            select a.id,a.domain_id,d.fqdn as domain_name,a.sam,
                   case when a.account_key like 's-1-%' then a.account_key end as account_sid,
                   a.disabled_at,a.disabled_by,t.last_attempt_at,l.address as last_source,
                   case when t.id is null then 0 else t.successful_count end as successful_count,
                   case when t.id is null then 0 else t.refused_count end as refused_count
            from accounts a join domains d on d.id=a.domain_id
            left join totals t on t.id=a.id left join latest_attempt l on l.id=a.id
            where a.disabled_at >= $2 or t.id is not null
            order by coalesce(t.has_success,false) desc,t.last_attempt_at desc nulls last,a.disabled_at desc nulls last,a.id
            """);
    }

    internal static async Task<JsonObject> QueryAsync(NpgsqlConnection db, AdV2Request request,
        Func<IEnumerable<string>, bool> fields, CancellationToken ct, IConfiguration? config)
    {
        if (!fields(["technical", "security"])) return AdV2Store.Result(request.Key, "denied");
        var (period, _, _) = AdUsersActivity.Window(request.Params);
        bool detail = request.Action == "detail";
        if (detail && (request.Row is null || !System.Text.RegularExpressions.Regex.IsMatch(request.Row, @"\A[1-9][0-9]{0,18}:[a-f0-9]{32}\z")))
            throw new AdInputException("disabled_account_row_invalid");
        int offset = 0;
        if (detail && request.Cursor is {} cursor && (!int.TryParse(cursor, out offset) || offset < 0 || offset > int.MaxValue - request.Limit))
            throw new AdInputException("report_cursor_invalid");
        // The partitioned query returns a small result and compiling its projections costs more than interpreting them.
        var settings = (await ReadAsync(db, """
            select set_config('jit','off',true) as jit, set_config('join_collapse_limit','1',true) as join_collapse_limit,
                   coalesce(has_function_privilege(to_regprocedure('public.journal_domain_change_kind550(integer)'), 'execute'), false) as indexed_lifecycle
            """, ct)).Single();
        // Both lifecycle codes are in the partial index. Keep the exact code and channel filters.
        var rows = await ReadAsync(db, Sql(period, config, detail, settings["indexed_lifecycle"]!.GetValue<bool>()), ct, detail
            ? [request.Domains,period.Start,period.End,request.Row!,offset,request.Limit+1]
            : [request.Domains,period.Start,period.End,""]);

        var result = AdV2Store.Result(request.Key, "ok");
        result["window"] = period.Bounds;
        if (detail)
        {
            bool more = rows.Count > request.Limit;
            result["items"] = Array(rows.Take(request.Limit));
            result["has_more"] = more;
            result["next_cursor"] = more ? (offset + request.Limit).ToString(CultureInfo.InvariantCulture) : null;
            if (rows.Count == 0) SetEmpty(result);
            return result;
        }

        // Optional display enrichment uses the current verified snapshot, never its enabled state.
        if (rows.Any(r => r["account_sid"] is not null))
        {
            var sources = await AdV2Store.Snapshots(db, "users_v2", request.Domains, ct);
            var names = sources.SelectMany(s => AdUsersActivity.Users([s])
                .Select(u => (Domain: s.Int("domain_id"), Sid: u.Text("sid")?.ToLowerInvariant(), Display: u.Text("displayName"))))
                .ToLookup(u => (u.Domain, u.Sid));
            foreach (var row in rows)
                row["display_name"] = names[(row.Int("domain_id"), row.Text("account_sid"))].FirstOrDefault().Display;
        }
        foreach (var row in rows)
        {
            row.Remove("account_sid");
            row["account_label"] = request.QualifyNames ? row.Text("domain_name") + (char)92 + row.Text("sam") : row.Text("sam");
        }
        if (request.Params.Text("q") is {} search)
            rows = rows.Where(row => new[] { "sam", "display_name", "account_label" }
                .Any(key => row.Text(key)?.Contains(search, StringComparison.OrdinalIgnoreCase) == true)).ToList();
        if (rows.Count == 0) SetEmpty(result);
        AdV2Store.Page(result, request with { Sort = null }, rows);
        result["collections"]!["disabled_active"] = result["items"]!.DeepClone();
        result["items"] = new JsonArray();
        return result;
    }

    private static void SetEmpty(JsonObject result)
    {
        result["state"] = "empty";
        result["state_message"] = AdPresentation.Message("reports.state.empty");
        result["state_details"]!["reason"] = "query_completed_zero_rows";
    }
}
