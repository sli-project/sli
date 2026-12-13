using System.Globalization;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Entities;
using Sli.Server.Storage.EventReports;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Ad;

// A history of observed DC events. These rows do not change the result of a current
// infrastructure check, and carry no raw payload, user, directory DN or event link.
internal static class AdReplicationEvents
{
    // Only a scoped boolean leaves the database. Resolve ambiguous registrations
    // before filtering domains, just as the AD security stream report does.
    private static async Task<bool> CoversAllControllers(NpgsqlConnection db, long[] domains, CancellationToken ct)
    {
        var coverage = await AdJson.ReadAsync(db, $"""
            with configured as (
                select dc.id
                from public.sli_agent_module_bindings binding
                join public.sli_agents agent on agent.id=binding.agent_id
                cross join lateral jsonb_array_elements(agent.assigned_modules) assignment
                cross join lateral (
                    select binding.source_name, {AdReportStore.RegisteredServerId} as server_id
                ) registration
                cross join lateral (
                    select min(server.id) as id from public.servers server
                    where {AdReportStore.RegisteredDc} having count(*)=1
                ) dc
                cross join lateral (select assignment->'config' as cfg) policy
                where binding.module_id='sli.windows.ad-dc' and agent.status='active'
                  and not agent.rights_probe ? 'identity_conflict'
                  and coalesce(agent.collection_policy->>'state','active')='active'
                  and assignment->>'module_id'=binding.module_id and assignment->'enabled'='true'::jsonb
                  and coalesce(cfg->>'policy_revision','1')=binding.policy_revision
                  and cfg->'paused' is distinct from 'true'::jsonb
                  and cfg->'channels'->'Security' is distinct from 'false'::jsonb
                  and cfg->'channels'->'Directory Service' is distinct from 'false'::jsonb
                  and cfg->'channels'->'DFS Replication'='true'::jsonb
                  and (cfg->'allow_event_ids' is null or cfg->'allow_event_ids'='null'::jsonb
                       or cfg->'allow_event_ids' @> '[2095,1988,2042,2087,2088,4930,4012,2213]'::jsonb)
            )
            select coalesce(bool_and(c.id is not null),false) as covered
            from unnest($1::bigint[]) d(domain_id)
            left join public.servers s on s.domain_id=d.domain_id and s.role='domain_controller' and s.is_active
            left join configured c on c.id=s.id
            """, ct, domains);
        return coverage.Single()["covered"]!.GetValue<bool>();
    }

    internal static async Task<JsonObject> ReadAsync(NpgsqlConnection db, AdV2Request request,
        IConfiguration configuration, CancellationToken ct)
    {
        if (!int.TryParse(request.Cursor ?? "0", NumberStyles.None, CultureInfo.InvariantCulture, out int offset)
            || offset > int.MaxValue - request.Limit)
            throw new AdInputException("report_cursor_invalid");

        var period = request.Params["period"]!;
        var start = period.Time("from_utc");
        var end = period.Time("to_utc");
        var rows = await AdJson.ReadAsync(db, $"""
            with observed as (
                select e.domain_id, s.id as server_id, coalesce(nullif(s.fqdn,''),s.hostname) as controller,
                       e.event_id, e.time_created_utc,
                       case when e.event_id=4012 and e.fields->>'Sysvol'='true' then 'sysvol_stale'
                            when e.event_id<>4930 then e.event_id::text
                            when e.fields->>'StatusCode' ~* '^(0x)?0+$' then 'source_changed'
                            when e.fields->>'StatusCode' ~* '^([0-9]+|0x[0-9a-f]+)$' then 'source_failed'
                            else 'source_unknown' end as observation
                from ({EntityShortSql.Source("$1", daily:false)}) e
                join servers s on s.id=e.server_id and s.domain_id=e.domain_id and s.role='domain_controller'
                where e.domain_id=any($2) and e.time_created_utc>=$3 and e.time_created_utc<$4
                  and ((e.event_id in (2095,1988,2042,2087,2088) and e.channel='Directory Service'
                         and lower(e.provider_name)='microsoft-windows-activedirectory_domainservice')
                    or (e.event_id in (4012,2213) and e.channel='DFS Replication' and lower(e.provider_name)='dfsr')
                    or (e.event_id=4930 and e.channel='Security' and lower(e.provider_name)='microsoft-windows-security-auditing'))
            )
            select d.fqdn as domain_name, o.controller, o.event_id, o.observation,
                   case when o.observation in ('source_changed','source_unknown') then 'information'
                        when o.event_id=2088 then 'warning' else 'error' end as category,
                   count(*) as occurrences, max(o.time_created_utc) as observed_at_utc,
                   concat(o.domain_id,':',o.server_id,':',o.observation) as row_id
            from observed o join domains d on d.id=o.domain_id
            group by o.domain_id, d.fqdn, o.server_id, o.controller, o.event_id, o.observation
            order by observed_at_utc desc, o.domain_id, o.server_id, o.event_id, o.observation
            limit $5 offset $6
            """, ct, EventReadService.ShortBoundary(configuration), request.Domains, start, end, request.Limit + 1, offset);

        var more = rows.Count > request.Limit;
        if (more) rows.RemoveAt(request.Limit);
        bool complete = await CoversAllControllers(db, request.Domains, ct);
        var result = AdV2Store.Result(request.Key, !complete ? "partial" : rows.Count > 0 ? "ok" : "empty",
            coverage: Obj(new { policy_incomplete = !complete }));
        result["collections"]!["replication_events"] = Array(rows);
        result["has_more"] = more;
        result["next_cursor"] = more ? (offset + rows.Count).ToString(CultureInfo.InvariantCulture) : null;
        result["window"] = Obj(new { from_utc = period.Text("from_utc"), to_utc_exclusive = period.Text("to_utc") });
        return result;
    }
}
