using System.Globalization;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Access;
using Sli.Server.Entities;
using Sli.Server.Storage.EventReports;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Ad;

// A history of observed DC events. These rows do not change the result of a current
// infrastructure check, and carry no raw payload, user, directory DN or event link.
internal static class AdReplicationEvents
{
    private static readonly string[] Channels = ["Directory Service", "DFS Replication", "Security"];
    private sealed record Source(long Server, string Channel, bool Named, bool Active);

    private static async Task<(Source[] Sources, bool Limited)> AuthorizedSources(NpgsqlConnection db, AdV2Request request, CancellationToken ct)
    {
        var access = request.Access ?? throw new AdAccessException("report_access_denied");
        string action = request.Action == "export" ? "export" : "view";
        IReadOnlySet<string> details = new HashSet<string> { "security", "technical" };
        IReadOnlySet<string> named = new HashSet<string> { "security", "technical", "identity_basic" };
        var controllers = await AdJson.ReadAsync(db, """
            select id, domain_id, is_active from servers
            where role='domain_controller' and domain_id=any($1) order by id
            """, ct, request.Domains);
        var sources = new List<Source>();
        foreach (var controller in controllers)
        foreach (string channel in Channels)
        {
            long server = controller.Int("id");
            IReadOnlyList<IReadOnlyList<AccessResource>> scope =
                [[new("domain", controller.Int("domain_id")), new("server", server), new("channel", Value: channel)]];
            bool Has(string key) => access.Capabilities.DecideForResourceGroups(key, scope).Allowed;
            bool ReportsAllow(IReadOnlySet<string> fields) =>
                ResourceAccessDecisions.ReportAction(access, "ad.state", action, scope, fields).Allowed
                && ResourceAccessDecisions.ReportAction(access, "events.explorer", action, scope, fields).Allowed;
            if (!Has("events.view") || !Has("field.security") || !Has("field.technical")
                || action == "export" && !Has("reports.export") || !ReportsAllow(details))
                continue;
            bool discloseName = Has("field.identity_basic") && ReportsAllow(named);
            sources.Add(new(server, channel, discloseName, controller["is_active"]?.GetValue<bool>() == true));
        }
        return (sources.ToArray(), sources.Count == 0 || sources.Count != controllers.Count * Channels.Length);
    }

    private static async Task<bool> ConfiguredSourcesAreComplete(NpgsqlConnection db, Source[] active, CancellationToken ct)
    {
        if (active.Length == 0) return false;
        // Only the configuration of authorized source/channel pairs affects coverage.
        var coverage = await AdJson.ReadAsync(db, $"""
            with expected as (
                select id, channel, case channel when 'Directory Service' then '[2095,1988,2042,2087,2088]'::jsonb
                    when 'DFS Replication' then '[4012,2213,4602,4604]'::jsonb else '[4930]'::jsonb end as ids
                from unnest($1::bigint[], $2::text[]) source(id,channel)
            ), configured as (
                select dc.id, policy.cfg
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
                  and dc.id=any($1)
            )
            select not exists (
                select 1 from expected e where not exists (
                    select 1 from configured c where c.id=e.id
                      and case when e.channel='DFS Replication' then c.cfg->'channels'->e.channel='true'::jsonb
                               else c.cfg->'channels'->e.channel is distinct from 'false'::jsonb end
                      and (c.cfg->'allow_event_ids' is null or c.cfg->'allow_event_ids'='null'::jsonb
                           or c.cfg->'allow_event_ids' @> e.ids)
                )
            ) as covered
            """, ct, active.Select(source => source.Server).ToArray(), active.Select(source => source.Channel).ToArray());
        return coverage.Single()["covered"]!.GetValue<bool>();
    }

    internal static async Task<JsonObject> ReadAsync(NpgsqlConnection db, AdV2Request request,
        IConfiguration configuration, CancellationToken ct)
    {
        if (!int.TryParse(request.Cursor ?? "0", NumberStyles.None, CultureInfo.InvariantCulture, out int offset)
            || offset > int.MaxValue - request.Limit)
            throw new AdInputException("report_cursor_invalid");

        var (sources, limited) = await AuthorizedSources(db, request, ct);
        var period = request.Params["period"]!;
        var start = period.Time("from_utc");
        var end = period.Time("to_utc");
        var rows = sources.Length == 0 ? [] : await AdJson.ReadAsync(db, $"""
            with allowed as (select * from unnest($5::bigint[], $6::text[], $7::boolean[]) p(server_id, channel, named)),
            observed as (
                select case when p.named then s.id end as named_server,
                       case when p.named then d.fqdn end as domain_name,
                       case when p.named then coalesce(nullif(s.fqdn,''),s.hostname) end as controller,
                       e.event_id, e.time_created_utc,
                       case when e.event_id=4012 and e.fields->>'Sysvol'='true' then 'sysvol_stale'
                            when e.event_id<>4930 then e.event_id::text
                            when e.fields->>'StatusCode' ~* '^(0x)?0+$' then 'source_changed'
                            when e.fields->>'StatusCode' ~* '^([0-9]+|0x[0-9a-f]+)$' then 'source_failed'
                            else 'source_unknown' end as observation
                from ({EntityShortSql.Source("$1", daily:false)}) e
                join allowed p on p.server_id=e.server_id and p.channel=e.channel
                join servers s on s.id=e.server_id and s.domain_id=e.domain_id and s.role='domain_controller'
                join domains d on d.id=e.domain_id
                where e.domain_id=any($2) and e.time_created_utc>=$3 and e.time_created_utc<$4
                  and ((e.event_id in (2095,1988,2042,2087,2088) and e.channel='Directory Service'
                         and lower(e.provider_name)='microsoft-windows-activedirectory_domainservice')
                    or (e.event_id in (4012,2213,4602,4604) and e.channel='DFS Replication' and lower(e.provider_name)='dfsr')
                    or (e.event_id=4930 and e.channel='Security' and lower(e.provider_name)='microsoft-windows-security-auditing'))
            ), counted as (
                select named_server, domain_name, controller, event_id, observation,
                       count(*) as occurrences, max(time_created_utc) as observed_at_utc
                from observed group by named_server, domain_name, controller, event_id, observation
            )
            select domain_name, controller, event_id, observation,
                   case when event_id in (4602,4604) or observation in ('source_changed','source_unknown') then 'information'
                        when event_id=2088 then 'warning' else 'error' end as category,
                   occurrences, observed_at_utc,
                   row_number() over(order by observed_at_utc desc, domain_name, controller, named_server, event_id, observation)::text as row_id
            from counted order by observed_at_utc desc, domain_name, controller, named_server, event_id, observation
            limit $8 offset $9
            """, ct, EventReadService.ShortBoundary(configuration), request.Domains, start, end,
            sources.Select(source => source.Server).ToArray(), sources.Select(source => source.Channel).ToArray(),
            sources.Select(source => source.Named).ToArray(), request.Limit + 1, offset);

        var more = rows.Count > request.Limit;
        if (more) rows.RemoveAt(request.Limit);
        var active = sources.Where(source => source.Active).ToArray();
        bool incomplete = sources.Length > 0 && !await ConfiguredSourcesAreComplete(db, active, ct);
        var result = AdV2Store.Result(request.Key, limited || incomplete ? "partial" : rows.Count > 0 ? "ok" : "empty",
            coverage: Obj(new { policy_incomplete = incomplete, scope_limited = limited }));
        result["collections"]!["replication_events"] = Array(rows);
        result["has_more"] = more;
        result["next_cursor"] = more ? (offset + rows.Count).ToString(CultureInfo.InvariantCulture) : null;
        result["window"] = Obj(new { from_utc = period.Text("from_utc"), to_utc_exclusive = period.Text("to_utc") });
        return result;
    }
}
