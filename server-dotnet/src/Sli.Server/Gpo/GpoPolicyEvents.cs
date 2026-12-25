using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Access;
using Sli.Server.Ad;
using Sli.Server.Entities;
using Sli.Server.Infrastructure;
using Sli.Server.Storage.EventReports;

namespace Sli.Server.Gpo;

internal sealed record GpoEventFacts(string State, JsonArray Events, bool Truncated = false);

internal interface IGpoPolicyEvents
{
    Task<GpoEventFacts> PolicyEventsAsync(AccessDecision access, long domain, Guid policy,
        DateTimeOffset from, DateTimeOffset to, CancellationToken ct);
}

internal sealed partial class GpoReadStore : IGpoPolicyEvents
{
    private readonly ILogger<GpoReadStore>? _logger;

    public GpoReadStore(IPostgresConnectionFactory connections, IConfiguration config, ILogger<GpoReadStore> logger)
        : this(connections, config) => _logger = logger;

    internal ILogger? Logger => _logger;

    internal static bool CanReadEvent(AccessDecision access, long domain, long server, string channel, bool identity = false)
    {
        IReadOnlyList<IReadOnlyList<AccessResource>> scope =
            [[new("domain", domain), new("server", server), new("channel", Value: channel)]];
        var fields = new HashSet<string> { "security", "technical" };
        if (identity) fields.Add("identity_basic");
        return ResourceAccessDecisions.ReportAction(access, "events.explorer", "view", scope, fields).Allowed
            && access.Capabilities.DecideForResourceGroups("events.view", scope).Allowed
            && fields.All(field => access.Capabilities.DecideForResourceGroups("field." + field, scope).Allowed);
    }

    // Current collection policy is a coverage warning, never proof of delivery
    // or evidence that the same settings were in effect for a past snapshot.
    private static async Task<bool> GpoPolicyCovered(NpgsqlConnection db, long[] security, long[] system, CancellationToken ct)
    {
        var result = await AdJson.ReadAsync(db, $"""
            with configured as (
                select dc.id, cfg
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
            ), expected as (
                select unnest($1::bigint[]) as id, 'Security' as channel, '[5136,5137,5141,6144,6145]'::jsonb as ids
                union all select unnest($2::bigint[]), 'System', '[1058]'::jsonb
            )
            select not exists (
                select 1 from expected e where not exists (
                    select 1 from configured c where c.id=e.id
                      and c.cfg->'channels'->e.channel is distinct from 'false'::jsonb
                      and (c.cfg->'allow_event_ids' is null or c.cfg->'allow_event_ids'='null'::jsonb
                           or c.cfg->'allow_event_ids' @> e.ids)
                )
            ) as covered
            """, ct, security, system);
        return result.Single()["covered"]!.GetValue<bool>();
    }

    internal static readonly string PolicyEventsSql = $"""
            select e.time_created_utc as observed_at, e.event_id, e.channel,
                   case when (e.channel='Security' and e.server_id=any($8::bigint[]))
                       or (e.channel='System' and e.server_id=any($9::bigint[]))
                       then coalesce(nullif(s.fqdn,''),s.hostname) end as controller,
                   case when e.event_id in (5136,5137,5141) and e.server_id=any($8::bigint[])
                             and e.method->'$gpo'->>'actor'='true'
                        then (e.method->'$principals'->>'SubjectDomainName') || chr(92)
                          || (e.method->'$principals'->>'SubjectUserName') end as actor
            from public.domains d
            cross join (values
                (5136,'Security','microsoft-windows-security-auditing'),
                (5137,'Security','microsoft-windows-security-auditing'),
                (5141,'Security','microsoft-windows-security-auditing'),
                (6144,'Security','microsoft-windows-security-auditing'),
                (6145,'Security','microsoft-windows-security-auditing'),
                (1058,'System','microsoft-windows-grouppolicy')
            ) k(kind,channel,provider)
            cross join lateral (
                (select h.event_id as id, h.event_kind as event_id, h.time_created_utc, k.channel,
                        nullif(h.method->>'$server_id','')::bigint as server_id, h.method
                 from event_hot h
                 where h.domain_id=$2 and h.event_kind in (5136,5137,5141,6144,6145,1058) and h.event_kind=k.kind
                   and h.time_created_utc>=$1 and h.time_created_utc>=$3 and h.time_created_utc<$4
                   and h.method ? '$gpo' and (h.method->'$gpo'->'ids') ? $7
                   and h.method->>'$channel'=k.channel and lower(h.method->>'$provider')=k.provider
                   and (nullif(h.method->>'$server_id','')::bigint+0)=any(case when k.channel='Security' then $5::bigint[] else $6::bigint[] end)
                   and exists (select 1 from public.servers sc
                       where sc.id=(nullif(h.method->>'$server_id','')::bigint+0)
                         and sc.domain_id=h.domain_id and sc.role='domain_controller')
                   and (k.kind in (6144,6145) or h.method->'$gpo'->>'domain'=lower(rtrim(d.fqdn,'.')))
                 order by h.time_created_utc desc, h.event_id desc limit $10)
                union all
                (select h.event_id as id, h.event_kind as event_id, h.time_created_utc, k.channel,
                        nullif(h.method->>'$server_id','')::bigint as server_id, h.method
                 from event_cold_facts h
                 where h.domain_id=$2 and h.event_kind in (5136,5137,5141,6144,6145,1058) and h.event_kind=k.kind
                   and {EntityShortSql.ColdFactVisibility("$1")} and h.time_created_utc>=$3 and h.time_created_utc<$4
                   and h.method ? '$gpo' and (h.method->'$gpo'->'ids') ? $7
                   and h.method->>'$channel'=k.channel and lower(h.method->>'$provider')=k.provider
                   and (nullif(h.method->>'$server_id','')::bigint+0)=any(case when k.channel='Security' then $5::bigint[] else $6::bigint[] end)
                   and exists (select 1 from public.servers sc
                       where sc.id=(nullif(h.method->>'$server_id','')::bigint+0)
                         and sc.domain_id=h.domain_id and sc.role='domain_controller')
                   and (k.kind in (6144,6145) or h.method->'$gpo'->>'domain'=lower(rtrim(d.fqdn,'.')))
                 order by h.time_created_utc desc, h.event_id desc limit $10)
            ) e
            join public.servers s on s.id=e.server_id and s.domain_id=$2 and s.role='domain_controller'
            where d.id=$2
              and ((k.channel='Security' and cardinality($5::bigint[])>0)
                or (k.channel='System' and cardinality($6::bigint[])>0))
            order by e.time_created_utc desc, e.id desc limit $10
            """;

    public async Task<GpoEventFacts> PolicyEventsAsync(AccessDecision access, long domain, Guid policy,
        DateTimeOffset from, DateTimeOffset to, CancellationToken ct)
    {
        if (access.Capabilities.Decide("events.view") is { Allowed: false, Reason: not "resource_context_required" }
            || !access.Reports.Any(r => r.ReportKey == "events.explorer" && r.Allowed
                && r.Grants.Any(grant => grant.AllowedActions.Contains("view")
                    && grant.FieldCategories.Contains("security") && grant.FieldCategories.Contains("technical"))))
            return new("restricted", []);
        await using var db = await connections.OpenAsync(ct);
        await using var transaction = await db.BeginTransactionAsync(ct);
        await AdJson.ReadAsync(db, "set transaction read only; set local jit=off", ct);
        var controllers = await AdJson.ReadAsync(db, """
            select id, is_active from public.servers where domain_id=$1 and role='domain_controller'
            """, ct, domain);
        if (controllers.Count == 0) return new("unavailable", []);
        var active = controllers.Where(row => row["is_active"]!.GetValue<bool>()).Select(row => AdJson.Int(row, "id")).ToHashSet();
        long[] Permitted(string channel, bool identity = false) => controllers.Select(row => AdJson.Int(row, "id"))
            .Where(id => CanReadEvent(access, domain, id, channel, identity)).ToArray();
        var security = Permitted("Security");
        var system = Permitted("System");
        if (security.Length == 0 && system.Length == 0) return new("restricted", []);
        const int limit = 100;
        var rows = await AdJson.ReadAsync(db, PolicyEventsSql, ct, EventReadService.ShortBoundary(config), domain, from, to, security, system,
                policy.ToString("D"), Permitted("Security", identity: true), Permitted("System", identity: true), limit + 1);
        bool more = rows.Count > limit;
        if (more) rows.RemoveAt(limit);
        var visibleSecurity = security.Intersect(active).ToArray();
        var visibleSystem = system.Intersect(active).ToArray();
        // A restricted scope says nothing about the other channels' policy.
        if (security.Length != controllers.Count || system.Length != controllers.Count)
            return new("limited", AdJson.Array(rows), more);
        bool covered = active.Count > 0 && await GpoPolicyCovered(db, visibleSecurity, visibleSystem, ct);
        await transaction.CommitAsync(ct);
        return new(covered ? "ok" : "partial", AdJson.Array(rows), more);
    }
}
