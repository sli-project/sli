using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Access;
using Sli.Server.Agents.Control;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Ad;

internal sealed record AdAuditSources(long[] Allowed, long[] Named, long[] Technical, long[] Active, bool Manage, bool Limited)
{
    // A report grant at the domain level is insufficient to read events from a DC.
    private static bool CanRead(AccessDecision access, string channel, string action, long domain, long server, params string[] optionalFields)
    {
        IReadOnlyList<IReadOnlyList<AccessResource>> scope =
            [[new("domain", domain), new("server", server), new("channel", Value: channel)]];
        var fields = new HashSet<string>(optionalFields, StringComparer.Ordinal) { "security" };
        return ResourceAccessDecisions.ReportAction(access, "ad.state", action, scope, fields).Allowed
            && ResourceAccessDecisions.ReportAction(access, "events.explorer", action, scope, fields).Allowed
            && access.Capabilities.DecideForResourceGroups("events.view", scope).Allowed
            && fields.All(field => access.Capabilities.DecideForResourceGroups("field." + field, scope).Allowed)
            && (action != "export" || access.Capabilities.DecideForResourceGroups("reports.export", scope).Allowed);
    }

    internal static async Task<AdAuditSources> ResolveAsync(NpgsqlConnection db, AdV2Request request, string channel, CancellationToken ct)
    {
        var access = request.Access ?? throw new AdAccessException("report_access_denied");
        string action = request.Action == "export" ? "export" : "view";
        bool AllowedFor(JsonObject server, params string[] fields) =>
            CanRead(access, channel, action, server.Int("domain_id"), server.Int("server_id"), fields);
        var candidates = await AdJson.ReadAsync(db, """
            select id as server_id, domain_id, is_active from servers
            where role='domain_controller' and domain_id=any($1) order by id
            """, ct, request.Domains);
        var servers = candidates.Where(server => channel == DcCursor.Ntlm
                ? AllowedFor(server, "identity_basic", "technical") : AllowedFor(server)).ToArray();
        var allowed = servers.Select(server => server.Int("server_id")).ToArray();
        var named = servers.Where(server => AllowedFor(server, "identity_basic")).Select(server => server.Int("server_id")).ToArray();
        var technical = servers.Where(server => AllowedFor(server, "technical")).Select(server => server.Int("server_id")).ToArray();
        var active = servers.Where(server => server["is_active"]?.GetValue<bool>() == true).Select(server => server.Int("server_id")).ToArray();
        return new(allowed, named, technical, active, action == "view" && access.Capabilities.Decide("access.manage").Allowed,
            allowed.Length != candidates.Count);
    }

    internal async Task<JsonObject> CoverageAsync(NpgsqlConnection db, bool ldap, CancellationToken ct)
    {
        string channel = ldap ? DcLdapAudit.Channel : DcCursor.Ntlm;
        string support = ldap ? "dc_ldap_audit_client_v1" : "dc_ntlm_v1";
        string ids = ldap ? "[2889,3039,3074,3075]" : "[4022,4023,4030,4031,4032,4033,8004]";
        var visible = Named.Intersect(Technical).ToArray();
        var sources = Active.Length == 0 ? [] : await AdJson.ReadAsync(db, $"""
            with registered as (
                select dc.id, agent.id as agent_id, agent.policy_revision, agent.applied_policy_revision, agent.collection_policy,
                       agent.windows_audit, agent.rights_probe->'{support}'='true'::jsonb as supported, cfg
                from public.sli_agent_module_bindings binding
                join public.sli_agents agent on agent.id=binding.agent_id
                cross join lateral jsonb_array_elements(agent.assigned_modules) assignment
                cross join lateral (select assignment->'config' as cfg) policy
                cross join lateral (select binding.source_name, {AdReportStore.RegisteredServerId} as server_id) registration
                cross join lateral (
                    select min(server.id) as id from public.servers server
                    where {AdReportStore.RegisteredDc} having count(*)=1
                ) dc
                where dc.id=any($1) and binding.module_id='sli.windows.ad-dc' and agent.status='active'
                  and not agent.rights_probe ? 'identity_conflict'
                  and assignment->>'module_id'=binding.module_id and assignment->'enabled'='true'::jsonb
                  and coalesce(cfg->>'policy_revision','1')=binding.policy_revision
            )
            select s.id as server_id, case when s.id=any($2) then coalesce(nullif(s.fqdn,''),s.hostname) end as controller,
                   case when $4 then r.agent_id::text end as agent_id, r.supported, r.windows_audit::text as audit, r.policy_revision, r.applied_policy_revision,
                   coalesce((r.collection_policy->>'interval_seconds')::int,60) as interval_seconds,
                   coalesce(r.collection_policy->>'state','active')='active' and r.cfg->'paused' is distinct from 'true'::jsonb
                       and case when $3 then r.cfg->'channels'->'{channel}' is distinct from 'false'::jsonb
                                else r.cfg->'channels'->'{channel}'='true'::jsonb end
                       and (r.cfg->'allow_event_ids' @> '{ids}'::jsonb or (not $3 and coalesce(r.cfg->'allow_event_ids','null'::jsonb)='null'::jsonb)) as assigned
            from servers s left join lateral (
                select * from registered r where r.id=s.id and (select count(*) from registered where id=s.id)=1
            ) r on true where s.id=any($1) order by s.id
            """, ct, Active, visible, ldap, Manage);

        var now = AgentControlJson.Now();
        var states = sources.Select(row =>
        {
            var report = row.Text("audit") is { } json ? JsonNode.Parse(json)?.AsObject() : null;
            bool assigned = row["assigned"]?.GetValue<bool>() == true;
            bool supported = row["supported"]?.GetValue<bool>() == true;
            bool current = supported && AgentDcAuditPlanService.HasCurrentObservation(report,
                row.Int("policy_revision"), row.Int("applied_policy_revision"), (int)row.Int("interval_seconds"), now);
            var settings = current && ldap ? report?[DcLdapAudit.ReportKey] : null;
            var entry = current ? (report?["dc_settings"] as JsonArray)?.FirstOrDefault(item => item.Text("name") == channel) : null;
            int? level = settings?["interface_events"]?.GetValue<int>();
            int? binding = settings?["channel_binding"]?.GetValue<int>();
            string state = !assigned ? "not_assigned" : !supported ? "upgrade"
                : !current ? "stale"
                : entry.Text("state") is "access_denied" or "unavailable" ? entry.Text("state")!
                : entry?["enabled"]?.GetValue<bool>() == false ? "channel_disabled"
                : entry?["enabled"]?.GetValue<bool>() != true || entry.Text("state") is not ("ok" or "restored") ? "channel_unconfirmed"
                : !ldap ? "generation_unknown"
                : level is null ? "unknown" : level < 2 ? "logging_low"
                : binding == 0 ? "binding_off" : binding is not (1 or 2) ? "binding_unknown" : "observed";
            return new { controller = row.Text("controller"), agent_id = row.Text("agent_id"), state, level, assigned,
                channel_enabled = entry?["enabled"]?.GetValue<bool>(), checked_at = current ? report.Text("checked_at") : null,
                signing = settings?["signing"]?.GetValue<int>(), channel_binding = binding };
        }).ToArray();
        // Only controllers with both field grants can expose current Windows diagnostics.
        // Policy prerequisites and historical observations are independent.
        var disclosed = states.Where(row => row.controller is not null).ToArray();
        var coverage = Obj(new { scope_limited = Limited, policy_incomplete = states.Length == 0 || disclosed.Length != states.Length
            || states.Any(row => row.state != "observed") });
        var key = ldap ? "ldap_sources" : "ntlm_sources";
        coverage[key] = Array(disclosed.Take(100));
        coverage[key + "_limited"] = disclosed.Length > 100;
        return coverage;
    }
}
