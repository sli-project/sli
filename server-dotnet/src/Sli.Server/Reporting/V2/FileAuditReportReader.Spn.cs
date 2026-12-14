using System.Text.Json.Nodes;
using Sli.Server.Agents.FileAudit;
using Sli.Server.Semantic;

namespace Sli.Server.Reporting.V2;

public sealed partial class FileAuditReportReader
{
    private static async Task<JsonObject?> ServerSpnAsync(ISemanticSession session, ReportQueryContext context,
        JsonArray roots, CancellationToken ct)
    {
        // Only a uniquely selected server. Never repeat this information in the share rows or CSV.
        var agents = roots.OfType<JsonObject>().Select(row => Text(row, "agent_id")).Distinct().Take(2).ToArray();
        if (agents.Length != 1 || !Guid.TryParse(agents[0], out var agent)
            || !Guid.TryParse(context.Params.Text("source_instance_id"), out var source)
            || !FileServerSpnControl.Allowed(context.Access, context.Principal, agent, source)) return null;

        var rows = await session.QueryAsync("""
            with target as (
                select a.id as agent_id, coalesce(a.source_host_id,a.host_id) as source_instance_id,
                    a.policy_revision as expected_revision,coalesce(s.revision,0) as spn_revision,
                    coalesce(s.enabled,false) as enabled,
                    case
                        when a.last_seen is null or a.last_seen<statement_timestamp()-interval '10 minutes' then 'offline'
                        when a.applied_policy_revision is distinct from a.policy_revision
                            or coalesce(a.collection_policy->>'state','active')<>'active'
                            or not public.file_permissions_allowed405(a.id,null,null,true)
                            or a.collection_policy ? 'dc_audit_groups'
                                and a.collection_policy->>'dc_audit_consent_agent_id' is distinct from a.id::text
                            then 'blocked'
                        when a.rights_probe->'file_server_spn_v1' is distinct from 'true'::jsonb then 'upgrade'
                        when s.enabled and s.file_revision::text<>m#>>'{config,policy_revision}' then 'changed'
                        when not coalesce(s.enabled,false) then 'off'
                        when s.received_at is null then 'waiting'
                        when s.received_at<statement_timestamp()-interval '10 minutes' then 'stale'
                        else 'observed' end as state,
                    s.received_at,s.policy_state,s.journal_state
                from public.sli_agents a
                cross join lateral jsonb_array_elements(a.assigned_modules) m
                left join public.sli_file_server_spn s on s.agent_id=a.id and s.source_id=$2
                where a.id=$1 and coalesce(a.source_host_id,a.host_id)=$2 and a.status='active'
                  and a.machine_role in ('file_server','domain_controller')
                  and a.rights_probe->>'windows_product_type' in ('LanmanNT','ServerNT')
                  and m->>'module_id'='sli.file-audit' and m->'enabled'='true'::jsonb
                  and coalesce(m#>>'{config,source_kind}','server')='server'
            )
            select target.*,
                (select jsonb_agg(jsonb_build_object('day',d.observed_day,'count',d.failures) order by d.observed_day desc)
                 from public.sli_file_server_spn_daily d
                 where d.agent_id=target.agent_id and d.source_id=target.source_instance_id
                   and d.observed_day between (statement_timestamp() at time zone 'UTC')::date-6
                       and (statement_timestamp() at time zone 'UTC')::date) as days
            from target
            """, ct, agent, source);
        if (rows.Count != 1 || rows[0] is not JsonObject row) return null;
        if (Text(row,"state") != "observed")
        {
            row.Remove("policy_state");
            row.Remove("journal_state");
        }
        return row.Copy();
    }
}
