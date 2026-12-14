using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;

namespace Sli.Server.Agents.Control;

internal static class AgentDcFirewallSupport
{
    internal static bool Supported(JsonObject agent) =>
        agent["machine_role"]?.ToString() == "domain_controller"
        && AgentDcAuditPlanService.SupportsOptionalLogs(agent)
        && agent["rights_probe"]?[DcFirewallAudit.Capability]?.GetValue<bool>() == true;

    internal static async Task<bool> AvailableAsync(NpgsqlConnection db, NpgsqlTransaction tx, CancellationToken ct)
    {
        await using var check = new NpgsqlCommand("""
            select exists(select 1 from public.schema_migrations where version=601 and name='dc_firewall_audit')
            """, db, tx);
        return await check.ExecuteScalarAsync(ct) is true;
    }
}
