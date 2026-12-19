using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Reports;

namespace Sli.Server.Agents.Control;

internal static partial class CertificateAuthorityControl
{
    internal static async Task<JsonArray> ChecksAsync(NpgsqlConnection db, NpgsqlTransaction tx, CancellationToken ct)
    {
        var rows = new JsonArray();
        if (!await AvailableAsync(db, tx, ct)) return rows;
        await using var command = new NpgsqlCommand("""
            select to_jsonb(a)::text, s.binding_sha256, s.received_at, s.observation::text
            from public.sli_certificate_authority609 s join public.sli_agents a on a.id=s.agent_id
            where a.status='active' and a.machine_role='domain_controller'
              and s.received_at >= statement_timestamp()-interval '1 hour'
              and s.observation ? 'configuration' and not s.probe
              and (s.observation->>'status'='available' and s.authority is null
                or s.observation->>'status' in ('read','partial') and s.observation->>'authority'=s.authority)
            """, db, tx);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            var agent = JsonNode.Parse(reader.GetString(0))!.AsObject();
            if (!Server(agent)) continue;
            var target = Resolve(agent);
            var age = (AgentControlJson.Now() - reader.GetDateTime(2)).TotalSeconds;
            if (target.Blocker is not null || target.Binding != reader.GetString(1) || age < 0 || age >= target.Age) continue;
            var sample = JsonNode.Parse(reader.GetString(3))!.AsObject();
            var host = (agent["registration_host_name"] ?? agent["instance_name"])?.ToString();
            if (host is not { Length: > 0 and <= 254 } || host.Any(char.IsControl)) continue;
            foreach (var check in AdHardening.AuthorityChecks(sample["configuration"]!.AsObject(), host, sample["observed_at"]!))
                rows.Add(check!.DeepClone());
        }
        return rows;
    }
}
