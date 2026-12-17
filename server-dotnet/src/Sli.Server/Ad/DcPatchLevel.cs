using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Npgsql;
using Sli.Server.Agents.Control;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Ad;

internal sealed record DcPatchLevel(int? MinimumUbr, string? Kb, string? Source, DcPatchLevel? Hotpatch = null)
{
    internal static readonly IReadOnlyDictionary<int, DcPatchLevel> Shipped =
        Load(AdV2Store.Resource("dc-security-updates-v1"));

    internal static async Task AddReportsAsync(NpgsqlConnection db, IReadOnlyList<JsonObject> rows, long[] domains, CancellationToken ct)
    {
        if (!rows.Any(row => row.Text("source_section") == "domain_health" && row.Text("entity_type") == "ad_computer")) return;
        var reports = await AdJson.ReadAsync(db, $"""
            select s.domain_id, coalesce(nullif(s.fqdn,''),s.hostname) as controller,
                   agent.policy_revision, agent.applied_policy_revision,
                   coalesce((agent.collection_policy->>'interval_seconds')::int,60) as interval_seconds,
                   jsonb_build_object('dc_patch',a->'dc_patch','dc_audit_support',a->'dc_audit_support',
                       'checked_at',a->'checked_at','reported_at',a->'reported_at','policy_revision',a->'policy_revision')::text as audit
            from public.sli_agent_module_bindings binding
            join public.sli_agents agent on agent.id=binding.agent_id
            cross join lateral (select agent.windows_audit as a) observation
            cross join lateral jsonb_array_elements(agent.assigned_modules) assignment
            cross join lateral (select binding.source_name, {AdReportStore.RegisteredServerId} as server_id) registration
            cross join lateral (
                select min(server.id) as id from public.servers server
                where {AdReportStore.RegisteredDc} having count(*)=1
            ) dc
            join public.servers s on s.id=dc.id
            where s.domain_id=any($1) and binding.module_id='sli.windows.ad-dc' and agent.status='active'
              and (agent.machine_role is null or agent.machine_role='domain_controller') and not agent.rights_probe ? 'identity_conflict'
              and binding.source_instance_id=coalesce(agent.source_host_id,agent.host_id)::text
              and assignment->>'module_id'=binding.module_id and assignment->'enabled'='true'::jsonb
              and coalesce(assignment->'config'->>'policy_revision','1')=binding.policy_revision
            """, ct, domains);
        if (reports.Count == 0) return;
        var now = AgentControlJson.Now();
        // Resolve the registration first. Never accept a target host from the audit payload.
        static string Host(string name, string domain) => (name.Contains('.') ? name : $"{name}.{domain}").TrimEnd('.');
        var byHost = reports.Where(r => r.Text("controller") is not null)
            .ToLookup(r => (r.Int("domain_id"), r.Text("controller")!.Split('.')[0].ToUpperInvariant()));
        foreach (var row in rows)
        {
            if (row.Text("source_section") != "domain_health" || row.Text("entity_type") != "ad_computer"
                || row.Text("domain_name") is not { } domain) continue;
            var record = JsonNode.Parse(row.Text("record")!)!;
            if (record["attributes"] is not JsonObject attrs || attrs.Text("infrastructure_role") != "domain_controller"
                || (attrs.Text("dns_host_name") ?? row.Text("display_name")) is not { } name) continue;
            var host = Host(name, domain);
            var matches = byHost[(row.Int("domain_id"), name.Split('.')[0].ToUpperInvariant())]
                .Where(r => Host(r.Text("controller")!, domain).Equals(host, StringComparison.OrdinalIgnoreCase)).ToArray();
            if (matches.Length != 1 || matches[0].Text("audit") is not { } json) continue;
            var agent = matches[0];
            var report = JsonNode.Parse(json)!.AsObject();
            if (report["dc_patch"] is not JsonObject patch || !AgentDcAuditPlanService.HasCurrentObservation(report,
                agent.Int("policy_revision"), agent.Int("applied_policy_revision"), (int)agent.Int("interval_seconds"), now)) continue;
            if (attrs["dc_patch"] is JsonObject snapshot && snapshot["build"] is not null && snapshot["ubr"] is not null)
            {
                if (AdInventoryRows.Date(row["observed_at_utc"]) >= AdInventoryRows.Date(report["checked_at"])) continue;
                if (snapshot["last_install_utc"] is { } stamp && JsonNode.DeepEquals(snapshot["build"], patch["build"])
                    && JsonNode.DeepEquals(snapshot["ubr"], patch["ubr"])) patch["last_install_utc"] = stamp.DeepClone();
            }
            attrs["dc_patch"] = patch.DeepClone();
            row["record"] = record.ToJsonString();
            row["dc_patch_checked_at"] = report["checked_at"]!.DeepClone();
        }
    }

    static DcPatchLevel ReadUpdate(JsonNode row, string revisionField)
    {
        int? revision = row[revisionField]?.GetValue<int>();
        string? kb = row["kb"]?.GetValue<string>();
        string? source = row["source"]?.GetValue<string>();
        if (revision is <= 0 || (revision is null) != (kb is null) || (kb is null) != (source is null)
            || kb is not null && (!Regex.IsMatch(kb, @"\AKB[0-9]{7}\z", RegexOptions.CultureInvariant)
                || source != $"https://support.microsoft.com/en-us/help/{kb[2..]}"))
            throw new InvalidDataException("Invalid DC update or Microsoft KB source");
        return new(revision, kb, source);
    }

    internal static IReadOnlyDictionary<int, DcPatchLevel> Load(JsonObject table)
    {
        var releases = new HashSet<string>(StringComparer.Ordinal);
        var levels = new Dictionary<int, DcPatchLevel>();
        if (table["version"]?.GetValue<int>() != 1 || table["versions"] is not JsonArray { Count: > 0 } versions)
            throw new InvalidDataException("Invalid DC update table");
        foreach (var row in versions)
        {
            int build = row?["build"]?.GetValue<int>() ?? 0;
            if (row?["server"]?.GetValue<string>() is not { Length: > 0 } release || !releases.Add(release)
                || build <= 0 || levels.ContainsKey(build))
                throw new InvalidDataException("Invalid or duplicate DC update requirement");
            var level = ReadUpdate(row, "minimum_ubr");
            if (row["hotpatch"] is { } alternative)
            {
                var hotpatch = ReadUpdate(alternative, "ubr");
                if (hotpatch.MinimumUbr is null || level.MinimumUbr is null || hotpatch.MinimumUbr >= level.MinimumUbr)
                    throw new InvalidDataException("Invalid DC hotpatch revision");
                level = level with { Hotpatch = hotpatch };
            }
            levels.Add(build, level);
        }
        return levels;
    }

    internal static (string? Fact, string? Requirement, DcPatchLevel? Level, string Result) Evaluate(
        JsonObject? patch, IReadOnlyDictionary<int, DcPatchLevel> levels)
    {
        if (patch?["build"] is not JsonValue buildValue || !buildValue.TryGetValue<int>(out int build))
            return (null, null, null, "not_evaluated");
        if (!levels.TryGetValue(build, out var level))
            return ("—", null, null, "not_evaluated");

        string? requirement = level.MinimumUbr is int minimum ? $"≥ {build}.{minimum} ({level.Kb})" : null;
        if (patch["ubr"] is not JsonValue revision || !revision.TryGetValue<int>(out int ubr) || ubr < 0)
            return (null, requirement, level, "not_evaluated");

        string fact = $"{build}.{ubr}";
        // A hotpatch fixes the same CVEs on a separate servicing track. Only its exact build is known.
        if (level.Hotpatch is { } hotpatch && ubr == hotpatch.MinimumUbr)
        {
            level = hotpatch;
            requirement = $"{fact} ({level.Kb})";
        }
        if (AdInventoryRows.Date(patch["last_install_utc"]) is { } stamp)
            fact += " · " + stamp.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        return (fact, requirement, level, level.MinimumUbr is null ? "not_evaluated" :
            ubr < level.MinimumUbr ? "failed" : "passed");
    }
}
