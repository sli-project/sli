using System.Text.Json.Nodes;
using Npgsql;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Ad;

internal static class AdInfrastructureExtras
{
    internal static async Task<List<JsonObject>> SpnAsync(NpgsqlConnection db, long[] domains, CancellationToken ct)
    {
        var sources = await ReadAsync(db, """
            select distinct on (r.domain_id) r.run_id::text,r.domain_id,d.fqdn as domain_name,r.observed_at_utc,
                r.status as run_status,s.status as section_status,s.record_count
            from ad_context_runs r join ad_context_sections s using(run_id) join domains d on d.id=r.domain_id
            where s.section_name='directory_accounts' and r.mode in ('full','reconcile') and r.status<>'importing'
              and r.observed_at_utc between now()-interval '31 days' and now() and r.domain_id=any($1)
            order by r.domain_id,r.observed_at_utc desc,r.created_at desc,r.run_id desc
            """, ct, domains);
        var runs = sources.Where(s => s.Text("run_status") == "completed" && s.Text("section_status") is "complete" or "partial")
            .Select(s => Guid.Parse(s.Text("run_id")!)).ToArray();
        if (runs.Length == 0) return [];
        // Match unchanged versions through this run's observation, not the run that first created the version.
        var rows = await ReadAsync(db, """
            select o.run_id::text,e.domain_id,e.id as entity_id,e.display_name as entity_name,
                (v.attributes_json#>'{attributes,service_principal_names}')::text as names
            from ad_context_runs o join entities_v2 e on e.domain_id=o.domain_id
            join storage_v2_entity_type k on k.id=e.entity_type_id and k.value in ('ad_user','ad_computer')
            join ad_context_entity_versions v on v.entity_id=e.id and v.source_section='directory_accounts'
                and v.valid_from_utc<=o.observed_at_utc and v.last_observed_at_utc>=o.observed_at_utc
                and (v.valid_to_utc is null or v.valid_to_utc>o.observed_at_utc)
            join lateral (
                select 1 from ad_context_evidence observed
                where observed.source_run_id=o.run_id and observed.evidence_type='entity_observation'
                  and observed.locator_json->>'record_key'=v.attributes_json->>'record_key'
                  and observed.locator_json->>'section'='directory_accounts'
                limit 1) matched on true
            where o.run_id=any($1)
            order by e.domain_id,e.id
            """, ct, runs);
        return SpnRows(sources, rows);
    }

    internal static List<JsonObject> SpnRows(IEnumerable<JsonObject> sources, IEnumerable<JsonObject> rows)
    {
        var result = new List<JsonObject>();
        var accounts = rows.ToLookup(r => (r.Int("domain_id"), r.Text("run_id")));
        foreach (var source in sources)
        {
            long domain = source.Int("domain_id");
            var owners = new Dictionary<string, Dictionary<long, JsonObject>>(StringComparer.OrdinalIgnoreCase);
            bool complete = source.Text("section_status") == "complete";
            var seen = new HashSet<long>();
            foreach (var row in accounts[(domain, source.Text("run_id"))])
            {
                long id = row.Int("entity_id");
                if (id <= 0 || !seen.Add(id)) complete = false;
                if (row.Text("names") is not { } json) continue;
                if (JsonNode.Parse(json) is not JsonArray names) { complete = false; continue; }
                foreach (var item in names)
                {
                    if (item is not JsonValue value || !value.TryGetValue<string>(out var name) ||
                        string.IsNullOrWhiteSpace(name) || name.Length > 512 || name.Any(char.IsControl))
                    { complete = false; continue; }
                    if (!owners.TryGetValue(name, out var group)) owners[name] = group = [];
                    group[id] = row;
                }
            }
            var duplicates = owners.Where(entry => entry.Value.Count > 1).OrderBy(entry => entry.Key, StringComparer.OrdinalIgnoreCase).ToArray();
            int count = duplicates.Length;
            if (count == 0 && (!complete || owners.Count == 0 || seen.Count != source.Int("record_count"))) continue;
            bool many = duplicates.Any(entry => entry.Value.Count > 2);
            var nameForCommand = count == 1 && duplicates[0].Value.Values.All(o => !string.IsNullOrWhiteSpace(o.Text("entity_name")))
                && System.Text.RegularExpressions.Regex.IsMatch(duplicates[0].Key, @"\A[A-Za-z0-9_./:-]+\z") ? duplicates[0].Key : "<SPN>";
            var args = Obj(new { count, spn = count == 1 ? duplicates[0].Key : "", commandSpn = nameForCommand });
            var rowData = Obj(new
            {
                row_id = $"{domain}:domain.spn", control_id = "domain.spn", category = "policies",
                domain_id = domain, domain_name = source.Text("domain_name"), entity_name = source.Text("domain_name"),
                entity_type = "domain", source_section = "directory_accounts", observed_at_utc = source.Text("observed_at_utc"),
                qualification = count > 0 ? "failed" : "passed", actual_value = count, authority = "report_rule_v1",
                owners = duplicates.SelectMany(entry => entry.Value.Values.Select(owner => new
                {
                    spn = entry.Key, entity_id = owner.Int("entity_id"), entity_name = owner.Text("entity_name") is { } name
                        ? new string(name.Where(c => !char.IsControl(c)).Take(253).ToArray()) : null
                }))
            });
            AdInfrastructure.Describe(rowData, args, count == 0 ? "none" : (many ? "several" : "two") + (count == 1 ? "_one" : ""),
                count == 1 ? many ? "one_many" : "one" : "multiple", many || count > 1 ? "multiple" : "single");
            result.Add(rowData);
        }
        return result;
    }
}
