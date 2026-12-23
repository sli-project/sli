using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Entities;
using Sli.Server.Storage.EventReports;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Ad;

internal static class AdDcHygiene
{
    internal static async Task AddAsync(NpgsqlConnection db, List<JsonObject> rows, AdV2Request request,
        IConfiguration configuration, CancellationToken ct)
    {
        if (rows.Any(row => row.Text("entity_type") == "domain"))
        {
            // RID 502 survives a rename. A different account named krbtgt is not the ticket account.
            var passwords = await AdJson.ReadAsync(db, """
                select distinct on (e.domain_id) e.domain_id, e.id as account_id, v.last_observed_at_utc as observed, v.valid_to_utc is null as current_account,
                       v.attributes_json#>>'{attributes,password_last_set_utc}' as changed
                from ad_context_entity_versions v join entities_v2 e on e.id=v.entity_id
                join storage_v2_entity_type t on t.id=e.entity_type_id and t.value='ad_user'
                join ad_context_runs r on r.run_id=v.source_run_id and r.domain_id=e.domain_id and r.status='completed'
                where e.domain_id=any($1) and v.source_section='directory_accounts'
                  and ((v.valid_to_utc is null and entity_v2_is_active(e.id)) or
                       (v.valid_to_utc is not null and v.last_observed_at_utc between now()-interval '31 days' and now()
                        and v.attributes_json#>>'{identity,object_sid}' like '%-502'))
                  and (v.attributes_json#>>'{identity,object_sid}' like '%-502'
                    or (v.attributes_json#>>'{identity,object_sid}' is null
                      and lower(v.attributes_json#>>'{attributes,sam_account_name}')='krbtgt'))
                order by e.domain_id, current_account desc, v.last_observed_at_utc desc, v.id desc
                """, ct, request.Domains);
            foreach (var domain in rows.Where(row => row.Text("entity_type") == "domain"))
            {
                var password = passwords.FirstOrDefault(p => p.Int("domain_id") == domain.Int("domain_id"));
                domain["krbtgt_account_id"] = password?["account_id"]?.DeepClone();
                if (password?["current_account"]?.GetValue<bool>() != true) password = null;
                Set(domain, "krbtgt_password_days", JsonValue.Create(PasswordDays(password)), password?["observed"]);
            }
        }

        if (request.Access is null || !rows.Any(row => row.Text("entity_type") == "ad_computer")) return;
        var sources = await AdAuditSources.ResolveAsync(db, request, "System", ct);
        var visible = sources.Active.Intersect(sources.Named).Intersect(sources.Technical).ToArray();
        if (visible.Length == 0) return;
        // 7040 changes startup type. Only 7036 reports the runtime state.
        var services = await AdJson.ReadAsync(db, $"""
            select distinct on (s.id, known) s.id as server_id, s.domain_id, e.id as event_row_id,
                   coalesce(lower(e.fields->>'State') in ('running','работает','запущена','запущено','4',
                       'stopped','остановлена','остановлено','1'),false) as known, coalesce(nullif(s.fqdn,''),s.hostname) as controller,
                   e.time_created_utc as observed, e.event_id, e.fields->>'State' as state
            from ({EntityShortSql.Source("$1", daily:false)}) e
            join servers s on s.id=e.server_id and s.domain_id=e.domain_id and s.role='domain_controller'
            where e.server_id=any($2) and e.event_id=7036 and e.channel='System'
              and lower(e.provider_name)='service control manager' and e.time_created_utc between now()-interval '31 days' and now()
              and e.method->'$origin'->>'plugin_id'='sli.windows.ad-dc'
              and lower(e.fields->>'ServiceName') in ('spooler','print spooler','диспетчер печати','Диспетчер печати')
            order by s.id, known, e.time_created_utc desc, e.id desc
            """, ct, EventReadService.ShortBoundary(configuration), visible);
        AddServices(rows, services);
    }

    internal static int? PasswordDays(JsonObject? password) =>
        AdInventoryRows.Date(password?["observed"]) is { } at &&
        AdInventoryRows.Age(password?["changed"], at) is int days && days >= 0 ? days : null;

    internal static void AddServices(IEnumerable<JsonObject> rows, List<JsonObject> services)
    {
        static string Host(string name, string domain) =>
            (name.Contains('.') ? name : $"{name}.{domain}").TrimEnd('.');
        foreach (var dc in rows.Where(row => row.Text("entity_type") == "ad_computer" && row.Text("source_section") == "domain_health"))
        {
            var attrs = JsonNode.Parse(dc.Text("record")!)!["attributes"];
            if (attrs.Text("infrastructure_role") != "domain_controller" || dc.Text("domain_name") is not { } domain ||
                (attrs.Text("dns_host_name") ?? dc.Text("display_name")) is not { } name) continue;
            var matches = services.Where(row => row.Int("domain_id") == dc.Int("domain_id") &&
                row.Text("controller") is { } host && Host(host, domain).Equals(Host(name, domain), StringComparison.OrdinalIgnoreCase)).ToArray();
            var ordered = matches.Select(row => row.Int("server_id")).Distinct().Count() == 1
                ? matches.OrderByDescending(row => AdInventoryRows.Date(row["observed"])).ThenByDescending(row => row.Int("event_row_id")).ToArray() : [];
            var service = ordered.FirstOrDefault();
            static string? State(JsonObject? service) => service.Int("event_id") != 7036 ? null : service.Text("state")?.ToLowerInvariant() switch
            {
                "running" or "работает" or "запущена" or "запущено" or "4" => "running",
                "stopped" or "остановлена" or "остановлено" or "1" => "stopped",
                _ => null
            };
            var state = State(service);
            if (state is null && ordered.Length == 2 && State(ordered[1]) is { } previous)
                dc["previous_spooler"] = Obj(new { previous_json = JsonValue.Create(previous)!.ToJsonString(),
                    previous_at_utc = ordered[1]["observed"] });
            Set(dc, "spooler_state", JsonValue.Create(state), service?["observed"]);
        }
    }

    private static void Set(JsonObject row, string field, JsonNode? value, JsonNode? observed)
    {
        var record = JsonNode.Parse(row.Text("record")!)!;
        record["attributes"]![field] = value;
        row["record"] = record.ToJsonString();
        row[field + "_at"] = observed?.DeepClone();
    }
}
