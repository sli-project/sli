using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Npgsql;
using Sli.Server.Ad;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Registry;
using static Sli.Server.Agents.SnapshotPublication.AdContextBundle;

namespace Sli.Server.Agents.SnapshotPublication;

public sealed record AdPreparedCycle(IReadOnlyDictionary<string, JsonObject> Bundles, JsonObject Computers);

public static class AdPublicationPreparation
{
    internal static readonly Dictionary<string, string[]> Sections = new() {
        ["ad_context_base"] = ["directory_accounts", "directory_group_graph", "directory_exact_logon"],
        ["ad_privileged_membership"] = ["privileged_membership"], ["ad_vpn_membership"] = ["vpn_membership"],
        ["ad_domain_posture"] = ["domain_posture"], ["ad_domain_health"] = ["domain_health"]
    };
    public static AdPreparedCycle Prepare(JsonObject policy, IReadOnlyDictionary<string, JsonObject> families)
    {
        ValidateFamilies(policy, families.Keys);
        var bundles = new Dictionary<string, JsonObject>(); var runs = new HashSet<string>(); string? observed = null;
        int count = 0; long bytes = 0;
        foreach (var (family, sections) in Sections) {
            if (!families.ContainsKey(family)) continue;
            var b = Normalize(families[family]);
            Require(Text(b["domain"]!["sid"]) == Text(policy["domain_sid"]) && Text(b["domain"]!["dns_name"]) == Text(policy["domain_dns"]));
            Require(b["sections"]!.AsArray().Select(s => Text(s!["name"])).SequenceEqual(sections) && runs.Add(Text(b["run_id"])));
            string stamp = Text(b["observed_at_utc"]); if (observed is not null && observed != stamp) throw new ProtocolException("agent_ad_observation_mismatch");
            observed = stamp; bundles[family] = b; count += b["records"]!.AsArray().Count; bytes += CanonicalJson.Length(families[family]);
        }
        var basis = bundles["ad_context_base"]; var baseSections = basis["sections"]!.AsArray().ToDictionary(s => Text(s!["name"]), s => s!.AsObject());
        bool targeted = policy["search_bases"]!.AsArray().Count > 0;
        if (targeted ? Text(basis["mode"]) != "targeted" : Text(basis["mode"]) is not ("full" or "reconcile")) throw new ProtocolException("agent_ad_base_incomplete");
        bool exact = policy["expensive_flags"]?["exact_last_logon"]?.GetValue<bool>() == true;
        if (Text(baseSections["directory_exact_logon"]["status"]) != (exact ? "complete" : "skipped")) throw new ProtocolException("agent_ad_exact_logon_incomplete");
        var quality = basis["records"]!.AsArray().Where(r => Text(r!["record_type"]) == "data_quality" && Optional(r["code"]) != "sensitive_fields_masked").ToArray();
        foreach (var (name, section) in baseSections) {
            string state = Text(section["status"]); string? error = Optional(section["error_code"]);
            if (name == "directory_exact_logon" && !exact) { state = "complete"; error = null; }
            bool passwordPartial = quality.Any(r => Text(r!["section"]) == name && Text(r["code"]) == "password_expiry_partial");
            if (name == "directory_accounts" && state == "partial") { if (error != "collection_incomplete" || !passwordPartial) throw new ProtocolException("agent_ad_base_incomplete"); }
            else if (state != "complete" || error is not null || name == "directory_accounts" && passwordPartial) throw new ProtocolException("agent_ad_base_incomplete");
        }
        foreach (var r in quality) {
            string code = Text(r!["code"]);
            if (code != "password_expiry_partial" && !Regex.IsMatch(code, @"\Atechnical_inventory_[a-z0-9][a-z0-9.-]{0,252}_(?:timeout|failed)\z")) throw new ProtocolException("agent_ad_base_incomplete");
        }
        string search = Text(basis["scope"]!["search_base"]), expected = targeted ? Text(policy["search_bases"]![0]) : string.Join(',', Text(policy["domain_dns"]).Split('.').Select(s => "DC=" + s));
        if (targeted && (policy["search_bases"]!.AsArray().Count != 1 || Text(policy["search_bases"]![0]) != search)) throw new ProtocolException("agent_ad_scope_incomplete");
        Require(UnicodeCaseFold.Fold(search) == UnicodeCaseFold.Fold(expected));
        foreach (var (family, b) in bundles) {
            Require(Text(b["scope"]!["search_base"]) == search);
            foreach (var (key, owner) in new[] { ("privileged_group_sids", "ad_privileged_membership"), ("vpn_group_sids", "ad_vpn_membership") }) Require(family == owner || b["scope"]![key]!.AsArray().Count == 0);
        }
        foreach (var (family, area, scopeKey) in new[] { ("ad_privileged_membership", "privileged", "privileged_group_sids"), ("ad_vpn_membership", "vpn", "vpn_group_sids") }) {
            var refs = policy["groups"]!.AsArray().Select(Text).Select(r => { var p = r.Split(':', 2); return (Area: p[0], Value: p.Length == 2 ? p[1] : "", Original: r); })
                .Where(r => area == "vpn" ? r.Area == "vpn" : r.Area != "vpn")
                .Select(r => r.Area is "vpn" or "privileged" ? r.Value : r.Original).Select(UnicodeCaseFold.Fold).ToHashSet();
            if (!bundles.TryGetValue(family, out var b)) continue;
            var records = b["records"]!.AsArray(); var groups = records.Where(r => Text(r!["record_type"]) == "entity" && Text(r["identity"]!["kind"]) == "ad_group").ToArray();
            bool Matches(JsonNode? g, string reference) => new[] { Optional(g!["identity"]!["object_sid"]) ?? "", Optional(g["attributes"]!["distinguished_name"]) ?? "" }.Select(UnicodeCaseFold.Fold).Contains(reference);
            var resolved = groups.Where(g => refs.Any(r => Matches(g, r))).Select(g => UnicodeCaseFold.Fold(Optional(g!["identity"]!["object_sid"]) ?? "")).ToHashSet();
            Require(resolved.SetEquals(b["scope"]![scopeKey]!.AsArray().Select(Text).Select(UnicodeCaseFold.Fold)));
            if (refs.Count > 0 && (Text(b["sections"]![0]!["status"]) != "complete" || refs.Any(r => !groups.Any(g => Matches(g, r))))) throw new ProtocolException("agent_ad_membership_incomplete");
            if (refs.Count == 0) Require(Text(b["sections"]![0]!["status"]) == "skipped" && records.Count == 0);
        }
        var computer = ComputersSnapshotValidation.Validate(families["computers_v6"]);
        Require(Text(computer["metadata"]!["domain"]) == Text(policy["domain_dns"]) && Text(computer["metadata"]!["completed_at"]) == observed && Text(computer["metadata"]!["search_base"]) == search && Text(computer["metadata"]!["collection_status"]) != "failed");
        var expectedComputers = basis["records"]!.AsArray().Where(r => Text(r!["record_type"]) == "entity" && Text(r["section"]) == "directory_accounts" && Text(r["identity"]!["kind"]) == "ad_computer").Select(r => Text(r!["identity"]!["object_guid"])).ToHashSet();
        Require(expectedComputers.SetEquals(computer["objects"]!.AsArray().Select(r => Text(r!["objectGuid"]))));
        if (count + computer["objects"]!.AsArray().Count > policy["max_objects"]!.GetValue<int>() || bytes > policy["max_bytes"]!.GetValue<long>()) throw new ProtocolException("agent_ad_size_limit");
        return new(bundles, computer);
    }

    // Resolve the sender with the registration tables under the ingress role. The publication
    // worker can read the accepted observations, but has no access to the registration audit.
    internal static async Task BindLocalHealthAsync(NpgsqlConnection db, NpgsqlTransaction tx, Guid agentId,
        JsonObject stored, JsonObject audit, JsonObject health, CancellationToken ct)
    {
        await using var command = AdContextStore.Command(db, tx, $"""
            select s.domain_id
            from public.sli_agents agent
            join public.sli_agent_module_bindings binding on binding.agent_id=agent.id
            cross join lateral jsonb_array_elements(agent.assigned_modules) assignment
            cross join lateral (select binding.source_name, {AdReportStore.RegisteredServerId} as server_id) registration
            cross join lateral (
                select min(server.id) as id from public.servers server where {AdReportStore.RegisteredDc} having count(*)=1
            ) dc
            join public.servers s on s.id=dc.id join public.domains d on d.id=s.domain_id
            where agent.id=@agent and agent.status='active' and not agent.rights_probe ? 'identity_conflict'
              and binding.module_id='sli.windows.ad-dc' and binding.source_instance_id=coalesce(agent.source_host_id,agent.host_id)::text
              and assignment->>'module_id'=binding.module_id and assignment->'enabled'='true'::jsonb
              and coalesce(assignment->'config'->>'policy_revision','1')=binding.policy_revision
              and d.domain_sid=@sid and not d.is_archived
              and lower(@host)=lower(coalesce(nullif(s.fqdn,''),case when strpos(s.hostname,'.')>0 then s.hostname else s.hostname||'.'||d.fqdn end))
            """, ("agent", agentId), ("sid", Text(health["domain_sid"])), ("host", Text(health["host"])));
        if (await command.ExecuteScalarAsync(ct) is not { } domain)
        {
            audit.Remove("dc_health");
            return;
        }
        health["domain_id"] = Convert.ToInt64(domain);
        // A new sample can arrive while the coordinator's chunks are in transit.
        var previous = stored["windows_audit"];
        if (previous?["dc_health"] is JsonObject prior && JsonNode.DeepEquals(previous["policy_revision"], audit["policy_revision"])
            && JsonNode.DeepEquals(prior["domain_id"], health["domain_id"]) && JsonNode.DeepEquals(prior["dc_id"], health["dc_id"]))
        {
            var earlier = JsonNode.DeepEquals(prior["checked_at"], health["checked_at"]) ? previous["previous_dc_health"] : prior;
            if (earlier is not null) audit["previous_dc_health"] = earlier.DeepClone();
        }
    }

    internal static async Task JoinLocalHealthAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonObject bundle, long domain, CancellationToken ct)
    {
        if (bundle["scope"]?["dc_enumeration_complete"]?.GetValue<bool>() != true) return;
        await using var command = AdContextStore.Command(db, tx, """
            select (windows_audit->'dc_health')::text, (windows_audit->'previous_dc_health')::text
            from public.sli_agents
            where status='active' and (machine_role is null or machine_role='domain_controller')
              and not rights_probe ? 'identity_conflict' and coalesce(collection_policy->>'state','active')='active'
              and applied_policy_revision=policy_revision and windows_audit->>'policy_revision'=policy_revision::text
              and windows_audit#>>'{dc_health,domain_id}'=@domain::text
            """, ("domain", domain));
        var reports = new List<JsonObject>();
        var observed = Iso8601.ParseUtc(Text(bundle["observed_at_utc"]));
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            var report = JsonNode.Parse(reader.GetString(0))!.AsObject();
            if (Iso8601.ParseUtc(Text(report["checked_at"])) > observed && !reader.IsDBNull(1))
                report = JsonNode.Parse(reader.GetString(1))!.AsObject();
            reports.Add(report);
        }
        JoinLocalHealth(bundle, reports);
    }

    internal static void JoinLocalHealth(JsonObject bundle, IEnumerable<JsonObject> reports)
    {
        var observed = Iso8601.ParseUtc(Text(bundle["observed_at_utc"]));
        var sid = Text(bundle["domain"]!["sid"]);
        var byId = reports.Where(r => r["domain_sid"]?.ToString() == sid)
            .ToLookup(r => r["dc_id"]?.ToString(), StringComparer.OrdinalIgnoreCase);
        string[] fields = ["services_state", "sysvol_state", "netlogon_state"];
        foreach (var record in bundle["records"]!.AsArray().OfType<JsonObject>())
        {
            if (record["identity"]?["kind"]?.ToString() != "ad_computer" || record["attributes"] is not JsonObject attrs
                || attrs["infrastructure_role"]?.ToString() != "domain_controller" || fields.All(f => attrs[f] is not null)) continue;
            var matches = byId[Text(record["identity"]!["object_guid"])]
                .Where(r => string.Equals(r["host"]?.ToString(), attrs["dns_host_name"]?.ToString(), StringComparison.OrdinalIgnoreCase)).ToArray();
            var errors = attrs["health_error_codes"] as JsonArray ?? new JsonArray();
            if (attrs["health_error_codes"] is null) attrs["health_error_codes"] = errors;
            if (matches.Length != 1)
            {
                errors.Add(matches.Length == 0 ? "dc_local_missing" : "dc_local_ambiguous");
                continue;
            }
            var sample = matches[0];
            // Use the DC audit freshness window at capture, never the publication wall clock.
            if (!Iso8601.TryParseUtc(sample["checked_at"]?.ToString(), out var at) || at > observed || observed - at > TimeSpan.FromMinutes(15))
            {
                errors.Add("dc_local_outside_interval");
                continue;
            }
            attrs["dc_local_checked_at"] = sample["checked_at"]!.DeepClone();
            foreach (var field in fields)
            {
                if (attrs[field] is not null) continue;
                var state = sample["checks"]?[field]?.ToString();
                if (state is "passed" or "failed") attrs[field] = state;
                if (state != "passed") errors.Add(field + (state == "failed" ? "_failed" : "_not_collected"));
            }
        }
        bundle.Remove("bundle_sha256");
        bundle["bundle_sha256"] = Convert.ToHexStringLower(GpoIdentityWriter.Hash(bundle, false));
    }

    internal static void ValidateFamilies(JsonObject policy, IEnumerable<string> families)
    {
        var supplied = families.ToHashSet(StringComparer.Ordinal);
        var assigned = new SnapshotPolicy(SnapshotPolicy.Ad, policy).Families;
        bool needsVpn = policy["groups"]!.AsArray().Select(Text).Any(group => group.StartsWith("vpn:", StringComparison.Ordinal));
        if (!supplied.SetEquals(assigned) || !SnapshotPolicy.AdFamilies.All(family =>
                supplied.Contains(family) || family == "ad_vpn_membership" && !needsVpn))
            throw new ProtocolException("agent_ad_required_families_missing");
    }
}
