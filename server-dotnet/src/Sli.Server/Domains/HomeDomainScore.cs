using System.Text.Json.Nodes;
using Sli.Server.Access;
using Sli.Server.Ad;
using Sli.Server.Agents.Ingress;
using Sli.Server.Agents.SnapshotPublication;
using static Sli.Server.Domains.HomeJson;

namespace Sli.Server.Domains;

internal sealed class HomeDomainScore(HomeSummaryReaders reads)
{
    private static readonly string[] Sections = ["domain_posture", "domain_health"];
    private static readonly string[] Fields = ["identity_basic", "technical", "security"];
    private static readonly string[] CheckIds = ["domain.ldap_signing", "domain.ldap_channel_binding", "dc.advertising",
        "dc.connectivity", "dc.services", "dc.sysvol", "dc.netlogon", "dc.dns"];

    internal async Task<JsonObject> BuildAsync(HomeReport? report, HomeSummaryQuery query, CancellationToken ct)
    {
        if (report is null) return Object(new { state = "denied" });
        var grant = report.Grant;
        if (grant.Kind == DomainGrantKind.None || query.Domain is { } selected && !AllowsDomain(report, selected))
            return Object(new { state = "denied" });
        if (query.Domain is { } requested) grant = DomainGrant.Scoped([requested]);
        var domainRows = await reads.Read($"select * from ({DomainRepository.Selection}) domain where not domain.is_archived", ct,
            ("ids", grant.Kind == DomainGrantKind.All ? null : grant.DomainIds.ToArray()), ("installer_domain", WorkstationJournalAdmission.InstallerDomain));
        var candidates = domainRows.Select(row => (Id: row.Number("id"), Name: row.Text("fqdn")))
            .Where(item => AllowsDomain(report, item.Id))
            .ToArray();
        if (candidates.Length != 1)
            return Object(new { state = query.Domain.HasValue || candidates.Length == 0 ? "denied" : "select_domain" });
        var domain = candidates[0];

        bool history = query.Section == "score-history";
        var rows = await reads.Read(Sql(history), ct, ("domain", domain.Id), ("to", query.Now), ("sections", Sections));
        if (!report.Available()) return Object(new { state = "denied" });
        if (!history)
        {
            var result = Evaluate(query.Now, rows);
            return Object(new { state = result.Score.HasValue ? "available" : "incomplete", method = "ad-controls-v1",
                domain_id = domain.Id, domain_name = domain.Name, score = result.Score, checked_count = result.Checks.Count(c => c.State != "unknown"),
                expected_count = CheckIds.Length, observed_at = result.ObservedAt, ldap_controller = result.LdapController,
                controller_count = result.Controllers.Length,
                sources = result.Sources.Select(s => new { section = s.Section, state = s.State == "partial" ? "incomplete" : s.State }),
                checks = result.Checks.Select(CheckJson) });
        }

        return Object(new { state = "available", method = "ad-controls-v1", domain_id = domain.Id,
            points = Timeline(rows).Select(p => new { at = p.At, score = p.Score, connected = p.Connected, changed_checks = p.ChangedChecks?.Select(CheckJson) }) });
    }

    internal static bool AllowsDomain(HomeReport report, long domain)
    {
        if (report.Capabilities is not { } capabilities || !report.Fields([domain], Fields)) return false;
        if (capabilities.IsOwner) return true;
        IReadOnlyList<IReadOnlyList<AccessResource>> resources = [[new("domain", domain) { DomainId = domain }]];
        return Fields.All(field =>
        {
            string capability = "field." + field;
            // The snapshot cannot prove which server/channel authorization applies to each historical witness.
            return !capabilities.Policies.Any(policy => policy.CapabilityKey == capability && policy.Effect == "deny"
                    && policy.Valid && !policy.Global && policy.Scope.Text("kind") != "domain")
                && capabilities.DecideForResourceGroups(capability, resources).Allowed;
        });
    }

    internal async Task<JsonObject> WeeklyAsync(long domain, HomeWindow window, string zone, CancellationToken ct)
    {
        var rows = await reads.Read(Sql(true, weekly: true), ct, ("domain", domain), ("from", window.From.ToUniversalTime()),
            ("to", window.To.ToUniversalTime()), ("zone", zone), ("sections", Sections));
        var points = Timeline(rows);
        var observed = points.Where(point => point.Score.HasValue).ToArray();
        bool edgesCovered = points.Length > 0 && points[0].At - window.From <= TimeSpan.FromHours(24)
            && window.To - points[^1].At <= TimeSpan.FromHours(24);
        bool comparable = points.Length >= 2 && edgesCovered && points[0].Score.HasValue && points.Skip(1).All(point => point.Connected);
        return Object(new { state = observed.Length == 0 ? "missing" : comparable ? "available" : "partial",
            method = "ad-controls-v1", expected_count = CheckIds.Length,
            first = Observation(observed.FirstOrDefault()), last = Observation(observed.LastOrDefault()), observations = observed.Length,
            delta = comparable ? points[^1].Score - points[0].Score : null,
            changes = points.Where(p => p.ChangedChecks?.Length > 0).Select(p => new { at = p.At, checks = p.ChangedChecks!.Select(CheckJson) }),
            issues = points.Select(p => p.Issue).Append(edgesCovered ? null : "window_gap").Where(issue => issue is not null).Distinct() });
    }

    private static object CheckJson(Check check) => check.Reason is null
        ? new { key = check.Key, state = check.State }
        : new { key = check.Key, state = check.State, reason = check.Reason };
    private static object? Observation(TimelinePoint? point) => point is null ? null : new { at = point.At, score = point.Score };

    private sealed record TimelinePoint(DateTimeOffset At, int? Score, bool Connected, Check[]? ChangedChecks, string? Issue);

    private static TimelinePoint[] Timeline(IReadOnlyList<JsonObject> rows)
    {
        var points = new List<TimelinePoint>();
        Point? previous = null;
        foreach (var group in rows.Where(row => row.Stamp("at") is not null).GroupBy(row => row.Stamp("at")!.Value).OrderBy(group => group.Key))
        {
            var point = Evaluate(group.Key, group);
            string? issue = point.Score is null ? "incomplete_observation" : previous is null ? null
                : previous.Score is null ? "incomplete_observation" : point.At - previous.At > TimeSpan.FromHours(24) ? "observation_gap"
                : !point.Controllers.SequenceEqual(previous.Controllers) || !StringComparer.OrdinalIgnoreCase.Equals(point.LdapController, previous.LdapController)
                    ? "source_changed" : null;
            bool comparable = previous is not null && issue is null;
            points.Add(new(point.At, point.Score, comparable, comparable ? point.Checks.Zip(previous!.Checks)
                .Where(pair => pair.First.State != pair.Second.State).Select(pair => pair.First).ToArray() : null, issue));
            previous = point;
        }
        return points.ToArray();
    }

    private sealed record Source(string Section, string State);
    private sealed record Check(string Key, string State, string? Reason = null);
    private sealed record Point(DateTimeOffset At, DateTimeOffset? ObservedAt, string? LdapController, long[] Controllers,
        Source[] Sources, Check[] Checks, int? Score);

    private static bool ConfirmedControllers(JsonObject row)
    {
        if (row.Boolean("dc_enumeration_complete") != true || row["expected_dc_ids"] is not JsonArray { Count: > 0 and <= 64 } expected
            || row["entities"] is not JsonArray entities || expected.Count != entities.Count) return false;
        var stamp = Agents.SnapshotPublication.AdContextBundle.Utc(row["observed_at"]);
        var missing = new HashSet<Guid>();
        var controllers = new HashSet<long>();
        foreach (var id in expected)
            if (!Guid.TryParseExact(id?.ToString(), "D", out var guid) || guid == Guid.Empty || !missing.Add(guid)) return false;
        foreach (var entity in entities)
        {
            if (!controllers.Add(entity.Number("entity_id")) || entity.Text("record") is not { } json || JsonNode.Parse(json) is not JsonObject record
                || !Guid.TryParseExact(record["identity"].Text("object_guid"), "D", out var guid) || !missing.Remove(guid)
                || record["attributes"].Text("dc_diagnostic_source") != "windows_dc") return false;
            // Unchanged versions retain their original timestamp. Reconstruct the record hashed for this run.
            record["observed_at_utc"] = stamp;
            if (Convert.ToHexStringLower(GpoIdentityWriter.Hash(record, false)) != entity.Text("integrity")) return false;
        }
        return missing.Count == 0;
    }

    private static Point Evaluate(DateTimeOffset at, IEnumerable<JsonObject> rows)
    {
        var bySection = rows.ToDictionary(row => row.Text("section")!);
        var sources = Sections.Select(section => new Source(section, State(bySection.GetValueOrDefault(section)))).ToArray();
        string State(JsonObject? row)
        {
            if (row is null || row.Stamp("observed_at") is not { } observed) return "missing";
            bool partial = row.Text("section_status") == "partial";
            if (row.Text("run_status") != "completed" || (!partial && row.Text("section_status") != "complete")) return "incomplete";
            if (at - observed > TimeSpan.FromDays(1)) return "stale";
            if (row.Number("evidence_count") != row.Number("record_count") || row.Boolean("versions_unavailable") == true)
                return "evidence_missing";
            if (row.Text("section") == "domain_health" && (partial || row["dc_enumeration_complete"] is not null || row["expected_dc_ids"] is not null)
                && !ConfirmedControllers(row)) return "incomplete";
            return partial ? "partial" : "available";
        }

        JsonObject[] Entities(string section) => sources.Any(s => s.Section == section && s.State is "available" or "partial")
            ? (bySection[section]["entities"] as JsonArray ?? []).OfType<JsonObject>().ToArray() : [];

        var posture = Entities("domain_posture");
        var health = Entities("domain_health");
        var postureRecord = posture.Length == 1 ? JsonNode.Parse(posture[0].Text("record")!) : null;
        var domain = postureRecord?["attributes"];
        string? ldapController = domain.Text("ldap_policy_dc")?.Trim();
        int policyMatches = 0;
        int? policyBuild = null;
        var controllers = health.Select(row => row.Number("entity_id")).Order().ToArray();
        foreach (var entity in health)
        {
            var record = JsonNode.Parse(entity.Text("record")!)!;
            var attrs = record["attributes"]!.AsObject();
            if (!string.IsNullOrWhiteSpace(ldapController)
                && string.Equals(ldapController, attrs.Text("dns_host_name"), StringComparison.OrdinalIgnoreCase)
                && entity.Stamp("observed_at_utc") == posture[0].Stamp("observed_at_utc"))
            {
                policyMatches++;
                if (attrs["dc_patch"]?["build"] is JsonValue build && build.TryGetValue<int>(out var number))
                    policyBuild = number;
            }
            bool expired = attrs.ContainsKey("dc_local_checked_at") && (attrs.Stamp("dc_local_checked_at") is not { } local
                || local > entity.Stamp("observed_at_utc") || at - local > TimeSpan.FromDays(1));
            if (expired)
            {
                foreach (var field in new[] { "services_state", "sysvol_state", "netlogon_state" }) attrs[field] = null;
                entity["record"] = record.ToJsonString();
            }
        }
        // Microsoft Learn, "LDAP server channel binding token requirements", DC effective defaults.
        // Apply only to the scoring copy. Preserve the registry observation in the snapshot.
        if (policyMatches == 1 && domain!["ldap_channel_binding_requirement"] is null
            && domain["health_error_codes"] is JsonArray errors && errors.Count == 1
            && errors[0]?.ToString() == "ldap_channel_binding_absent")
        {
            string? effective = policyBuild switch
            {
                14393 or 17763 or 20348 => "never",
                26100 => "when_supported",
                _ => null
            };
            if (effective is not null)
            {
                domain["ldap_channel_binding_requirement"] = effective;
                posture[0]["record"] = postureRecord!.ToJsonString();
            }
        }
        var controls = AdInfrastructure.Compose([.. posture, .. health], new JsonObject());
        var checks = CheckIds.Select((id, index) =>
        {
            int expected = index < 2 ? string.IsNullOrWhiteSpace(ldapController) ? 0 : 1 : controllers.Length;
            var states = controls.Where(row => row.Text("control_id") == id).Select(row => row.Text("qualification")).ToArray();
            var state = expected == 0 || states.Length != expected || states.Any(state => state is not ("passed" or "failed"))
                ? "unknown" : states.Contains("failed") ? "failed" : "passed";
            if (id != "domain.ldap_channel_binding" || expected == 0 || state != "unknown") return new Check(id, state);
            var errors = domain?["health_error_codes"] as JsonArray;
            string? reason = errors?.Select(error => error?.ToString()).FirstOrDefault(code => code is
                "ldap_channel_binding_absent" or "ldap_channel_binding_unreadable" or
                "ldap_channel_binding_invalid_type" or "ldap_channel_binding_out_of_range");
            return new Check(id, state, reason ?? "not_received");
        }).ToArray();
        int? score = checks.All(check => check.State != "unknown")
            ? (int)Math.Round(100.0 * checks.Count(check => check.State == "passed") / CheckIds.Length, MidpointRounding.AwayFromZero) : null;
        var observed = bySection.Values.Select(row => row.Stamp("observed_at")).Min();
        return new(at, observed, ldapController, controllers, sources, checks, score);
    }

    private static string Sql(bool history, bool weekly = false) => $$$"""
        with points as materialized (
            {{{(history ? $$"""
            select distinct on (date_trunc('day',r.observed_at_utc,{{(weekly ? "@zone" : "'UTC'")}})) r.observed_at_utc as at
            from public.ad_context_runs r where r.domain_id=@domain and {{(weekly ? "r.observed_at_utc>=@from and r.observed_at_utc<@to" : "r.observed_at_utc>@to-interval '30 days' and r.observed_at_utc<=@to")}}
              and exists(select 1 from public.ad_context_sections s where s.run_id=r.run_id and s.section_name=any(@sections))
            order by date_trunc('day',r.observed_at_utc,{{(weekly ? "@zone" : "'UTC'")}}),r.observed_at_utc desc
            """ : "select @to::timestamptz as at")}}}
        ), inputs as materialized (
            select point.at,expected.section,r.run_id,r.observed_at_utc,r.status,r.section_status,r.record_count,r.scope_json
            from points point cross join unnest(@sections::text[]) expected(section)
            left join lateral (
                select r.run_id,r.observed_at_utc,r.status,s.status as section_status,s.record_count,r.scope_json
                from public.ad_context_runs r join public.ad_context_sections s using(run_id)
                where r.domain_id=@domain and r.observed_at_utc<=point.at and s.section_name=expected.section
                order by r.observed_at_utc desc,r.created_at desc,r.run_id desc limit 1
            ) r on true
        ), selected_runs as materialized (
            select distinct run_id,section,observed_at_utc from inputs where status='completed'
              and section_status in ('complete','partial')
              and observed_at_utc>=at-interval '24 hours'
        ), evidence as materialized (
            select picked.run_id,picked.section,count(e.id) as evidence_count,
                count(e.id) filter (where e.evidence_type='entity_observation'
                    and starts_with(e.locator_json->>'record_key','ad-infrastructure:ad_computer:')) as controller_evidence_count
            from selected_runs picked left join public.ad_context_evidence e on e.source_run_id=picked.run_id
              and e.locator_json->>'section'=picked.section and e.observed_at_utc=picked.observed_at_utc
            group by picked.run_id,picked.section
        ), versions as materialized (
            select entity.id,kind.value as entity_type,entity.display_name,v.attributes_json,v.source_section,
                v.source_run_id,v.valid_from_utc,v.valid_to_utc,v.last_observed_at_utc
            from public.storage_v2_entity_type kind
            join public.entities_v2 entity on entity.domain_id=@domain and entity.entity_type_id=kind.id
            join public.ad_context_entity_versions v on v.entity_id=entity.id
            where ((kind.value='domain' and v.source_section='domain_posture')
                  or (kind.value='ad_computer' and v.source_section='domain_health'
                    and v.attributes_json#>>'{attributes,infrastructure_role}'='domain_controller'))
              and v.valid_from_utc<=@to
              and (v.valid_to_utc is null or v.valid_to_utc>={{{(weekly ? "@from-interval '24 hours'" : history ? "@to-interval '31 days'" : "@to-interval '24 hours'")}}})
              and exists(select 1 from selected_runs picked where picked.section=v.source_section)
        ), observations as materialized (
            select picked.run_id,picked.section,
                v.id,v.entity_type,v.display_name,v.attributes_json,e.observed_at_utc as observed_at,encode(e.integrity_sha256,'hex') as integrity
            from selected_runs picked join versions v on picked.section=v.source_section
            join public.ad_context_evidence e on e.evidence_key='adctx:'||picked.run_id::text||':'||(v.attributes_json->>'record_key')
              and e.source_run_id=picked.run_id and e.evidence_type='entity_observation'
              and e.locator_json->>'section'=picked.section and e.observed_at_utc=picked.observed_at_utc
              and e.locator_json->>'record_key'=v.attributes_json->>'record_key'
            where v.valid_from_utc<=e.observed_at_utc and v.last_observed_at_utc>=e.observed_at_utc
              and (v.valid_to_utc is null or v.valid_to_utc>e.observed_at_utc or v.source_run_id=picked.run_id)
        ), records as (
            select run_id,section,count(*) as entity_count,count(distinct id) as unique_count,jsonb_agg(jsonb_build_object('entity_id',id,'entity_type',entity_type,'display_name',display_name,
                'domain_id',@domain,'source_section',section,'observed_at_utc',observed_at,'record',attributes_json::text,'integrity',integrity) order by id) as entities
            from observations group by run_id,section
        )
        select input.at,input.section,input.observed_at_utc as observed_at,input.status as run_status,input.section_status,input.record_count,
            input.scope_json->'expected_dc_ids' as expected_dc_ids,input.scope_json->'dc_enumeration_complete' as dc_enumeration_complete,
            evidence.evidence_count,records.entities,
            input.section='domain_health' and (evidence.controller_evidence_count<>coalesce(records.entity_count,0)
                or records.entity_count<>records.unique_count) as versions_unavailable
        from inputs input left join evidence using(run_id,section) left join records using(run_id,section)
        order by input.at,input.section
        """;
}
