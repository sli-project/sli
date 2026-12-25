using System.Globalization;
using System.Text.Json.Nodes;
using Sli.Server.Access;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.FileAudit;
using Sli.Server.Problems;
using Sli.Server.Semantic;

namespace Sli.Server.Reporting.V2;

public sealed partial class FileAuditReportReader
{
    private static JsonObject CatalogInventory(ReportQueryContext context, JsonArray roots, JsonObject? cursor)
    {
        // All roots have already passed the report scope and per-resource access checks.
        // The administration table only needs the current share and audit assignment.
        var previous = Text(cursor, "id");
        var limit = context.Paging.Limit;
        var page = roots.OfType<JsonObject>()
            .Select(root => (Id: ShareKey(root), Root: root))
            .Where(row => previous is null || StringComparer.Ordinal.Compare(row.Id, previous) > 0)
            .OrderBy(row => row.Id, StringComparer.Ordinal)
            .Take(limit + 1).ToArray();
        var items = new JsonArray();
        foreach (var (id, root) in page.Take(limit))
        {
            var item = new JsonObject { ["id"] = id };
            foreach (var field in new[] { "agent_id", "source_instance_id", "collection_scope_id", "path", "audit_state" })
                if (root[field] is { } value) item[field] = value.DeepClone();
            items.Add(item);
        }
        return new JsonObject
        {
            ["items"] = items,
            ["filtered_count"] = roots.Count,
            ["has_more"] = page.Length > limit,
            ["after"] = page.Length > limit ? new JsonObject { ["at"] = "1970-01-01T00:00:00Z", ["id"] = page[limit - 1].Id } : null,
            ["audit_resources"] = new JsonObject
            {
                ["servers"] = roots.Select(root => Text(root, "agent_id")).Distinct(StringComparer.Ordinal).Count(),
                ["audited"] = roots.Count(root => Text(root, "audit_state") is "enabled" or "verified"),
                ["shares"] = roots.Count,
            },
        };
    }

    internal const string CatalogAgentsSql = """
            with cached as materialized (
                select c.agent_id,c.source_id,c.cached_shares
                from public.sli_file_audit_smb_catalog c join public.sli_agents registered on registered.id=c.agent_id
                    and c.source_id=coalesce(registered.source_host_id,registered.host_id)::text
                where registered.status='active' and c.supported_until>clock_timestamp()
                    and c.cached_at is not null and jsonb_array_length(c.cached_shares)>0
                order by c.agent_id
                limit 1001
            ), selected as (
                select agent_id from cached
                union
                select agent_id from jsonb_to_recordset($1::jsonb) r(agent_id uuid)
            )
            select a.id::text as agent_id,c.source_id as source_instance_id,a.registration_host_name as source_name,
                a.policy_revision as audit_policy_revision,a.file_audit as audit, m.config as assigned,c.cached_shares,
                case when m.config is null and a.file_audit->>'may_own_audit'='true' and a.file_audit->'retired_apply' is null then (
                    select item->'config' from jsonb_array_elements(a.assigned_modules) item
                    where item->>'module_id'='sli.file-audit' and item->'enabled'='false'::jsonb
                        and coalesce(item#>>'{config,source_kind}','server')='server'
                    limit 1) end as held,
                jsonb_build_object('manage_windows_audit',a.collection_policy->'manage_windows_audit') ||
                    case when a.collection_policy ? 'dc_audit_groups' then jsonb_build_object(
                        'dc_audit_groups','[]'::jsonb,'dc_audit_consent_agent_id',a.collection_policy->'dc_audit_consent_agent_id')
                    else '{}'::jsonb end as management,
                case a.rights_probe->>'windows_product_type'
                    when 'WinNT' then true when 'ServerNT' then false when 'LanmanNT' then false
                    else coalesce(a.machine_role='workstation',false)
                end as workstation
            from selected join public.sli_agents a on a.id=selected.agent_id
            left join cached c on a.id=c.agent_id
            left join lateral (
                select item->'config' as config from jsonb_array_elements(a.assigned_modules) item
                where item->>'module_id'='sli.file-audit' and item->'enabled'='true'::jsonb
                    and coalesce(item#>>'{config,source_kind}','server')='server'
                limit 1
            ) m on true
            order by c.agent_id nulls last, a.id
            """;

    private sealed record CatalogControl(bool Management, int RestoreCount);

    // Keep consent and other assignments outside the report roots. Changing a selection rewrites
    // the agent's retained roots too, so the same scope checks as ChangeResources must hold.
    private static CatalogControl? CatalogControlFor(ReportQueryContext context, JsonObject server, string agent, string source)
    {
        var access = context.Access.Capabilities;
        if (context.Action != "view" || !(access.IsOwner || access.Decide("access.manage").Allowed)) return null;
        var audit = server["audit"];
        var request = audit?["request"];
        bool restoreOnly = Text(request?["command"], "action") == "restore" && Text(audit, "state") != "verified";
        if (audit?["retired_apply"] is not null || Text(request?["config"], "source_kind") == "workstation"
            || audit?["may_own_audit"]?.GetValue<bool>() == true && server["assigned"] is null && server["held"] is null
                && !restoreOnly) return null;
        var prior = restoreOnly ? request?["config"] : server["assigned"] ?? server["held"];
        foreach (var root in Array(prior?["roots"]))
        {
            string scope = Text(root, "collection_scope_id") ?? "";
            if (!FileAuditAccess.Allowed(access, context.Principal.Role, context.Principal.Type,
                    context.Principal.Id, agent, source, scope)
                || !Admitted(context, new JsonObject
                {
                    ["agent_id"] = agent, ["source_instance_id"] = source, ["collection_scope_id"] = scope,
                })) return null;
        }
        var control = AgentDcAuditConsent.Effective(new JsonObject
        {
            ["id"] = agent, ["collection_policy"] = server["management"]?.DeepClone(),
        });
        return new CatalogControl(control.Flag("manage_windows_audit"),
            restoreOnly ? Array(request?["command"]?["collection_scope_ids"]).Count : 0);
    }

    private static async Task<JsonArray> CatalogRootsAsync(ISemanticSession session, JsonArray configured,
        ReportQueryContext context, Dictionary<string, CatalogControl> controls, CancellationToken ct)
    {
        var agents = await session.QueryAsync(CatalogAgentsSql, ct, configured);
        var workstations = agents.OfType<JsonObject>().Where(row => row.Flag("workstation"))
            .Select(row => Text(row, "agent_id")).ToHashSet(StringComparer.Ordinal);
        var byAgent = configured.OfType<JsonObject>().ToLookup(row => (Text(row, "agent_id"), Text(row, "source_instance_id")));
        var matched = new HashSet<JsonObject>();
        var roots = new JsonArray();
        foreach (var server in agents.OfType<JsonObject>())
        {
            string agent = Text(server, "agent_id")!, source = Text(server, "source_instance_id")!;
            if (CatalogControlFor(context, server, agent, source) is { } control)
                controls[agent] = control;
            foreach (var share in Array(server["cached_shares"]).OfType<JsonObject>())
            {
                string name = Text(share, "Name")!, path = Text(share, "Path")!;
                if (FileAuditCatalog.IsAdministrativeShare(name, path)) continue;
                var previous = byAgent[(agent, source)].FirstOrDefault(root =>
                    string.Equals(Text(root, "share_name"), name, StringComparison.OrdinalIgnoreCase)
                    && string.Equals(Text(root, "path"), path, StringComparison.OrdinalIgnoreCase));
                if (previous is not null) matched.Add(previous);
                var root = previous?.Copy() ?? new JsonObject
                {
                    ["agent_id"] = agent, ["source_instance_id"] = source, ["source_kind"] = "server",
                    ["collection_scope_id"] = FileAuditCatalog.ScopeId(source, name, path),
                    ["share_name"] = name, ["path"] = path,
                };
                root["workstation"] = server.Flag("workstation") || Text(root, "source_kind") == "workstation";
                root["source_name"] = SourceName(previous) ?? Text(server, "source_name");
                ApplyAuditState(root, server);
                root["catalog_configured"] = previous is not null;
                roots.Add(root);
                if (roots.Count == 1001) return roots;
            }
        }
        foreach (var root in configured.OfType<JsonObject>())
        {
            if (matched.Contains(root)) continue;
            var copy = root.Copy();
            copy["workstation"] = workstations.Contains(Text(root, "agent_id")) || Text(root, "source_kind") == "workstation";
            // A deleted or removed share keeps its state and its turn-off.
            var server = agents.OfType<JsonObject>().FirstOrDefault(row => Text(row, "agent_id") == Text(root, "agent_id")
                && Text(row, "source_instance_id") == Text(root, "source_instance_id"));
            if (server is not null && !copy.Flag("workstation") && IsCurrentFolder(server, Text(root, "collection_scope_id")))
            {
                ApplyAuditState(copy, server);
                copy["catalog_configured"] = true;
            }
            roots.Add(copy);
            if (roots.Count == 1001) break;
        }
        return roots;
    }

    private static bool IsCurrentFolder(JsonObject server, string? scope) =>
        Array((server["assigned"] ?? server["held"])?["roots"]).Any(value => Text(value, "collection_scope_id") == scope)
        || Text(server["audit"]?["request"]?["command"], "action") == "restore" && Text(server["audit"], "state") != "verified"
            && Array(server["audit"]?["request"]?["command"]?["collection_scope_ids"]).Any(value => value?.ToString() == scope);

    private static void ApplyAuditState(JsonObject root, JsonObject server)
    {
        var scope = Text(root, "collection_scope_id")!;
        var audit = server["audit"];
        var command = audit?["request"]?["command"];
        bool selected = Array(command?["collection_scope_ids"]).Any(value => value?.ToString() == scope);
        bool held = Array(server["held"]?["roots"]).Any(value => Text(value, "collection_scope_id") == scope);
        bool assigned = held || Array(server["assigned"]?["roots"]).Any(value => Text(value, "collection_scope_id") == scope);
        var receipt = audit?["scopes"]?[scope];
        string? status = Text(receipt, "state");
        string? reason = Text(receipt, "reason_code");
        bool changing = selected && Text(command, "action") is "apply" or "restore";
        bool restoring = changing && Text(command, "action") == "restore";
        bool verified = Text(audit, "state") == "verified";
        // Once every folder of an apply has answered, a neighbour's failure no longer hides this one.
        bool confirmed = changing && !restoring && (verified || Text(audit, "state") != "pending" && status == "verified");
        var retained = audit?["permissions_retained"]?[scope];
        string auditState = "disabled";
        if (changing && !verified && !confirmed)
        {
            bool error = status is "failed" or "blocked" || status == "partial" &&
                (reason != "coverage_incomplete" || receipt?["inventory_pending"]?.GetValue<bool>() != true);
            auditState = error ? "error" : restoring ? "restoring" : "applying";
        }
        else if (assigned && (confirmed || retained is not null))
        {
            // A folder kept through another folder's turn-off may not be verified.
            bool unverified = !confirmed && Text(retained, "state") != "verified";
            auditState = unverified ? "error" : "enabled";
            if (unverified) reason ??= Text(retained, "reason_code");
        }
        // Nothing is collected while the module is off.
        if (held)
        {
            auditState = "error";
            reason = status == "verified" ? null : reason ?? Text(retained, "reason_code");
        }
        root["audit_state"] = auditState;
        root["audit_checked_at"] = (receipt?["observed_at_utc"] ?? retained?["observed_at_utc"])?.DeepClone();
        root["audit_reason"] = reason ?? (!assigned && auditState == "disabled" ? "policy_not_assigned" : null);
        root["audit_can_restore"] = assigned || restoring;
        if (restoring) root["audit_restore_selected"] = true;
        root["audit_policy_revision"] = server["audit_policy_revision"]?.DeepClone();
        root["catalog_checkable"] = server["assigned"] is null && audit?["retired_apply"] is null
            && audit?["may_own_audit"]?.GetValue<bool>() != true
            && Text(audit, "state") != "pending"
            && (command is null || Text(command, "action") == "check")
            && Text(audit?["request"]?["config"], "source_kind") != "workstation";
    }

    private static string? SourceName(JsonNode? root) =>
        Text(root, "source_name") is { Length: > 0 } name && !Guid.TryParse(name, out _)
        && name != Text(root, "source_instance_id") ? name[..Math.Min(name.Length, 256)] : null;

    // Accept a configured hostname only when it binds to a single active server.
    private const string DomainRootsSql = """
        select coalesce(jsonb_agg(root),'[]'::jsonb) as roots
        from jsonb_array_elements($1::jsonb) r(root)
        cross join lateral (
            select min(s.domain_id) as domain_id from public.servers s
            where s.is_active and (lower(s.hostname)=lower(root->>'source_name') or lower(s.fqdn)=lower(root->>'source_name'))
            having count(*)=1
        ) server where server.domain_id=$2
        """;

    // Older installations can still serve the report during a schema upgrade.
    private const string HistoricalReceiptSql = """
                select receipt.received_at
                from public.sli_agent_receipts receipt
                join public.sli_agent_packet_inbox inbox using(packet_id)
                where root->>'catalog_configured' is distinct from 'false'
                  and receipt.agent_id=registered.id and receipt.module_id='sli.file-audit'
                  and receipt.envelope->>'source_instance_id'=root->>'source_instance_id'
                  and inbox.imported_at is not null
                  and (exists(select 1 from jsonb_array_elements(inbox.event_rows) as e(observation)
                      where observation->>'collection_scope_id'=root->>'collection_scope_id'
                        and (lower(observation->>'path')=lower(root->>'path')
                            or starts_with(lower(observation->>'path'),rtrim(lower(root->>'path'),chr(92))||chr(92))))
                    or exists(select 1 from public.sli_agents a
                        cross join lateral jsonb_array_elements(a.file_audit#>'{request,config,roots}') c
                        where a.id=receipt.agent_id and a.file_audit#>>'{last_event,packet_id}'=inbox.packet_id::text
                          and a.file_audit#>>'{last_event,collection_scope_id}'=root->>'collection_scope_id'
                          and c->>'collection_scope_id'=root->>'collection_scope_id'
                          and c->>'path'=root->>'path' and c->>'share_name'=root->>'share_name'))
                order by receipt.sequence desc limit 1
            """;

    private const string RootReceiptSql = """
                select candidate.received_at
                from (
                    select p.sequence,p.received_at
                    from public.file_audit_root_receipts638 p
                    where p.agent_id=registered.id and p.source_instance_id=root->>'source_instance_id'
                      and p.collection_scope_id=root->>'collection_scope_id' and p.root_path=lower(root->>'path')
                    union all
                    select receipt.sequence,receipt.received_at
                    from public.sli_agent_receipts receipt
                    join public.sli_agent_packet_inbox inbox using(packet_id)
                    where receipt.packet_id=case when registered.file_audit#>>'{last_event,packet_id}'
                            ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                        then (registered.file_audit#>>'{last_event,packet_id}')::uuid end
                      and receipt.agent_id=registered.id and receipt.module_id='sli.file-audit'
                      and receipt.envelope->>'source_instance_id'=root->>'source_instance_id'
                      and inbox.imported_at is not null
                      and registered.file_audit#>>'{last_event,collection_scope_id}'=root->>'collection_scope_id'
                      and exists (select 1 from jsonb_array_elements(registered.file_audit#>'{request,config,roots}') c
                          where c->>'collection_scope_id'=root->>'collection_scope_id'
                            and c->>'path'=root->>'path' and c->>'share_name'=root->>'share_name')
                ) candidate
                where root->>'catalog_configured' is distinct from 'false'
                order by candidate.sequence desc limit 1
            """;

    internal static string ResourceAuditSql(bool rootReceipts) => $$"""
            select root->>'id' as id, accepted.received_at, agent.current_version, agent.check_version,
                   agent.check_revision, agent.check_state, agent.check_receipt,
                   case when registered.id is null then 'agent_unavailable' end as audit_issue
            from jsonb_array_elements($1::jsonb) as r(root)
            left join public.sli_agents registered on registered.id=(root->>'agent_id')::uuid
                and registered.status='active'
                and coalesce(registered.source_host_id,registered.host_id)::text=root->>'source_instance_id'
            left join lateral (
            {{(rootReceipts ? RootReceiptSql : HistoricalReceiptSql)}}
            ) accepted on true
            left join lateral (
                select a.rights_probe->>'agent_version' as current_version, scope->>'agent_version' as check_version,
                    case when configured.matches and a.file_audit->'retired_apply' is null
                        and a.file_audit->>'may_own_audit' is distinct from 'true'
                        and a.file_audit->>'state' is distinct from 'pending' then a.policy_revision end as check_revision,
                    case when configured.matches and selected.includes then a.file_audit->>'state' end as check_state,
                    case when configured.matches and selected.includes and scope ? 'state' then jsonb_build_object(
                        'state',scope->'state','reason_code',scope->'reason_code',
                        'observed_at',coalesce(scope->'observed_at_utc',a.file_audit->'reported_at')) end as check_receipt
                from public.sli_agents a
                cross join lateral (select a.file_audit->'scopes'->(root->>'collection_scope_id') as scope) s
                cross join lateral (select exists (
                    select 1 from jsonb_array_elements(a.file_audit#>'{request,config,roots}') c
                    where c->>'collection_scope_id'=root->>'collection_scope_id' and c->>'path'=root->>'path'
                        and c->>'share_name'=root->>'share_name') as matches) configured
                cross join lateral (select (a.file_audit#>'{request,command,collection_scope_ids}')
                    ? (root->>'collection_scope_id') as includes) selected
                where a.id=(root->>'agent_id')::uuid and a.status='active'
                  and coalesce(a.source_host_id,a.host_id)::text=root->>'source_instance_id'
                  and a.file_audit#>>'{request,command,action}'='check'
                  and coalesce(a.file_audit#>>'{request,config,source_kind}','server')='server'
                  and (configured.matches or (
                    a.file_audit#>>'{request,command,command_id}'=root#>>'{audit_receipt,command_id}'
                    and scope->>'receipt_id'=root#>>'{audit_receipt,receipt_id}'))
            ) agent on true
            """;

    private static async Task ResourceAuditAsync(ISemanticSession session, ReportQueryContext context, JsonArray rows,
        bool rootReceipts, CancellationToken ct)
    {
        if (rows.Count == 0) return;
        var receipts = await session.QueryAsync(ResourceAuditSql(rootReceipts), ct, rows);
        var byId = receipts.OfType<JsonObject>().ToDictionary(row => Text(row, "id")!);
        var capabilities = context.Access.Capabilities;
        bool manageAudit = context.Action == "view" && (capabilities.IsOwner || capabilities.Decide("access.manage").Allowed);
        foreach (var row in rows.OfType<JsonObject>())
        {
            if (!byId.TryGetValue(Text(row, "id")!, out var detail)) continue;
            if (detail["received_at"] is { } stamp) row["audit_received_at"] = stamp.DeepClone();
            if (detail["audit_issue"] is { } issue && Text(row, "audit_state") != "enabled")
                row["audit_reason"] = issue.DeepClone();
            if (manageAudit && detail["check_revision"] is { } revision
                && FileAuditAccess.Allowed(capabilities, context.Principal.Role, context.Principal.Type, context.Principal.Id,
                    Text(row, "agent_id")!, Text(row, "source_instance_id")!, Text(row, "collection_scope_id")!))
                row["check_revision"] = revision.DeepClone();
            var current = FileAuditResult.ReportedAgentVersion(Text(detail, "current_version"));
            var checkedWith = FileAuditResult.ReportedAgentVersion(Text(detail, "check_version"));
            if (detail["check_receipt"] is JsonObject latest && Text(latest, "observed_at") is not null)
                row["check_receipt"] = latest.DeepClone();
            if (Text(detail, "check_state") == "pending")
                row["check_pending"] = true;
            var receipt = (row["check_receipt"] ?? row["audit_receipt"]) as JsonObject;
            if (!(current >= FileAuditResult.MinimumNativeCheckVersion) && FileAuditResult.NativeUnavailable(receipt))
                receipt!["check_agent_requirement"] = FileAuditResult.CheckAgentRequirement(checkedWith ?? current);
        }
    }

    private static async Task<JsonObject> ReadScreenActions(ISemanticSession session, ReportQueryContext context, string tab,
        JsonObject options, Func<JsonObject, int, Task<JsonArray>> read, JsonObject? calendar, CancellationToken ct)
    {
        async Task<JsonObject> Read(JsonObject paging, int size)
        {
            var response = (await read(paging, size))[0]!["data"]!.AsObject();
            var rows = Array(response["items"]);
            if (tab == "out-of-hours" && calendar is null)
                foreach (var row in rows.OfType<JsonObject>())
                {
                    // Each outside-hours result refers to one stored action.
                    var action = Array(row["evidence"]).OfType<JsonObject>().FirstOrDefault();
                    foreach (string key in new[] { "path", "operation", "client_ip", "outcome", "access_mask", "denial_layer" })
                        if (action?[key] is { } value) row[key] = value.DeepClone();
                }
            foreach (var row in rows.OfType<JsonObject>())
            {
                var evidence = Array(row["evidence"]).OfType<JsonObject>();
                var source = evidence.FirstOrDefault(e => Text(e, "role") == "primary") ?? evidence.FirstOrDefault();
                if (row["event_code"] is null && source?["event_id"] is { } code)
                {
                    row["event_code"] = code.DeepClone();
                    row["journal"] = "Security";
                }
            }
            if (calendar is null) await ResolveSubjectsAsync(session, context, rows, ct);
            return response;
        }

        string? path = Text(context.Params, "path_search"), account = Text(context.Params, "account_search");
        bool changes = Text(context.Params, "activity") == "changes";
        if (path is null && account is null && !changes && calendar is null) return await Read(options, context.Paging.Limit);
        var zone = calendar is null ? null : WorkingTime.Validate(calendar);
        bool nested = context.Params.Text("include_nested", "true") == "true";

        // Screen searches filter retained rows across the window before applying the
        // visible cursor. The existing indexed reader pages the underlying rows.
        var scan = (JsonObject)options.DeepClone();
        scan.Remove("at"); scan.Remove("id");
        var matched = new JsonArray();
        long total = 0;
        bool hasMore = false;
        var start = Text(options, "at") is { } startText ? DateTimeOffset.Parse(startText, CultureInfo.InvariantCulture) : (DateTimeOffset?)null;
        do
        {
            ct.ThrowIfCancellationRequested();
            var page = await Read(scan, 200);
            if (page["service_filter_version"]?.GetValue<int>() != 1) return page;
            var eligible = new List<JsonObject>();
            foreach (var row in Array(page["items"]).OfType<JsonObject>())
            {
                if (changes && Text(row, "operation") is not ("write" or "rename")) continue;
                if (path is not null
                    && !MatchesPath(Text(row, "path"), path, nested) && !MatchesPath(Text(row, "old_path"), path, nested)) continue;
                if (calendar is not null)
                {
                    if (Text(row, "object_type") != "file" || Text(row, "outcome") != "success"
                        || Text(row, "operation") is not ("read" or "write" or "delete" or "rename")
                        || Text(row, "subject_sid") is not { Length: > 0 } sid
                        || Array(options["excluded_accounts"]).Any(value => string.Equals(value?.GetValue<string>(), sid, StringComparison.OrdinalIgnoreCase))
                        || !WorkingTime.Outside(Text(row, "observed_at")!, sid, calendar, zone!, out var local)) continue;
                    row.Remove("subject_entity_id");
                    row["details"] = new JsonObject { ["local_time"] = local, ["timezone"] = calendar["timezone"]?.DeepClone() };
                }
                eligible.Add(row);
            }
            if (calendar is not null && account is not null) await ResolveSubjectsAsync(session, context, eligible, ct);
            foreach (var row in eligible)
            {
                if (account is not null && !Contains(row, "subject_name", account) && !Contains(row, "subject_sid", account)) continue;
                total++;
                var at = DateTimeOffset.Parse(Text(row, "observed_at")!, CultureInfo.InvariantCulture);
                if (start.HasValue && (at > start || at == start && string.CompareOrdinal(Text(row, "id"), Text(options, "id")) >= 0)) continue;
                if (matched.Count < context.Paging.Limit) matched.Add(row.DeepClone());
                else hasMore = true;
            }
            if (!page.Flag("has_more") || page["after"] is not JsonObject next) break;
            scan["at"] = next["at"]?.DeepClone();
            scan["id"] = next["id"]?.DeepClone();
        } while (true);

        if (calendar is not null && account is null) await ResolveSubjectsAsync(session, context, matched, ct);
        var last = matched.Count == 0 ? null : matched[^1];
        return new JsonObject
        {
            ["service_filter_version"] = 1, ["items"] = matched, ["filtered_count"] = total,
            ["has_more"] = hasMore, ["after"] = hasMore ? new JsonObject { ["at"] = last!["observed_at"]?.DeepClone(), ["id"] = last["id"]?.DeepClone() } : null
        };
    }

    private static bool Contains(JsonObject row, string field, string needle) =>
        Text(row, field)?.Contains(needle, StringComparison.OrdinalIgnoreCase) == true;

    private static bool MatchesPath(string? value, string query, bool nested)
    {
        if (value is null) return false;
        value = value.Replace('/', '\\');
        query = query.Replace('/', '\\');
        if (!query.StartsWith(@"\\", StringComparison.Ordinal) && !(query.Length >= 3 && query[1] == ':' && query[2] == '\\'))
            return (nested ? value : value[(value.LastIndexOf('\\') + 1)..]).Contains(query, StringComparison.OrdinalIgnoreCase);
        query = query.TrimEnd('\\');
        return value.TrimEnd('\\').Equals(query, StringComparison.OrdinalIgnoreCase)
            || nested && value.StartsWith(query + "\\", StringComparison.OrdinalIgnoreCase);
    }

    private static async Task ResolveSubjectsAsync(ISemanticSession session, ReportQueryContext context, IEnumerable<JsonNode?> rows, CancellationToken ct)
    {
        bool english = Sli.Server.Domains.DomainHttp.SelectEnglish(context.Language);
        foreach (var row in rows.OfType<JsonObject>())
        {
            string? key = Text(row, "subject_sid") switch
            {
                "S-1-5-18" => "file-audit.screen.system",
                "S-1-5-19" => "file-audit.screen.local_service",
                "S-1-5-20" => "file-audit.screen.network_service",
                _ => null
            };
            if (key is not null) row["subject_name"] = ReportResult.Message(key, english)["text"]?.DeepClone();
        }
        var candidates = new JsonArray(rows.OfType<JsonObject>().Where(row => Text(row, "subject_sid")?.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) == true)
            .Select(row => (JsonNode)new JsonObject { ["id"] = row["id"]?.DeepClone(), ["sid"] = row["subject_sid"]?.DeepClone(),
                ["observed_at"] = row["observed_at"]?.DeepClone() }).ToArray());
        if (candidates.Count == 0) return;
        var names = await session.QueryAsync($"""
            select a.id,name.account,name.entity_id,name.domain_id
            from jsonb_to_recordset($1::jsonb) a(id text,sid text,observed_at timestamptz)
            cross join lateral ({FileAuditAdEnrichment.AccountAtSql}) name
            where name.account is not null
            """, ct, candidates);
        var byId = names.OfType<JsonObject>().ToDictionary(row => Text(row, "id")!);
        foreach (var row in rows.OfType<JsonObject>())
        {
            if (!byId.TryGetValue(Text(row, "id")!, out var subject) || Text(subject, "account") is not { } name)
                continue;
            row["subject_name"] = name[..Math.Min(name.Length, 256)];
            if (subject["entity_id"]?.GetValue<long>() is not { } entity || subject["domain_id"]?.GetValue<long>() is not { } domain)
                continue;
            IReadOnlyList<IReadOnlyList<AccessResource>> group = [[new("entity", entity) { DomainId = domain }]];
            if (context.Access.Capabilities.DecideForResourceGroups("field.identity_basic", group).Allowed)
                row["subject_entity_id"] = entity;
        }
    }

    private static async Task LinkActionProblemsAsync(ISemanticSession session, ReportQueryContext context, JsonArray rows,
        string tab, bool actionEpisodes, bool massEpisodes, CancellationToken ct)
    {
        if (context.Action != "view" || rows.Count == 0) return;
        long[]? domains;
        try { domains = new ProblemAccess(context.Access).Scope("security.queue").Domains(); }
        catch (ProblemException) { return; }
        var keys = new JsonArray();
        var memberRows = new List<JsonObject>();
        var groupByMember = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var row in rows.OfType<JsonObject>())
        {
            var id = Text(row, "id");
            if (id is null) continue;
            var references = Array(row["evidence"]).OfType<JsonObject>()
                .Select(e => Text(e, "reference"))
                .Where(reference => reference?.StartsWith("event_cold_facts:", StringComparison.Ordinal) == true)
                .Select(reference => long.TryParse(reference!.AsSpan("event_cold_facts:".Length), out long value) ? value : 0)
                .Where(value => value > 0).Distinct();
            foreach (long reference in references)
                keys.Add(new JsonObject { ["row_id"] = id, ["event_id"] = reference });
            if (tab == "out-of-hours" && !actionEpisodes) keys.Add(new JsonObject { ["row_id"] = id, ["fingerprint"] = "file-audit:" + id });
            var members = Array(row["member_actions"]);
            row.Remove("member_actions");
            if (actionEpisodes && Text(row, "record_unit") != "saved_event_group")
                foreach (var member in members.Count == 0 ? new JsonArray(id) : members)
                {
                    var action = member!.GetValue<string>();
                    groupByMember[action] = id;
                    memberRows.Add(new JsonObject { ["id"] = action, ["agent_id"] = row["agent_id"]?.DeepClone(),
                        ["source_instance_id"] = row["source_instance_id"]?.DeepClone(),
                        ["collection_scope_id"] = row["collection_scope_id"]?.DeepClone() });
                }
        }
        foreach (var batch in memberRows.Chunk(200))
        {
            var found = await session.QueryAsync("select row_id,finding_id from public.file_action_problems462($1::jsonb)", ct,
                new JsonArray(batch));
            foreach (var match in found)
                keys.Add(new JsonObject { ["row_id"] = groupByMember[Text(match, "row_id")!], ["finding_id"] = match!["finding_id"]!.DeepClone() });
        }
        if (keys.Count == 0 && !massEpisodes) return;
        if (massEpisodes)
        {
            var results = rows.OfType<JsonObject>().SelectMany(row =>
            {
                var merges = Array(row["mass_result_ids"]);
                row.Remove("mass_result_ids");
                return (merges.Count == 0 ? new JsonArray(row["id"]?.DeepClone()) : merges).Select(id => new JsonObject
                {
                    ["id"] = id?.DeepClone(), ["row_id"] = row["id"]?.DeepClone(), ["agent_id"] = row["agent_id"]?.DeepClone(),
                    ["source_instance_id"] = row["source_instance_id"]?.DeepClone(), ["collection_scope_id"] = row["collection_scope_id"]?.DeepClone(),
                });
            });
            foreach (var batch in results.Chunk(200))
            {
                var byResult = batch.ToDictionary(row => Text(row, "id")!, row => Text(row, "row_id")!);
                var found = await session.QueryAsync("select row_id,finding_id from public.file_mass_problem_links466($1::jsonb)", ct, new JsonArray(batch));
                foreach (var match in found)
                    keys.Add(new JsonObject { ["row_id"] = byResult[Text(match, "row_id")!], ["finding_id"] = match!["finding_id"]!.DeepClone() });
            }
        }
        if (keys.Count == 0) return;
        var problems = await session.QueryAsync($"""
            with keys as (select * from jsonb_to_recordset($1::jsonb) k(row_id text,event_id bigint,fingerprint text,finding_id bigint)),
            links as (
                select k.row_id,e.finding_id from keys k join public.finding_event_details337 e on e.event_db_id=k.event_id
                union all
                select k.row_id,f.id from keys k join public.findings_active f using(fingerprint)
                union all
                select row_id,finding_id from keys where finding_id is not null
            )
            select distinct on (row_id) row_id,findings.id as problem_id
            from links join public.findings_active findings on findings.id=links.finding_id
            where is_semantic_finding_published_v1(findings.id)
              and ($2::bigint[] is null or semantic_finding_in_domains_v265(findings.id,$2::bigint[]))
              and not ({ProblemRepository.Suppressed})
              and not exists(select 1 from semantic_suppressions risk where risk.finding_id=findings.id
                  and risk.kind='risk_acceptance' and risk.state='active' and risk.expires_at>statement_timestamp())
            order by row_id,case findings.severity when 'critical' then 0 when 'high' then 1 when 'medium' then 2 else 3 end,findings.id desc
            """, ct, keys, domains);
        var byId = problems.OfType<JsonObject>().ToDictionary(row => Text(row, "row_id")!);
        foreach (var row in rows.OfType<JsonObject>())
            if (byId.TryGetValue(Text(row, "id")!, out var problem)) row["problem_id"] = problem["problem_id"]?.DeepClone();
    }
}
