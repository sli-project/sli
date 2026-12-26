using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Sli.Server.Access;
using Sli.Server.Infrastructure;
using Sli.Server.Problems;
using Sli.Server.Semantic;

namespace Sli.Server.Reporting.V2;

public interface ISecurityProblemEvidence
{
    Task<JsonObject> PageAsync(ReportQueryContext context, long finding, JsonObject? cursor, CancellationToken ct);
}
public sealed class SecurityProblemEvidence(ISemanticDatabase database) : ISecurityProblemEvidence
{
    // Keep the first event and one successful logon visible ahead of the
    // remaining sample. Each lookup can stop on its own index.
    internal const string CorePageSql = """
        with finding as (
            select rule_code in ('semantic.qw.password-brute-force','semantic.qw.password-spray') as password
            from findings_active where id=$1
        ), first_event as materialized (
            select e.*,2 as priority from finding_event_details337 e where finding_id=$1
            order by time_created_utc,event_db_id,evidence_role limit 1
        ), first_success as materialized (
            select e.*,3 as priority from finding_event_details337 e
            where finding_id=$1 and event_id=4624 and (select password from finding)
            order by event_db_id,time_created_utc,evidence_role limit 1
        ), featured as materialized (
            select * from first_event
            union all
            select * from first_success s where not exists (
                select 1 from first_event f where (f.time_created_utc,f.event_db_id,f.evidence_role)
                    =(s.time_created_utc,s.event_db_id,s.evidence_role))
        ), page as materialized (
            select * from featured where priority>$8
            union all
            (select e.*,4 as priority from finding_event_details337 e where finding_id=$1
             and (e.time_created_utc,e.event_db_id,e.evidence_role)>
                 (coalesce($4::timestamptz,'-infinity'::timestamptz),$2,$5::text)
             and not exists (select 1 from featured f where (f.time_created_utc,f.event_db_id,f.evidence_role)
                 =(e.time_created_utc,e.event_db_id,e.evidence_role))
             order by time_created_utc,event_db_id,evidence_role limit $3)
        )
        """ + CoreProjection + """

        order by e.priority,e.time_created_utc,e.event_db_id,e.evidence_role limit $3
        """;

    private const string LegacyCorePageSql = """
        with finding as (
            select rule_code in ('semantic.qw.password-brute-force','semantic.qw.password-spray') as password
            from findings_active where id=$1
        ), page as materialized (
            select e.*,ordering.priority from finding_event_details337 e cross join finding
            cross join lateral (select case when $8::int>=0 and finding.password and e.event_id=4624 then 0
                when $8::int>=0 then 1 else -1 end as priority) ordering
            where e.finding_id=$1
              and (ordering.priority>$8 or ordering.priority=$8 and (e.event_db_id>$2 or e.event_db_id=$2 and $4::timestamptz is not null
                and (e.time_created_utc,e.evidence_role collate "C")>($4::timestamptz,$5::text collate "C")))
            order by ordering.priority,e.event_db_id,e.time_created_utc,e.evidence_role collate "C" limit $3
        )
        """ + CoreProjection + """

        order by e.priority,e.event_db_id,e.time_created_utc,e.evidence_role collate "C" limit $3
        """;

    private const string CoreProjection = """

        select e.event_db_id as evidence_id,e.event_db_id,e.event_id,e.channel,e.time_created_utc,
               e.event_record_id,e.hostname,e.evidence_role,e.note,e.priority,
               (exists(select 1 from public.event_hot h where h.event_id=e.event_db_id and h.time_created_utc=e.time_created_utc)
                or exists(select 1 from public.event_cold_facts f where f.event_id=e.event_db_id and f.time_created_utc=e.time_created_utc))
                    as event_link_available,
               case when $6::boolean then e.domain_id end as account_domain,
               case when $6::boolean and not audit_event.policy then case when e.event_id in (4728,4729,4732,4733,4756,4757)
                   then e.subject_user_sid else e.target_user_sid end end as account_sid,
               case when $6::boolean and e.event_id=4776 and e.channel='Security'
                   and e.identity_provider='Microsoft-Windows-Security-Auditing'
                   and exists(select 1 from servers s where s.id=e.server_id and s.domain_id=e.domain_id and s.role='domain_controller')
                   then left(nullif(nullif(btrim(e.target_user_name),''),'-'),256)
               end as account_sam,
               case when e.channel is not null and e.identity_provider is not null and e.event_id is not null
                   then concat(left(e.channel,128),':',left(e.identity_provider,128),':',e.event_id,'.title')
               end as event_title_code,
               audit_event.policy as audit_actor,
               case when $6::boolean and $7::boolean and audit_event.policy
                   then left(e.subject_domain_name,256) end as audit_actor_domain,
               case when $6::boolean then left(case when audit_event.policy or e.event_id in (4728,4729,4732,4733,4756,4757)
                   then e.subject_user_name
                   when finding.password then nullif(nullif(e.target_user_name,''),'-')
                   else coalesce(nullif(nullif(e.target_user_name,''),'-'),e.subject_user_name)
               end,256) end as account,
               left(coalesce(nullif(nullif(nullif(btrim(audit.fields->>'SubcategoryGuid'),''),'-'),'—'),
                   nullif(nullif(nullif(btrim(audit.fields->>'audit_subcategory_guid'),''),'-'),'—')),512) as subcategory_guid,
               left(coalesce(nullif(nullif(nullif(btrim(audit.fields->>'AuditPolicyChanges'),''),'-'),'—'),
                   nullif(nullif(nullif(btrim(audit.fields->>'audit_policy_changes'),''),'-'),'—')),512) as observed_value,
               case when $7::boolean then left(coalesce(
                   (select btrim(value) from unnest(array[
                       e.ip_address,copy.fields->>'IpAddress',copy.fields->>'ClientAddress',e.workstation_name,
                       copy.method#>>'{$principals,Workstation}',copy.method#>>'{$principals,WorkstationName}',
                       copy.fields->>'Workstation',copy.fields->>'WorkstationName',copy.source
                   ]) with ordinality as source(value,ordinal)
                   where btrim(value) not in ('','-','—') order by ordinal limit 1),
                   case when not finding.password then e.hostname end),256) end as source
        from page e cross join finding
        cross join lateral (select (e.event_id=4719 and e.channel='Security'
            and e.identity_provider='Microsoft-Windows-Security-Auditing') is true as policy) audit_event
        left join finding_event_copies337 copy on $7::boolean and e.event_id in (4624,4625,4776)
            and (copy.finding_id,copy.time_created_utc,copy.event_id,copy.evidence_role)
                =(e.finding_id,e.time_created_utc,e.event_db_id,e.evidence_role)
        left join finding_event_copies337 audit on $7::boolean and audit_event.policy
            and (audit.finding_id,audit.time_created_utc,audit.event_id,audit.evidence_role)
                =(e.finding_id,e.time_created_utc,e.event_db_id,e.evidence_role)
        """;

    public async Task<JsonObject> PageAsync(ReportQueryContext c, long finding, JsonObject? cursor, CancellationToken ct) {
        int limit = Math.Clamp(c.Paging.Limit, 1, 200);
        string? watermark = null; JsonObject? position = null; long after = 0;
        DateTimeOffset? afterTime=null; string? afterRole=null;
        int afterPriority = -2;
        if (cursor is not null) {
            if (cursor["version"]?.ToString() == "2") {
                if (cursor.Count != 3 || cursor["position"] is not JsonObject p || p.Count != 2 || !p.ContainsKey("native_key") || p["storage_kind"]?.ToString() is not ("core_event" or "file_audit_snapshot")) throw new ReportRequestException("invalid_cursor");
                string kind = p.Text("storage_kind"), key = p.Text("native_key");
                if(kind=="core_event") {
                    try {
                        var parts=JsonNode.Parse(key)!.AsArray();
                        if(parts.Count is not (3 or 4)||parts[0]!.GetValue<long>()<=0||!DateTimeOffset.TryParse(parts[1]!.GetValue<string>(),CultureInfo.InvariantCulture,DateTimeStyles.None,out var time)) throw new FormatException();
                        after=parts[0]!.GetValue<long>();afterTime=time;afterRole=parts[2]!.GetValue<string>();
                        afterPriority = parts.Count == 3 ? -1 : parts[3]!.GetValue<int>();
                        if (afterPriority is < -1 or > 4) throw new FormatException();
                    }
                    catch(Exception e) when(e is System.Text.Json.JsonException or InvalidOperationException or FormatException or NullReferenceException) { throw new ReportRequestException("invalid_cursor"); }
                }
                else if (!Regex.IsMatch(key,"\\A[a-f0-9]{64}\\z")) throw new ReportRequestException("invalid_cursor");
                position = p; watermark = cursor["watermark"]?.ToString();
                if (watermark is null || !DateTimeOffset.TryParse(watermark, CultureInfo.InvariantCulture, DateTimeStyles.None, out _)) throw new ReportRequestException("invalid_cursor");
            } else {
                // Old positions identify a retired link row, not a copied event.
                throw new ReportRequestException("invalid_cursor");
            }
        }
        await using var session = await database.OpenAsync(false, ct);
        Task<JsonArray> Rows(string sql, params object?[] values) => session.QueryAsync(sql, ct, values);
        watermark ??= (await Rows("select clock_timestamp()::text as watermark"))[0]!["watermark"]!.ToString();
        var allowed = new JsonArray();
        bool fullEvidence = c.FieldAccess(["security", "raw_evidence", "identity_basic", "technical"]);
        if (fullEvidence) {
            var resources = (await Rows("select public.read_file_acl_finding_resources_v265($1::bigint,$2::bigint[]) as resources", finding, c.DomainIds))[0]!["resources"] as JsonArray ?? [];
            if (resources.Count > 128) throw new ReportRequestException("file_audit_access_denied", 403);
            foreach (var resource in resources.OfType<JsonObject>()) {
                string agent = resource.Text("agent_id"), source = resource.Text("source_instance_id"), collection = resource.Text("collection_scope_id");
                if (new[] { agent, source, collection }.Any(s => string.IsNullOrWhiteSpace(s) || s.Length > 256)) continue;
                var group = new AccessResource("plugin") { PluginId = "sli.file-audit", DeviceId = agent, SourceInstanceId = source, CollectionScopeId = collection };
                if (c.Access.Capabilities.DecideForResourceGroups(c.Action == "export" ? "file-audit.export" : "file-audit.view", [[group]]).Allowed) allowed.Add(resource.DeepClone());
            }
        }
        // Copies have source-event time, not insertion time. Do not hide a copy
        // because the source clock was ahead of the server clock.
        long coreCount = (await Rows("select count(*) as total from (select 1 from finding_event_details337 where finding_id=$1 limit 10001) counted", finding))[0]!["total"]!.GetValue<long>();
        var core = new JsonArray();
        bool legacyOrder = afterPriority is >= -1 and <= 1;
        if (position is null || position.Text("storage_kind") == "core_event") core = await Rows(
            legacyOrder ? LegacyCorePageSql : CorePageSql,
            finding, after, limit + 1, legacyOrder || afterPriority == 4 ? afterTime : null, afterRole,
            c.FieldAccess(["security", "raw_evidence", "identity_basic"]),
            c.FieldAccess(["security", "raw_evidence", "technical"]), afterPriority);
        var native = new JsonObject { ["items"] = new JsonArray(), ["total"] = 0, ["has_more"] = false };
        if (allowed.Count > 0) native = (await Rows("select public.read_file_acl_finding_evidence($1::bigint,$2::jsonb,$3::text,$4::integer,$5::timestamptz,$6::bigint[]) as evidence", finding, allowed, position?.Text("storage_kind") == "file_audit_snapshot" ? position.Text("native_key") : null, core.Count > limit ? 1 : limit, watermark, c.DomainIds))[0]!["evidence"]!.DeepClone().AsObject();
        var accountRequests = new JsonArray();
        for (int index = 0; index < core.Count; index++)
        {
            var row = core[index]!.AsObject();
            var sid = ProblemRepository.Sid(row.Text("account_sid"));
            var sam = row.Text("account_sam");
            if ((sid is not null || sam.Length > 0) && row["account_domain"] is { } domain && row["time_created_utc"] is { } at)
                accountRequests.Add(new JsonObject { ["request_index"] = index, ["domain_id"] = domain.DeepClone(),
                    ["sid"] = sid?.ToLowerInvariant(), ["sam"] = sid is null ? sam : null, ["at_utc"] = at.DeepClone() });
        }
        var accountLabels = accountRequests.Count == 0 ? new JsonArray() : await Rows(
            ProblemRepository.IdentityLabelsSql.Replace("@requests", "$1", StringComparison.Ordinal), accountRequests);
        var labels = accountLabels.OfType<JsonObject>().GroupBy(label => label["request_index"]!.GetValue<int>())
            .Where(matches => matches.Count() == 1).ToDictionary(matches => matches.Key, matches => matches.Single().Text("label"));
        for (int index = 0; index < core.Count; index++)
        {
            var row = core[index]!.AsObject();
            row["storage_kind"] = "core_event";
            row["_native_key"] = new JsonArray(row["event_db_id"]!.DeepClone(), row["time_created_utc"]?.DeepClone(),
                row["evidence_role"]?.DeepClone(), row["priority"]?.DeepClone()).ToJsonString();
            string account = row.Text("account");
            string? display = ProblemPresentation.DisplayAccount(labels.GetValueOrDefault(index) ?? account, c.Language);
            if (row.Flag("audit_actor"))
            {
                // Use the actor as recorded, never a target or a directory label shared by different principals.
                if (c.DomainIds is not null && (row["account_domain"] is not { } domainId
                    || !c.DomainIds.Contains(domainId.GetValue<long>()))) display = null;
                string domain = row.Text("audit_actor_domain").Trim();
                if (fullEvidence && display is not null && display == account.Trim() && !display.Contains('\\')
                    && domain.Length > 0 && !domain.Contains('\\') && domain.Length + display.Length < 256
                    && ProblemPresentation.DisplayAccount(domain, c.Language) == domain)
                    display = domain + "\\" + display;
            }
            else if (account.Length > 0 && display != account) row["account_raw"] = account;
            row["account"] = display;
            row.Remove("audit_actor");
            row.Remove("audit_actor_domain");
            row.Remove("priority");
            row.Remove("account_sid");
            row.Remove("account_sam");
            row.Remove("account_domain");
            if (row["subcategory_guid"] is null) row.Remove("subcategory_guid");
            if (row["observed_value"] is null) row.Remove("observed_value");
        }
        var combined = core.Concat(native["items"]!.AsArray()).OfType<JsonObject>().ToArray(); var items = new JsonArray(); int bytes = 0; JsonObject? next = null;
        foreach (var row in combined) {
            int size = Encoding.UTF8.GetByteCount(row.ToJsonString()); if (items.Count >= limit || bytes + size > 4194304) break;
            var clean = row.DeepClone().AsObject(); string key = clean.Text("_native_key"); clean.Remove("_native_key"); items.Add(clean); bytes += size;
            next = new() { ["storage_kind"] = clean["storage_kind"]!.DeepClone(), ["native_key"] = key };
        }
        long? nativeCount = long.TryParse(native["total"]?.ToString(), out long total) ? total : null;
        long? count = nativeCount.HasValue && coreCount <= 10000 && coreCount + nativeCount <= 10000 ? coreCount + nativeCount : null;
        bool more = combined.Length > items.Count || native.Flag("has_more");
        var result = new JsonObject { ["items"] = items, ["total"] = count, ["has_more"] = more, ["watermark"] = watermark, ["next_position"] = more ? next : null };
        if (count is null) result["total_lower_bound"] = coreCount + (nativeCount ?? (long.TryParse(native["total_lower_bound"]?.ToString(), out long lower) ? lower : 0));
        await session.CommitAsync(ct); return result;
    }
}
