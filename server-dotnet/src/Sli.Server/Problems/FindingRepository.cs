using System.Data;
using System.Globalization;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Agents.FileAudit;
using Sli.Server.Agents.Ingress;
using Sli.Server.Storage.Direct;

namespace Sli.Server.Problems;

public sealed partial class ProblemRepository
{
    public async Task<JsonObject> LegacyFindingsAsync(string query, int limit, CancellationToken ct)
    {
        await using var db = await connections.OpenAsync(ct); await using var tx = await db.BeginTransactionAsync(ct);
        await Execute(tx, "set transaction read only; set local jit=off", new(), ct);
        var rows = await Rows(tx, """
            select * from findings_active where lower(coalesce(title,'')) like lower(@q) or lower(coalesce(actor,'')) like lower(@q)
              or lower(coalesce(target,'')) like lower(@q) or lower(coalesce(source,'')) like lower(@q) or lower(coalesce(summary,'')) like lower(@q)
            order by case severity when 'critical' then 1 when 'high' then 2 when 'medium' then 3 when 'low' then 4 else 5 end,
              coalesce(last_seen_utc,updated_at::text) desc limit @limit
            """, new() { ["q"] = "%" + query + "%", ["limit"] = Math.Clamp(limit, 1, 1000) }, ct);
        foreach (var row in rows.OfType<JsonObject>()) NormalizeSeenTimes(row);
        var summary = await Rows(tx, "select severity,status,count(*) as count from findings_active group by severity,status", null, ct);
        await AttachDetails(tx, rows, ct);
        await AttachAdwsFacts(tx, rows.OfType<JsonObject>().ToArray(), ct);
        await AttachKerberosFacts(tx, rows.OfType<JsonObject>().ToArray(), ct);
        var refresh = await Sli.Server.Legacy.LegacyFindings.ReadStatusAsync((sql,token) => Rows(tx,sql,null,token),ct);
        await tx.CommitAsync(ct);
        return new() { ["generated_at_utc"] = clock.GetUtcNow(), ["status"] = "ok", ["backend"] = "postgres", ["items"] = rows, ["summary"] = summary,
            ["filters"] = new JsonObject { ["status"] = null, ["severity"] = null, ["q"] = query, ["limit"] = limit, ["refresh"] = false }, ["refresh_result"] = null, ["refresh_status"] = refresh?.DeepClone(),
            ["lifecycle"] = System.Text.Json.JsonSerializer.SerializeToNode(new { valid_statuses = FindingStatusInput.Statuses, allowed_transitions = FindingStatusInput.Transitions }), ["limitations"] = new JsonArray() };
    }
    public async Task<JsonObject> StatusAsync(long id, FindingStatusInput input, string actor, CancellationToken ct)
    {
        await using var db = await connections.OpenAsync(ct); await using var tx = await db.BeginTransactionAsync(ct);
        var args = new Dictionary<string, object?> { ["id"] = id };
        var current = await One(tx, "select * from findings where id=@id for update", args, ct)
            ?? throw new ProblemException("not_found", 404, $"Finding {id} was not found");
        var change = input.Apply(current);
        args["status"] = input.Status; args["assignee"] = change.Assignee; args["reason"] = change.Reason;
        args["closed"] = input.Status == "closed" ? current["closed_at"]?.ToString() ?? ProblemJson.Iso(clock.GetUtcNow()) : null;
        var updated = await Returning(tx, """
            update findings set status=@status,assigned_to=@assignee,status_reason=@reason,closed_at=@closed::timestamptz,updated_at=now()
            where id=@id returning to_jsonb(findings.*)
            """, args, ct) ?? throw new InvalidOperationException("finding_update_missing");
        NormalizeSeenTimes(updated);
        if (change.Audit)
        {
            args["old"] = ProblemJson.Text(current["status"]) is { Length: > 0 } old ? old : "new";
            args["actor"] = actor.Trim();
            args["note"] = input.Status == "closed" && !input.ReasonSupplied ? null : input.Note ?? change.Reason;
            await Execute(tx, """
                insert into finding_status_history(finding_id,old_status,new_status,changed_by,note)
                values(@id,@old,@status,@actor,@note)
                """, args, ct);
            await JournalDecisionAsync(tx, input.JournalActor ?? new("", 0, "", Username: actor),
                current, (string)args["old"]!, input.Status, change.Assignee,
                input.Note is not null || change.Reason != current["status_reason"]?.ToString(), null, null, null, ct);
        }
        updated["status_history"] = await Rows(tx, "select id,finding_id,old_status,new_status,changed_at,changed_by,note from finding_status_history where finding_id=@id order by id desc limit 50", args, ct);
        await tx.CommitAsync(ct);
        return new() { ["status"] = "ok", ["backend"] = "postgres", ["changed"] = change.Changed, ["finding"] = updated };
    }
    private static void NormalizeSeenTimes(JsonObject finding)
    {
        foreach (string field in new[] { "first_seen_utc", "last_seen_utc" })
            if (finding[field] is JsonValue value && DateTimeOffset.TryParse(value.ToString(), CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal, out var timestamp))
                finding[field] = ProblemJson.Iso(timestamp);
    }
    private static Task<JsonArray> AuditRows(NpgsqlTransaction tx, long id, long? before, bool page, CancellationToken ct) => Rows(tx, """
        select id,action,actor,occurred_at,details from semantic_control_audit
        where details->'rule'->>'kind'='risk_acceptance' and details->'rule'->>'finding_id'=@finding
          and (@before::bigint is null or id<@before::bigint) order by id desc limit
        """ + (page ? " 51" : " 50"), new() { ["finding"] = id.ToString(CultureInfo.InvariantCulture), ["before"] = before }, ct);
    public async Task<JsonObject> RiskAsync(long id, RiskInput input, CancellationToken ct)
    {
        await using var db = await connections.OpenAsync(ct); await using var tx = await db.BeginTransactionAsync(ct);
        var args = new Dictionary<string, object?> { ["finding"] = id, ["actor"] = input.Actor };
        JsonObject? row;
        if (input.Action == "create")
        {
            // Keep the expiry trigger's suppression-before-finding lock order.
            await Execute(tx, """
                update semantic_suppressions set state='expired',changed_by='system:expiry'
                where finding_id=@finding and kind='risk_acceptance' and state='active' and expires_at<=clock_timestamp()
                """, args, ct);
            var finding = await One(tx, "select id,rule_code from findings where id=@finding and is_semantic_finding_published_v1(id) for update", args, ct)
                ?? throw new ProblemException("not_found", 404);
            args["responsible"] = input.Responsible;
            if (await One(tx, "select id from auth_users where id=@responsible and is_active=true for share", args, ct) is null) throw new ProblemException("responsible_not_found");
            if (await One(tx, "select id from semantic_suppressions where finding_id=@finding and kind='risk_acceptance' and state='active'", args, ct) is not null)
                throw new ProblemException("risk_already_accepted", 409);
            args["expiry"] = input.Expires; args["rule"] = ProblemJson.Text(finding["rule_code"]); args["scope"] = id.ToString(CultureInfo.InvariantCulture); args["reason"] = input.Reason;
            row = await Returning(tx, """
                with decision as materialized (select @expiry::timestamptz as expiry,clock_timestamp() as at)
                insert into semantic_suppressions(semantic_type,scope_kind,scope_value,kind,finding_id,responsible_user_id,reason,expires_at,created_at,created_by)
                select @rule,'finding',@scope,'risk_acceptance',@finding,@responsible,@reason,expiry,at,@actor from decision
                where expiry>at and expiry<=at+interval '2160 hours' returning to_jsonb(semantic_suppressions.*)
                """, args, ct) ?? throw new ProblemException("invalid_expiry");
        }
        else
        {
            args["acceptance"] = input.Id;
            row = await Returning(tx, """
                update semantic_suppressions set state='revoked',changed_by=@actor
                where finding_id=@finding and id=@acceptance and kind='risk_acceptance' and state='active'
                  and expires_at>clock_timestamp() returning to_jsonb(semantic_suppressions.*)
                """, args, ct) ?? throw new ProblemException("risk_not_active", 409);
        }
        // The existing semantic_suppressions_audit trigger snapshots the entire
        // decision and its actor in this same transaction.
        var audit = await AuditRows(tx, id, null, false, ct); await tx.CommitAsync(ct);
        return new() { ["status"] = "ok", ["acceptance"] = row, ["risk_audit"] = audit };
    }
    public async Task<JsonObject> ResponsiblesAsync(CancellationToken ct)
    {
        await using var db = await connections.OpenAsync(ct); await using var tx = await db.BeginTransactionAsync(ct);
        var rows = await Rows(tx, """
            select u.id,u.username from auth_users u
            where u.is_active and not u.is_service and u.role in ('admin','operator')
              and not exists (select 1 from auth_api_keys k where k.report_subject_id=u.id)
            order by lower(u.username),u.id limit 500
            """, null, ct);
        await tx.CommitAsync(ct); return new() { ["items"] = rows };
    }
    public async Task<JsonObject> RiskAuditAsync(long id, long? before, CancellationToken ct)
    {
        await using var db = await connections.OpenAsync(ct); await using var tx = await db.BeginTransactionAsync(ct);
        var rows = await AuditRows(tx, id, before, true, ct); bool more = rows.Count > 50;
        if (more) rows.RemoveAt(50); await tx.CommitAsync(ct); return new() { ["items"] = rows, ["has_more"] = more };
    }

    internal const string EffectiveStatus = "case when risk.state='active' and risk.expires_at<=statement_timestamp() then case when coalesce(findings.repeat_count,0)>0 then 'repeated' else 'new' end else findings.status end";
    internal const string Accepted = "coalesce(risk.state='active' and risk.expires_at>statement_timestamp(),false)";
    // Most rules have no active exception. Only classify event witnesses when
    // a rule can actually suppress this finding; the authoritative check still
    // decides domain/subject coverage for every matching exception.
    internal const string Suppressed = """
        case when exists(select 1 from semantic_suppressions active_rule
            where active_rule.kind='suppression' and active_rule.state='active'
              and active_rule.expires_at>statement_timestamp() and active_rule.semantic_type=findings.rule_code)
        then semantic_finding_suppressed_v160(findings.id,findings.rule_code) else false end
        """;
    internal const string QueueSuppressed = """
        case when (findings.id,findings.rule_code) in (
            select copy.finding_id,rule.semantic_type from semantic_suppressions rule
            join finding_event_copies337 copy on copy.domain_id=rule.domain_id
                and left(copy.method#>>'{$principals,SubjectUserSid}',256)=left(rule.scope_value,256)
                and copy.method#>>'{$principals,SubjectUserSid}'=rule.scope_value
            where rule.kind='suppression' and rule.state='active' and rule.expires_at>statement_timestamp()
                and rule.scope_kind='subject_sid'
            union
            select copy.finding_id,rule.semantic_type from semantic_suppressions rule
            join finding_event_copies337 copy on copy.domain_id=rule.domain_id and copy.event_kind=4719
            where rule.kind='suppression' and rule.state='active' and rule.expires_at>statement_timestamp()
                and rule.scope_kind='bucket')
        then case when exists (
            -- Every retained copy must establish the same subject and domain as the active rule.
            select 1 from semantic_suppressions rule
            where rule.kind='suppression' and rule.state='active' and rule.expires_at>statement_timestamp()
                and rule.semantic_type=findings.rule_code and rule.scope_kind='subject_sid'
                and (select coalesce(bool_and(copy.domain_id=rule.domain_id
                    and copy.subject_user_sid is not distinct from rule.scope_value),false)
                    from finding_event_details337 copy where copy.finding_id=findings.id)
        ) then true else semantic_finding_suppressed_v160(findings.id,findings.rule_code) end else false end
        """;
    internal const string BuiltInWindowsTask = """
        case when findings.rule_code='semantic.security.dc_scheduled_task_created' then coalesce((
            select count(distinct copy.event_id)=findings.evidence_count and bool_and(coalesce(
                copy.event_kind=4698 and copy.method->>'$channel'='Security'
                and copy.method->>'$provider'='Microsoft-Windows-Security-Auditing'
                and starts_with(lower(btrim(coalesce(nullif(copy.fields->>'TaskName',''),copy.fields->>'TaskNamePath'))),
                    chr(92)||'microsoft'||chr(92)||'windows'||chr(92))
                and lower(btrim(coalesce(copy.method#>>'{$principals,SubjectUserName}',copy.fields->>'SubjectUserName')))=
                    lower(split_part(server.hostname,'.',1))||'$'
                and server.role='domain_controller',false))
            from finding_event_copies337 copy
            left join servers server on server.id::text=copy.method->>'$server_id' and server.domain_id=copy.domain_id
            where copy.finding_id=findings.id
            having count(*)>0
        ),false) else false end
        """;
    internal const string QueueWorkMem = "work_mem='8MB'";
    private const string Population = "from findings_active findings";
    private const string PageRisk = """
         left join lateral (
            select s.*,u.username as responsible_username from semantic_suppressions s join auth_users u on u.id=s.responsible_user_id
            where s.finding_id=findings.id and s.kind='risk_acceptance' order by s.id desc limit 1
        ) risk on true
        """;
    private const string OpenCondition = $"({EffectiveStatus}) in ('new','confirmed','repeated','active','review') and not ({Accepted})";
    private const string ExcludeDeferred = "not exists(select 1 from finding_queue_deferrals deferred where deferred.finding_id=findings.id and deferred.until_at>statement_timestamp() and findings.status in ('new','confirmed','repeated'))";
    // The object reports use the queue's individual open findings, including work in progress.
    internal const string OpenObjectFindings = $"""
        select linked.entity_id,findings.id,findings.title,findings.severity,({EffectiveStatus}) as status,
            findings.summary,findings.why_it_matters,findings.recommended_action,findings.last_seen_utc,findings.last_evidence_event_id
        {Population}
        join finding_entities linked on linked.finding_id=findings.id
        join entities_v2_active entity on entity.id=linked.entity_id
        {PageRisk}
        where {OpenCondition} and {ExcludeDeferred}
          and is_semantic_finding_published_v1(findings.id)
          and semantic_finding_in_domains_v265(findings.id,array[entity.domain_id::bigint])
          and not semantic_finding_suppressed_v160(findings.id,findings.rule_code)
          and not ({BuiltInWindowsTask})
        """;
    private const string QueueRisk = """
         left join (
            select distinct on (s.finding_id) s.finding_id,s.state,s.expires_at
            from semantic_suppressions s join auth_users u on u.id=s.responsible_user_id
            where s.kind='risk_acceptance' order by s.finding_id,s.id desc
        ) risk on risk.finding_id=findings.id
        """;
    private const string QueueEvidence = " left join problem_queue_evidence443 witnesses on witnesses.finding_id=findings.id";
    private const string QueueExternal = " left join problem_queue_external443 external_evidence on external_evidence.finding_id=findings.id";
    private static string QueueState(string status) =>
        $"case ({status}) when 'deferred' then 'deferred' when 'active' then 'active' when 'review' then 'active' when 'closed' then 'resolved' when 'false_positive' then 'resolved' else 'open' end";
    private static bool RequiresGroupMembers(FindingQuery query) =>
        query.Cohort is {} value && ProblemCohorts.Parse(value)[0]?.ToString() is "group" or "password-source" or "password-account-minute" or "password-guess-address";
    private static bool IsQueueList(FindingQuery query) =>
        query.QueueList && query.QueueView is not null && query.ClosedFrom is null && query.ClosedTo is null
            && (query.Cohort is null || RequiresGroupMembers(query));
    private static bool CanReadStoredRows(FindingQuery query) =>
        query.QueueList && query.QueueView is not null && (query.Cohort is null ||
            ProblemCohorts.Parse(query.Cohort)[0]?.ToString() is "group" or "finding" or "rule-object" or "rule-source" or
                "rule-entity" or "password" or "password-source" or "password-account-minute" or "password-guess-address");
    // Events of a folded line that belong to the period: only its members active in a column of the chart count,
    // each once. A line of merged password facts sums their attempts. Any other password line shows the facts of one
    // member, chosen in the same order as the queue chooses them.
    private static string GroupEvents(bool queueRead)
    {
        string members = queueRead ? "queue_group_members" : "queue_population";
        string facts = queueRead ? "member.facts" : "member.member_facts";
        string occurrences = queueRead ? "member.occurrences" : "member.member_occurrences";
        string severity = queueRead ? "member.severity_label" : "member.member_severity";
        string seen = queueRead ? "member.last_seen_utc" : "member.activity_last";
        string kind = queueRead ? "member.problem_cohort::jsonb->>0" : "null::text";
        return $"""
            , group_events as (
                select id,case
                    when bool_or(merged) then
                        case when count(facts->>'attempts')=count(*) then sum((facts->>'attempts')::bigint) end
                    when (array_agg(facts order by place))[1] is not null then
                        ((array_agg(facts order by place))[1]->>'attempts')::bigint
                    else sum(occurrences) end as total
                from (
                    select active.id,chosen.facts,{occurrences} as occurrences,
                        coalesce({kind} in ('password-source','password-guess-address'),false) as merged,
                        row_number() over (partition by active.id order by
                            coalesce(member.rule_code='semantic.qw.password-brute-force'
                                and chosen.facts->>'password_success'='true',false) desc,
                            case when {kind}='password-account-minute' then {(queueRead ? "member.status_rank" : "0")} end,
                            case {severity} when 'critical' then 1 when 'high' then 2
                                when 'medium' then 3 when 'low' then 4 else 5 end,
                            case when {kind}='password-account-minute' then {(queueRead ? "member.account_source" : "false")} end desc,
                            {seen} desc,member.id desc) as place
                    from (select distinct id,member_id from active_members) active
                    join {members} member on member.id=active.member_id
                    cross join lateral (select case when member.rule_code in
                        ('semantic.qw.password-brute-force','semantic.qw.password-spray') then {facts} end as facts) chosen
                ) member_values
                group by id
            )
            """;
    }
    private const string PromotedSeverity = """
        case when findings.rule_code in ('semantic.qw.account-decoy','semantic.qw.file-decoy')
            or (findings.rule_code in ('semantic.qw.password-brute-force','semantic.qw.password-spray')
                and exists(select 1 from finding_event_details337 e where e.finding_id=findings.id and e.event_id=4624))
        then 'critical' else findings.severity end
        """;
    private static string JsonArrayOrEmpty(string value) =>
        $"case when jsonb_typeof({value})='array' then {value} else '[]'::jsonb end";

    private static string PasswordAddresses(string facts, string aliases) =>
        JsonArrayOrEmpty($"coalesce(nullif({facts}->'address_members','null'::jsonb),nullif({facts}->'addresses','null'::jsonb),{aliases}->'addresses')");

    // Resolve the representative before ranking the top five, using the same inputs as the queue page.
    private static string PasswordOrigin(string facts, string aliases, string source) => $"""
        coalesce((
            select case when ip <<= '::ffff:0:0/96'::inet then host('0.0.0.0'::inet + (ip - '::ffff:0:0'::inet))
                else host(ip) end
            from jsonb_array_elements_text({PasswordAddresses(facts, aliases)} || jsonb_build_array(
                {facts}->>'source',case when {facts}->>'source_attack' is distinct from 'true'
                    and {facts}->>'guess_address_group' is distinct from 'true' then {source} end))
                with ordinality candidate(address,position)
            cross join lateral (select case when address ~ '[.:]' and address !~ '/' and pg_input_is_valid(address,'inet')
                then address::inet end as ip) parsed
            where ip not in ('0.0.0.0','::','::1') and not ip <<= '127.0.0.0/8'::inet
            order by position limit 1),
            (select left(trim(label),256) from (values
                (1,case when {facts}->>'version' is not null then {facts}->>'workstation' end),
                (2,case when {facts}->>'campaign'='true' and {facts}->'address_count' > '1'::jsonb then null
                    else coalesce({facts}->>'source',{source}) end)
            ) fallback(priority,label)
            where trim(label) not in ('','-','—') and trim(label) !~* '^(sid:|S-1-|[0-9]+$)'
            order by priority limit 1))
        """;

    // Keep the Home caller signature without selecting a retired event source.
    internal static (string Page, string Summary, Dictionary<string, object?> Arguments) FindingsQueries(FindingQuery query, bool populationOnly = false, bool shortEvents = true, bool usePasswordProjection = false, bool useQueueRead = false, bool useStoredRows = false, bool trend = false, bool countedAttempts = false)
    {
        useStoredRows &= CanReadStoredRows(query);
        useQueueRead = useStoredRows || useQueueRead && IsQueueList(query);
        var args = new Dictionary<string, object?>();
        string effectiveStatus = query.QueueView is null ? EffectiveStatus : $"case when d.until_at>statement_timestamp() and findings.status in ('new','confirmed','repeated') then 'deferred' else ({EffectiveStatus}) end";
        string queueState = QueueState(effectiveStatus);
        string presentationSeverity = useStoredRows ? "findings.filter_severity" : $"({PromotedSeverity})";
        bool groupMembers = RequiresGroupMembers(query);
        var reference = groupMembers && ProblemCohorts.Parse(query.Cohort!) is [var kind, var anchorId] && kind?.ToString() == "group"
            ? anchorId!.GetValue<long>() : (long?)null;
        bool joinExternalEvidence = query.Domains is not null && !query.GroupQueue && !groupMembers;
        var admission = new List<string>();
        if (query.QueueView is not null)
            admission.Add("not (" + BuiltInWindowsTask + ")");
        if (!useQueueRead) admission.Add("is_semantic_finding_published_v1(findings.id)");
        if (!useQueueRead || query.Domains is null)
            admission.Add("(findings.rule_code<>'semantic.qw.file-acl-broad-write' or semantic_finding_in_domains_v265(findings.id,null))");
        var clauses = new List<string>();
        if (query.Risk == "accepted") clauses.Add(Accepted); else if (query.Risk != "all") clauses.Add("not " + Accepted);
        bool excludeSuppressed = !query.Suppressed && query.Risk != "accepted";
        if (excludeSuppressed)
            admission.Add("not (" + (useQueueRead ? QueueSuppressed : Suppressed) + ")");
        if (query.Domains is not null) {
            args["domains"] = query.Domains;
            string domainIds = useStoredRows ? "findings.domain_ids" : "witnesses.domain_ids";
            string coreDomainMatch = query.Domains.Length == 1
                ? $"{domainIds}=@domains::bigint[]"
                : $"{domainIds} <@ @domains::bigint[]";
            string hasExternalEvidence = joinExternalEvidence ? "external_evidence.finding_id is not null" :
                "findings.id in (select finding_id from problem_queue_external443)";
            string domainMatch = useQueueRead ? $"""
                case when {hasExternalEvidence} or findings.rule_code='semantic.qw.file-acl-broad-write'
                    then semantic_finding_in_domains_v265(findings.id,@domains::bigint[])
                    else coalesce({coreDomainMatch},false) end
                """ : "semantic_finding_in_domains_v265(findings.id,@domains::bigint[])";
            if (query.WorkgroupDomains is { Length: > 0 } workgroup)
            {
                args["workgroup_domains"] = workgroup;
                string workgroupMatch = useQueueRead
                    ? $"not ({hasExternalEvidence}) and cardinality({domainIds})=1 and {domainIds}[1]=any(@workgroup_domains)"
                    : "semantic_finding_in_domains_v265(findings.id,@workgroup_domains::bigint[])";
                domainMatch = $"(({domainMatch}) or (findings.rule_code<>'semantic.qw.file-acl-broad-write' and ({workgroupMatch})))";
            }
            admission.Add(domainMatch);
        }
        if (query.EntityId is not null) {
            args["entity"] = query.EntityId;
            clauses.Add(useStoredRows ? "findings.entity_ids @> array[@entity::bigint]" :
                "exists(select 1 from finding_entities linked where linked.finding_id=findings.id and linked.entity_id=@entity)");
        }
        if (!string.IsNullOrEmpty(query.Status)) {
            bool queueStatus = query.PageQueue && query.QueueView is not null;
            if (queueStatus && query.Status == "new") clauses.Add($"({EffectiveStatus}) in ('new','confirmed','repeated')");
            else if (queueStatus && query.Status == "active") clauses.Add($"({EffectiveStatus}) in ('active','review')");
            else { args["status"] = query.Status; clauses.Add($"({EffectiveStatus})=@status"); }
        }
        if (!string.IsNullOrEmpty(query.Severity)) {
            args["severity"] = query.Severity;
            clauses.Add(query.QueueView is null ? "findings.severity=@severity" : query.Severity == "low"
                ? $"({presentationSeverity} not in ('critical','high','medium') or {presentationSeverity} is null)"
                : $"{presentationSeverity}=@severity");
        }
        if (query.QueueAssignee is {} assignee) {
            args["assignee_filter"] = assignee;
            clauses.Add("coalesce(findings.assigned_to,'')=@assignee_filter");
        }
        var period = new List<string>();
        if (!string.IsNullOrEmpty(query.From)) { args["from"] = query.From; period.Add("findings.last_seen_utc::timestamptz>=@from::timestamptz"); }
        if (!string.IsNullOrEmpty(query.To)) { args["to"] = query.To; period.Add("findings.last_seen_utc::timestamptz<@to::timestamptz"); }
        // The ordinary queue retains older open problems. File check links select a bounded set.
        if (query.QueueView is not null && query.FileCheck is null && period.Count > 0)
            clauses.Add($"(({queueState})<>'resolved' or ({string.Join(" and ", period)}))");
        else clauses.AddRange(period);
        if (!string.IsNullOrEmpty(query.Search)) {
            args["q"] = "%" + query.Search.Replace(@"\", @"\\").Replace("%", @"\%").Replace("_", @"\_") + "%";
            const string search = "(findings.title ilike @q or findings.actor ilike @q or findings.target ilike @q or findings.summary ilike @q or findings.rule_code ilike @q)";
            var matches = new List<string> { useQueueRead && !useStoredRows
                ? $"findings.id in (select findings.id from findings_active findings where {search})" : search };
            if (query.QueueView is not null) {
                args["search_rules"] = query.SearchRules;
                args["sources"] = query.SearchSources;
                matches.Add("findings.rule_code=any(@search_rules::text[])");
                args["source_roles"] = ProblemPresentation.SourceRoles;
                matches.Add("exists(select 1 from finding_entities e where e.finding_id=findings.id and e.display_name ilike @q and (@sources or e.entity_role <> all(@source_roles::text[])))");
                matches.Add("""
                    exists(select 1 from finding_event_details337 e where e.finding_id=findings.id and (
                        concat_ws('\',nullif(e.subject_domain_name,'-'),e.subject_user_name) ilike @q
                        or e.target_user_name ilike @q or (@sources and (e.ip_address ilike @q or e.hostname ilike @q))))
                    """);
                if (!useQueueRead || useStoredRows) matches.Add("(@sources and findings.source ilike @q)");
                if (useStoredRows) matches.Add($"""
                    (findings.password_facts->>'account' ilike @q
                     or exists(select 1 from jsonb_array_elements_text({JsonArrayOrEmpty("coalesce(nullif(findings.password_facts->'accounts','null'::jsonb),findings.password_aliases->'accounts')")}) a where a ilike @q)
                     or @sources and (findings.password_facts->>'source' ilike @q or findings.password_facts->>'workstation' ilike @q
                         or exists(select 1 from jsonb_array_elements_text({PasswordAddresses("findings.password_facts", "findings.password_aliases")}) a where a ilike @q)))
                    """);
            }
            clauses.Add("(" + string.Join(" or ", matches) + ")");
        }
        if (query.FindingId is {} finding) {
            args["finding"] = finding;
            if (!query.GroupQueue && reference is null) clauses.Add("findings.id=@finding");
        }
        if (query.FileCheck is { } check)
        {
            args["file_check"] = check;
            args["check_domains"] = query.Domains is null ? null : query.Domains.Concat(query.WorkgroupDomains ?? []).Distinct().ToArray();
            clauses.Add("public.file_ransom_check722(findings.id,@check_domains::bigint[],@file_check)");
        }
        if (query.RuleCode is {} rule) { args["rule"] = rule; clauses.Add("findings.rule_code=@rule"); }
        if (query.CreatedFrom is {} createdFrom) { args["created_from"] = createdFrom; clauses.Add("findings.created_at>=@created_from::timestamptz"); }
        if (query.CreatedTo is {} createdTo) { args["created_to"] = createdTo; clauses.Add("findings.created_at<@created_to::timestamptz"); }
        if (query.ClosedFrom is {} closedFrom) { args["closed_from"] = closedFrom; clauses.Add("findings.closed_at::timestamptz>=@closed_from::timestamptz"); }
        if (query.ClosedTo is {} closedTo) { args["closed_to"] = closedTo; clauses.Add("findings.closed_at::timestamptz<@closed_to::timestamptz"); }
        if (query.Population == "attention") clauses.Add($"({EffectiveStatus}) in ('new','confirmed','repeated')");
        bool openPopulation = query.Population == "open" && (query.QueueView is not null && query.EntityId is not null
            || string.IsNullOrEmpty(query.Status) && string.IsNullOrEmpty(query.Risk));
        if (openPopulation)
            clauses.Add(OpenCondition);
        if (query.ExcludeDeferred) clauses.Add(ExcludeDeferred);
        bool activityFilter = query.ActivityFrom is not null && query.ActivityTo is not null;
        if (trend || activityFilter) clauses.Add($"({queueState})='open'");
        if (activityFilter)
        {
            args["activity_from"] = query.ActivityFrom;
            args["activity_to"] = query.ActivityTo;
            if (!query.GroupQueue && reference is null)
                clauses.Add(ActivityInRange("findings", "findings.last_seen_utc::timestamptz", countedAttempts));
        }
        // In the queue, apply status and risk filters before classifying event
        // witnesses. In particular, closed findings should not incur suppression
        // and domain checks just because an exception is active for their rule.
        string where = query.QueueList && clauses.Count > 0
            ? $" where case when {string.Join(" and ", clauses)} then {string.Join(" and ", admission)} else false end"
            : " where " + string.Join(" and ", admission.Concat(clauses));
        args["limit"] = query.Limit + 1;
        string deferral = query.QueueView is null ? "" : " left join finding_queue_deferrals d on d.finding_id=findings.id";
        const string visibleRows = "from problem_queue_visible543 findings";
        string storedPopulation = visibleRows;
        // An open tab alone still needs counters for the other tabs. Only restrict
        // the entire population when the predicates above require an open finding.
        bool openOnly = openPopulation || trend || activityFilter || query.Population == "attention";
        if (useStoredRows && (openOnly || period.Count > 0)) {
            const string openCandidates = """
                findings.status not in ('deferred','closed','false_positive')
                or findings.id=any(array(select finding_id from semantic_suppressions
                    where kind='risk_acceptance' and state='active' and expires_at<=statement_timestamp()))
                """;
            // Read the visible rows once. The date and open predicates can use
            // their indexes without fetching every candidate again by ID.
            // Effective state and admission are still checked after the joins.
            string candidates = openOnly ? openCandidates
                : $"({openCandidates}) or findings.status='deferred' or ({string.Join(" and ", period)})";
            storedPopulation = $"""
                from (select * from problem_queue_visible543 findings where {candidates}) findings
                """;
        }
        string population = useQueueRead
            ? (useStoredRows ? storedPopulation : "from problem_queue_visible443 findings") + QueueRisk + deferral +
                (!useStoredRows && (query.GroupQueue || groupMembers || query.Domains is not null) ? QueueEvidence : "") + (joinExternalEvidence ? QueueExternal : "")
            : Population + PageRisk + deferral;
        string prefix = "", groupFields = "", summaryPopulation = population, summaryWhere = where;
        if (reference is long anchor && !useQueueRead)
        {
            args["anchor"] = anchor;
            args["cohort_zone"] = query.Timezone;
            string cohort = ProblemCohorts.Sql("queue-cohort", usePasswordProjection);
            string anchorKey = $"select cohort.key {population}{cohort} where findings.id=@anchor and {string.Join(" and ", admission)}";
            population += cohort;
            where += $" and cohort.key=({anchorKey})";
            if (query.FindingId is not null) where += " and findings.id=@finding";
            if (activityFilter) where += " and " + ActivityInRange("findings", "findings.last_seen_utc::timestamptz", countedAttempts);
            summaryPopulation = population;
            summaryWhere = where;
        }
        else if (query.GroupQueue || groupMembers && useQueueRead) {
            args["cohort_zone"] = query.Timezone;
            if (!useQueueRead)
                population = population.Replace("from findings_active findings", "from queue_findings findings", StringComparison.Ordinal);
            string groupingPopulation = population, groupingWhere = where;
            string anchorSql = "";
            if (reference is long groupAnchor)
            {
                args["anchor"] = groupAnchor;
                // Resolve the one visible anchor without the stored period prefilter or any view predicates.
                groupingPopulation = useStoredRows ? visibleRows + QueueRisk + deferral : population;
                string admitted = string.Join(" and ", admission);
                string key = useStoredRows ? "findings.ordinary_cohort" : "cohort.key";
                string join = useStoredRows ? "" : ProblemCohorts.Sql("queue-stored-cohort");
                anchorSql = $"""
                    queue_anchor as materialized (
                        select findings.rule_code,{key} as ordinary_cohort
                        {groupingPopulation}{join} where findings.id=@anchor and {admitted}
                    ),
                    """;
                // Brute-force episodes depend on other admitted rows. Older readers also project spray keys here.
                string projected = useStoredRows ? "='semantic.qw.password-brute-force'"
                    : "in ('semantic.qw.password-brute-force','semantic.qw.password-spray')";
                groupingWhere = $" where findings.rule_code=(select rule_code from queue_anchor where rule_code {projected}) and {admitted}";
                population += join;
                where += $"""
                     and case when (select rule_code from queue_anchor) {projected}
                        then findings.id in (select id from queue_group_members where problem_cohort=
                            (select problem_cohort from queue_group_members where id=@anchor))
                        else {key}=(select ordinary_cohort from queue_anchor) end
                    """;
                summaryPopulation = population;
            }
            else if (groupMembers)
            {
                // Full episode keys use the same membership as an opaque anchor.
                groupingPopulation = useStoredRows ? visibleRows + QueueRisk + deferral : population;
                groupingWhere = " where findings.rule_code='semantic.qw.password-brute-force' and " + string.Join(" and ", admission);
            }
            prefix = ProblemCohorts.Queue(groupingPopulation, groupingWhere, effectiveStatus, Accepted,
                query.QueueView is null ? "" : $", ({queueState}), (({effectiveStatus})='false_positive')" +
                    (query.QueueAssigneesVisible ? ", coalesce(findings.assigned_to,'')" : ""),
                query.QueueAssigneesVisible, usePasswordProjection, useQueueRead, useStoredRows, trend || activityFilter);
            if (!useQueueRead)
                prefix = "with queue_findings as materialized (select * from findings_active)," + prefix[5..];
            if (reference is not null)
            {
                prefix = "with " + anchorSql + prefix[5..];
                if (query.FindingId is not null) where += " and findings.id=@finding";
                if (activityFilter) where += " and " + ActivityInRange("findings", "findings.last_seen_utc::timestamptz", countedAttempts);
                summaryWhere = where;
            }
            else if (groupMembers)
            {
                args["password_cohort"] = ProblemCohorts.Parse(query.Cohort!).ToJsonString();
                where += " and findings.id in (select id from queue_group_members where problem_cohort::jsonb=@password_cohort::jsonb)";
                summaryWhere = where;
            }
            else
            {
                population += " join queue_groups on queue_groups.id=findings.id";
                where = query.FindingId is null ? " where true" : " where queue_groups.id=@finding";
                summaryPopulation = "from queue_groups";
                summaryWhere = query.FindingId is null ? "" : where;
                groupFields = ",queue_groups.problem_cohort::jsonb as problem_cohort,queue_groups.occurrence_count,queue_groups.queue_cursor_id,queue_groups.first_seen_utc::text as first_seen_utc,queue_groups.last_seen_utc::text as last_seen_utc,queue_groups.severity as severity,queue_groups.password_facts - 'cohort_key' as presentation_facts";
                if ((usePasswordProjection || useStoredRows) && query.QueueView is not null && !query.Compact)
                    groupFields += ",queue_groups.password_aliases as queue_attack_aliases";
            }
        }
        else if (query.Cohort is {} cohort) {
            var key = ProblemCohorts.Parse(cohort);
            if (groupMembers) where += " and false";
            else if (key[0]!.ToString() == "finding") { args["cohort_id"] = key[1]!.GetValue<long>(); where += " and findings.id=@cohort_id"; }
            else if (useStoredRows) {
                args["cohort"] = key.ToJsonString();
                where += " and findings.ordinary_cohort=@cohort::jsonb::text";
            }
            else { args["cohort_zone"] = query.Timezone; args["cohort"] = key.ToJsonString(); population += ProblemCohorts.Sql(key[0]!.ToString() == "queue" ? "legacy-queue-cohort" : key[0]!.ToString() is "rule-object" or "rule-source" or "rule-entity" or "password" ? "queue-cohort" : "cohort"); where += " and cohort.key=@cohort::jsonb"; }
            summaryPopulation = population; summaryWhere = where;
        }
        if (trend)
        {
            args["show_objects"] = false;
            args["show_sources"] = false;
            string facts = query.GroupQueue ? "f.password_facts" : useStoredRows ? "source.password_facts" : ProblemCohorts.PasswordFacts("source");
            string aliases = query.GroupQueue ? "f.password_aliases" : useStoredRows ? "source.password_aliases" : "null::jsonb";
            string occurrences = useStoredRows ? "source.occurrences" : "1+greatest(source.repeat_count,0)";
            string counters = query.GroupQueue ? "queue_groups" : "trend_findings";
            string start = query.GroupQueue ? prefix : $"""
                with trend_findings as materialized (
                    select findings.id,findings.created_at as first_created,findings.rule_code,
                        {presentationSeverity} as severity,findings.last_seen_utc::timestamptz as activity_last
                    {population}{where}
                )
                """;
            string members = query.GroupQueue ? ActivityMembers(useQueueRead) : "trend_findings member";
            string groupId = query.GroupQueue ? "queue_groups.id" : "member.id";
            return ("", start + $"""
                , bucket_ranges as (
                    select number,starts,lead(starts,1,@activity_to) over (order by number) as ends
                    from unnest(@bucket_starts::timestamptz[]) with ordinality as axis(starts,number)
                ), active_members as (
                    select {groupId} as id,member.id as member_id,bucket.number
                    from {members} cross join bucket_ranges bucket
                    where {ActivityInRange("member", query.GroupQueue && useQueueRead ? "member.last_seen_utc" : "member.activity_last",
                        countedAttempts, "bucket.starts", "bucket.ends")}
                ), active_buckets as (
                    select distinct id,number from active_members
                ){(query.GroupQueue ? GroupEvents(useQueueRead) : "")}, object_counts as (
                    select left(trim(subject.name),256) as name,count(*) as count,
                        case when bool_and(f.rule_code <> 'semantic.qw.file-acl-broad-write' and subject.total is not null)
                            then sum(subject.total) end as events,
                        (array['critical','high','medium','low'])[min(case f.severity
                            when 'critical' then 1 when 'high' then 2 when 'medium' then 3 else 4 end)] as severity
                    from {counters} f
                    join {(useStoredRows ? "public.problem_queue_visible543" : "public.findings")} source on source.id=f.id
                    cross join lateral (select {facts} as facts,{aliases} as aliases) attack
                    {(query.GroupQueue ? "join group_events on group_events.id=f.id" : "")}
                    cross join lateral (select
                        case when f.rule_code in ('semantic.qw.password-spray','semantic.qw.password-brute-force')
                            then case when @show_sources then
                            {PasswordOrigin("attack.facts", "attack.aliases", "source.source")} end
                            else source.target end as name,
                        {(query.GroupQueue ? "group_events.total" : $"""
                        case when f.rule_code in ('semantic.qw.password-spray','semantic.qw.password-brute-force')
                            and attack.facts is not null then (attack.facts->>'attempts')::bigint
                            else {occurrences} end
                        """)} as total) subject
                    where @show_objects and f.id in (select id from active_buckets) and nullif(trim(subject.name),'') is not null
                        and trim(subject.name) !~* '^(sid:|S-1-)'
                    group by 1 order by count desc,events desc nulls last,name limit 5
                ), buckets as (
                    select active.number as bucket,f.rule_code as trend_kind,f.severity as trend_severity,count(*) as count,
                        count(*) filter (where f.first_created>=@activity_from and f.first_created<@activity_to
                            and width_bucket(f.first_created,@bucket_starts::timestamptz[])=active.number) as new_count
                    from active_buckets active join {counters} f using(id) group by 1,2,3
                ), open_counts as (
                    select severity,count(*) as count from {counters} group by 1
                )
                select coalesce((select jsonb_agg(to_jsonb(buckets)) from buckets),'[]'::jsonb) as buckets,
                    coalesce((select jsonb_agg(to_jsonb(object_counts) order by count desc,name) from object_counts),'[]'::jsonb) as top_objects,
                    coalesce((select jsonb_agg(to_jsonb(open_counts)) from open_counts),'[]'::jsonb) as open_counts
                """, args);
        }
        if (activityFilter && query.GroupQueue)
        {
            prefix += $"""
                , active_queue_groups as materialized (
                    select distinct queue_groups.id from {ActivityMembers(useQueueRead)}
                    where {ActivityInRange("member", useQueueRead ? "member.last_seen_utc" : "member.activity_last", countedAttempts)}
                )
                """;
            const string active = "queue_groups.id in (select id from active_queue_groups)";
            where += " and " + active;
            summaryWhere = " where " + active;
        }
        if (populationOnly) return (prefix, "", args);
        string pageWhere = where;
        if (query.QueueView == "current")
            pageWhere += $" and ({(query.GroupQueue ? QueueState("queue_groups.status") : queueState)}) in ('open','active')";
        else if (query.QueueView is not (null or "all")) {
            args["queue_view"] = query.QueueView;
            pageWhere += $" and ({(query.GroupQueue ? QueueState("queue_groups.status") : queueState)})=@queue_view";
            if (useQueueRead && !query.GroupQueue)
                pageWhere += query.QueueView switch {
                    "active" => " and findings.status in ('active','review')",
                    "deferred" => " and findings.status in ('new','confirmed','repeated')",
                    "resolved" => " and findings.status in ('closed','false_positive')",
                    _ => ""
                };
        }
        if (query.GroupQueue && query.QueueUnassignedOnly && query.QueueAssigneesVisible)
            pageWhere += " and coalesce(queue_groups.queue_assignee,'')=''";
        string seen = query.GroupQueue ? "queue_groups.last_seen_utc" : "coalesce(findings.last_seen_utc,findings.updated_at::text)::timestamptz";
        string cursorId = query.GroupQueue ? "queue_groups.queue_cursor_id" : "findings.id";
        string candidateSeen = useQueueRead && !query.GroupQueue ? "coalesce(findings.last_seen_utc,findings.updated_at)" : seen;
        string Rank(string severity) => $"case {severity} when 'critical' then 1 when 'high' then 2 when 'medium' then 3 when 'low' then 4 else 5 end";
        string sortRank = Rank(query.GroupQueue ? "queue_groups.severity" : "findings.severity");
        string rankDirection = query.LowestSeverityFirst ? "desc" : "asc";
        string rankOrder = query.SeverityFirst ? $"{sortRank} {rankDirection}," : "";
        string offset = query.QueueOffset > 0 ? " offset @queue_offset" : "";
        if (query.QueueOffset > 0) args["queue_offset"] = query.QueueOffset;
        if (query.BeforeId is {} before) {
            args["before"] = before;
            if (query.BeforeSeen is {} stamp) {
                args["before_seen"] = stamp;
                string timeComparison = $"({candidateSeen},{cursorId}) {(query.OldestFirst ? ">" : "<")} (@before_seen,@before)";
                if (query.BeforeSeverity is {} rank && query.SeverityFirst)
                {
                    args["before_severity"] = rank;
                    timeComparison = $"({sortRank}{(query.LowestSeverityFirst ? "<" : ">")}@before_severity or ({sortRank}=@before_severity and {timeComparison}))";
                }
                pageWhere += $" and {timeComparison}";
            } else pageWhere += $" and {cursorId}<@before";
        }
        string order = query.GroupQueue ? "queue_groups.queue_cursor_id desc," : query.PageQueue ? "findings.id desc," : $"case ({EffectiveStatus}) when 'new' then 1 when 'repeated' then 2 when 'confirmed' then 3 when 'active' then 4 when 'review' then 5 when 'false_positive' then 6 when 'closed' then 7 else 8 end,";
        if (query.QueueView is not null) {
            string direction = query.OldestFirst ? "asc" : "desc";
            order = $"{rankOrder}{seen} {direction},{cursorId} {direction},";
            if (useQueueRead) {
                string candidates = query.GroupQueue ? "from queue_groups" : population;
                string columns = query.GroupQueue ? "queue_groups.*" : "findings.id,findings.superseded_by_finding_id";
                if (useStoredRows && !query.GroupQueue && !query.Compact) {
                    columns += ",findings.password_facts,findings.password_aliases";
                    groupFields += ",queue_groups.password_facts - 'cohort_key' as presentation_facts,queue_groups.password_aliases as queue_attack_aliases";
                }
                string representative = query.GroupQueue ? "offset 0" :
                    "and f.superseded_by_finding_id is not distinct from queue_groups.superseded_by_finding_id limit 1";
                string preview = query.Compact ? "" : ",f.entities,f.evidence_preview as evidence";
                string pageRows = useStoredRows && query.FindingId is null ? $"""
                    select f.id,f.rule_code,f.title,f.actor,f.target,f.source,f.summary,f.confidence,f.status_reason,
                        f.severity,f.status,f.assigned_to,f.created_at,f.updated_at,f.repeat_count,f.evidence_count,
                        f.first_seen_text as first_seen_utc,f.last_seen_text as last_seen_utc,f.audit_review_needed{preview}
                    from public.problem_queue_visible543 f
                    """ : "select * from findings_active f";
                population = $"""
                    from (select {columns} {candidates}{pageWhere}
                        order by {rankOrder}{candidateSeen} {direction},{cursorId} {direction} limit @limit{offset}) queue_groups
                    join lateral ({pageRows} where f.id=queue_groups.id {representative}) findings on true
                    {PageRisk}{deferral}
                    """;
                if (!query.GroupQueue && query.SeverityFirst) order = $"{Rank("findings.severity")} {rankDirection},{seen} {direction},{cursorId} {direction},";
                pageWhere = "";
                offset = "";
            }
        }
        if (useStoredRows && query.FindingId is null && !query.Compact)
            groupFields += ",case when findings.rule_code in ('semantic.qw.password-spray','semantic.qw.password-brute-force') then " +
                PasswordOrigin("queue_groups.password_facts", "queue_groups.password_aliases", "findings.source") + " end as queue_origin";
        string riskAudit = query.QueueList ? "null::jsonb" : """
            (select coalesce(jsonb_agg(to_jsonb(a) order by a.id desc),'[]'::jsonb) from (
                select id,action,actor,occurred_at,details from semantic_control_audit where details->'rule'->>'kind'='risk_acceptance'
                and details->'rule'->>'finding_id'=findings.id::text order by id desc limit 50) a)
            """;
        const string review = "semantic_finding_review_v160(findings.id)";
        string reviewHint = query.QueueList
            ? $"case when {(useStoredRows && query.FindingId is null ? "findings.audit_review_needed" : "findings.rule_code not in ('semantic.qw.password-brute-force','semantic.qw.password-spray')")} then {(useQueueRead ? ProblemCohorts.Sql("queue-review") : review)} end"
            : review;
        // The admitted queue candidates already passed the suppression gate in this statement.
        string suppressed = useQueueRead && excludeSuppressed ? "false" : Suppressed;
        string page = $"""
            {prefix}
            select findings.*,({effectiveStatus}) as status{groupFields},
              {(query.SeverityFirst ? sortRank + " as queue_sort_severity," : "")}
              {(query.QueueView is null ? "" : $"case when findings.status in ('new','confirmed','repeated') then d.until_at end as deferred_until,{seen} as queue_sort_at,")}
              case when risk.id is not null then to_jsonb(risk)||jsonb_build_object('state',case when risk.state='active' and risk.expires_at<=statement_timestamp() then 'expired' else risk.state end) else null end as risk_acceptance,
              {riskAudit} as risk_audit,
              {reviewHint} as review_hint,
              ({suppressed}) as suppressed,
              case when findings.rule_code in ('semantic.qw.account-decoy','semantic.qw.file-decoy') then public.finding_decoy_context(findings.id) end as decoy_label
            {population}{pageWhere}
            order by {order}
              case findings.severity when 'critical' then 1 when 'high' then 2 when 'medium' then 3 when 'low' then 4 else 5 end,
              coalesce(findings.last_seen_utc,findings.updated_at::text)::timestamptz desc,findings.id desc limit @limit{offset}
            """;
        string groupedOwner = query.QueueAssigneesVisible ? ", queue_assignee" : "";
        string rawOwner = query.QueueAssigneesVisible ? ", findings.assigned_to" : "";
        string summary = query.GroupQueue ? $"{prefix} select severity,status,risk_accepted{groupedOwner},count(*) as count,sum(occurrence_count) as occurrences from queue_groups{(activityFilter ? summaryWhere : "")} group by severity,status,risk_accepted{groupedOwner}" :
            $"{prefix} select findings.severity,({effectiveStatus}) as status,({Accepted}) as risk_accepted{rawOwner},count(*) as count {summaryPopulation}{summaryWhere} group by findings.severity,({effectiveStatus}),({Accepted}){rawOwner}";
        return (page, summary, args);
    }
    public async Task<JsonObject> FindingsAsync(FindingQuery query, ProblemAccess access, CancellationToken ct)
    {
        // Fallback aliases and the authorized queue page must see the same witnesses.
        var isolation = query.QueueView is not null && !query.Compact ? IsolationLevel.RepeatableRead : IsolationLevel.ReadCommitted;
        await using var db = await connections.OpenAsync(ct); await using var tx = await db.BeginTransactionAsync(isolation, ct);
        if (query.PageQueue) await Execute(tx, "set transaction read only; set local jit=off", new(), ct);
        // Validate the persisted authorization before reading the population.
        await DirectRuntimeAuthorization.LoadAsync(db, tx, clock.GetUtcNow().UtcDateTime, ct);
        query = await IncludeQueueWorkgroup(tx, query, access, ct);
        query = query with { QueueAssigneesVisible = await QueueAssignmentVisible(tx, query, ct) };
        bool showAssignment = query.QueueAssigneesVisible;
        var (useStoredRows, useQueueRead, usePasswordProjection, countedAttempts) = await QueueProjections(tx, query, ct);
        if ((useStoredRows || useQueueRead) && (query.GroupQueue || RequiresGroupMembers(query))) await Execute(tx, "set local " + QueueWorkMem, new(), ct);
        var (page, summarySql, args) = FindingsQueries(query, usePasswordProjection: usePasswordProjection, useQueueRead: useQueueRead, useStoredRows: useStoredRows, countedAttempts: countedAttempts);
        JsonArray rows, summary;
        if (query.GroupQueue) {
            // Page and counters share the same classified population and
            // statement snapshot. Do not evaluate every finding twice.
            string prefix = FindingsQueries(query, populationOnly: true, usePasswordProjection: usePasswordProjection, useQueueRead: useQueueRead, useStoredRows: useStoredRows, countedAttempts: countedAttempts).Page;
            // Resolve duplicate field names per item in jsonb, then stream
            // the two JSON arrays without rebuilding the entire page as jsonb.
            await using var command = Command(tx, prefix + $"""
                select (select coalesce(json_agg(to_jsonb(item)),'[]'::json) from ({page[prefix.Length..]}) item),
                    (select coalesce(json_agg(counter),'[]'::json) from ({summarySql[prefix.Length..]}) counter)
                """, args);
            await using var reader = await command.ExecuteReaderAsync(ct);
            if (!await reader.ReadAsync(ct)) throw new InvalidOperationException("finding_queue_read_missing");
            rows = JsonNode.Parse(reader.GetString(0))!.AsArray();
            summary = JsonNode.Parse(reader.GetString(1))!.AsArray();
        }
        else {
            rows = await Rows(tx, page, args, ct);
            summary = await Rows(tx, summarySql, args, ct);
        }
        bool more = rows.Count > query.Limit; if (more) rows.RemoveAt(query.Limit);
        foreach (var row in rows.OfType<JsonObject>()) NormalizeSeenTimes(row);
        if ((usePasswordProjection || useStoredRows) && query.QueueView is not null && !query.Compact)
            foreach (var row in rows.OfType<JsonObject>())
                if (row["queue_attack_aliases"] is null) row.Remove("queue_attack_aliases");
        var passwordRows = rows.OfType<JsonObject>().Where(row => ProblemPresentation.IsPasswordFinding(ProblemJson.Text(row["rule_code"])))
            .ToDictionary(row => ProblemJson.Long(row["id"]));
        if (!useStoredRows && passwordRows.Count > 0 && !query.Compact && !query.GroupQueue) {
            var passwordFacts = await Rows(tx, $"""
                select findings.id,({ProblemCohorts.PasswordFacts("findings")}) - 'cohort_key' as facts
                from unnest(@ids::bigint[],@rules::text[]) findings(id,rule_code)
                """, new() { ["ids"] = passwordRows.Keys.ToArray(),
                    ["rules"] = passwordRows.Values.Select(row => ProblemJson.Text(row["rule_code"])).ToArray() }, ct);
            foreach (var fact in passwordFacts.OfType<JsonObject>())
                passwordRows[ProblemJson.Long(fact["id"])]["presentation_facts"] = fact["facts"]?.DeepClone();
        }
        long[] aliasIds = !useStoredRows && query.QueueView is not null && !query.Compact
            ? passwordRows.Where(pair => pair.Value["queue_attack_aliases"] is null).Select(pair => pair.Key).ToArray() : [];
        if (aliasIds.Length > 0) {
            // Project the two bounded text values before sorting, without carrying the retained event JSON.
            var aliases = await Rows(tx, """
                select finding_id,
                    (array_agg(distinct account order by account) filter(where account is not null))[1:8] as accounts,
                    (array_agg(distinct address order by address) filter(where address is not null))[1:8] as addresses
                from (
                    select finding_id,
                        case when target_user_name not in ('','-') and event_id<>4624
                            then left(btrim(target_user_name),256) end as account,
                        case when event_id in (4624,4625,4771) and ip_address not in ('','-','::','::1','0.0.0.0','127.0.0.1')
                            then left(btrim(ip_address),256) end as address
                    from finding_event_details337 where finding_id=any(@ids) and event_id in (4624,4625,4771,4776)
                    offset 0
                ) aliases group by finding_id
                """, new() { ["ids"] = aliasIds }, ct);
            foreach (var alias in aliases.OfType<JsonObject>()) passwordRows[ProblemJson.Long(alias["finding_id"])]["queue_attack_aliases"] = alias.DeepClone();
        }
        if (query.QueueView is not null && query.FindingId is not null && !query.Compact && access.Fields("identity_basic", "technical"))
        {
            var sourceIds = passwordRows.Keys.ToArray();
            if (sourceIds.Length > 0)
            {
                var ranked = await Rows(tx, """
                    select finding_id,to_jsonb((array_agg(address order by attempts desc,address))[1:200]) as addresses,
                        to_jsonb((array_agg(jsonb_build_object('address',address,'count',attempts)
                            order by attempts desc,address))[1:200]) as address_counts
                    from (select finding_id,case when pg_input_is_valid(ip_address,'inet') then host(ip_address::inet) end as address,
                                 count(distinct event_db_id) as attempts
                          from finding_event_details337 where finding_id=any(@ids) and event_id in (4625,4771)
                          group by 1,2) observed
                    where address is not null group by finding_id
                    """, new() { ["ids"] = sourceIds }, ct);
                foreach (var item in ranked.OfType<JsonObject>())
                {
                    var row = passwordRows[ProblemJson.Long(item["finding_id"])];
                    row["queue_attack_addresses"] = item["addresses"]?.DeepClone();
                    row["queue_attack_address_counts"] = item["address_counts"]?.DeepClone();
                }
            }
        }
        foreach (var row in rows.OfType<JsonObject>())
            if (row["review_hint"] is JsonObject hint)
                foreach (var (key, value) in ProblemPresentation.ClassifyAuditChange(hint)) hint[key] = value?.DeepClone();
        var heartbeat = await One(tx, "select status,phase,heartbeat_at,expected_interval_seconds,details_json from runtime_worker_heartbeats where worker_name='semantic' limit 1", null, ct) ?? new();
        var generated = clock.GetUtcNow(); var runtime = ProblemPresentation.Runtime(heartbeat, generated);
        var limitations = new JsonArray();
        // The refresh status is optional in the reference; use a savepoint so an
        // unavailable status table cannot invalidate mandatory population reads.
        await tx.SaveAsync("refresh_status", ct);
        try
        {
            var refresh = await One(tx, "select * from findings_refresh_state where pipeline_name='events_to_findings_v1'", null, ct);
            if (ProblemJson.Text(refresh?["last_status"]) == "failed") limitations.Add("последнее обновление Findings завершилось ошибкой: " + ProblemJson.Text(refresh?["last_error"]));
            await tx.ReleaseAsync("refresh_status", ct);
        }
        catch (PostgresException) { await tx.RollbackAsync("refresh_status", ct); limitations.Add("состояние инкрементального обновления Findings временно недоступно"); }
        string runtimeState = ProblemJson.Text(runtime["findings_state"]);
        if (runtimeState == "stale") limitations.Add("Нет свежего подтверждения работы проверки; проблемы показаны по сохранённым данным, а полнота текущего состояния не подтверждена.");
        else if (ProblemJson.Text(runtime["facts_state"]) == "active" && ProblemJson.Text(runtime["relations_state"]) == "active" && runtimeState == "inactive") limitations.Add("Факты и связи обрабатываются, но оценка риска и публикация новых проблем в этом режиме не включены.");
        else if (runtimeState is "inactive" or "unknown") limitations.Add("Работа проверки сейчас не подтверждена; отсутствие новых результатов нельзя считать отсутствием проблем.");
        foreach (var row in rows.OfType<JsonObject>()) {
            if (row["decoy_label"] is JsonObject label) { row["decoy_id"] = label["decoy_id"]?.DeepClone(); row["decoy_revision"] = label["decoy_revision"]?.DeepClone(); }
            row.Remove("decoy_label");
        }
        if (!query.Compact) {
            await AttachDetails(tx, rows, ct, query.QueueList && query.FindingId is null, useStoredRows && query.FindingId is null);
            var detectionIds = rows.OfType<JsonObject>().Where(r => HasDetectionFacts(ProblemJson.Text(r["rule_code"]))).Select(r => ProblemJson.Long(r["id"])).ToArray();
            if (detectionIds.Length > 0) {
                bool auditChanges = rows.OfType<JsonObject>().Any(r => ProblemJson.Text(r["rule_code"]) == "semantic.qw.audit-disabled")
                    && ProblemJson.Bool((await One(tx,
                        "select to_regprocedure('public.audit_change723(bigint,timestamptz)') is not null as available",
                        null, ct))?["available"]);
                AttachDetectionPresentation(rows.OfType<JsonObject>(), (await Rows(tx,
                    auditChanges ? DetectionChangePresentationSql : DetectionPresentationSql,
                    new() { ["ids"] = detectionIds }, ct)).OfType<JsonObject>());
            }
            var saclIds = rows.OfType<JsonObject>().Where(r => ProblemJson.Text(r["rule_code"]) == "semantic.qw.dc-sacl-changed")
                .Select(r => ProblemJson.Long(r["id"])).ToArray();
            if (saclIds.Length > 0 && ProblemJson.Bool((await One(tx,
                "select to_regprocedure('public.folder_audit_objects752(bigint)') is not null as available",
                null, ct))?["available"]))
                foreach (var counted in (await Rows(tx,
                    "select id,public.folder_audit_objects752(id) as facts from unnest(@ids) id",
                    new() { ["ids"] = saclIds }, ct)).OfType<JsonObject>())
                    foreach (var row in rows.OfType<JsonObject>().Where(r => ProblemJson.Long(r["id"]) == ProblemJson.Long(counted["id"])))
                        row["presentation_facts"] = ProblemJson.Object(counted["facts"]).DeepClone();
            if (query.PageQueue) await AttachQueueNames(rows, async (family, domains, token) => {
                // A missing optional snapshot table must not abort the remaining finding reads.
                await tx.SaveAsync("queue_names", token);
                try {
                    var snapshots = await Sli.Server.Ad.AdV2Store.Snapshots(db, family, domains, token);
                    await tx.ReleaseAsync("queue_names", token);
                    return snapshots;
                }
                catch (PostgresException ex) when (ex.SqlState == PostgresErrorCodes.UndefinedTable) {
                    await tx.RollbackAsync("queue_names", token);
                    return [];
                }
            }, ct);
            if (query.QueueView is not null && query.FindingId is not null && access.Fields("identity_basic")
                && rows.OfType<JsonObject>().FirstOrDefault() is { } card)
                await AttachQueueLinks(tx, card, access, ct);
            await AttachIdentities(tx, rows, ct);
            if (!query.QueueList) await AttachCases(tx, rows, access, ct);
        }
        await AttachAdwsFacts(tx, rows.OfType<JsonObject>().ToArray(), ct);
        await AttachKerberosFacts(tx, rows.OfType<JsonObject>().ToArray(), ct);
        if (!query.Compact) await AttachFileRansomFacts(tx, rows, query.Domains, ct);
        if (query.FindingId is not null && !query.Compact && access.Fields("technical", "raw_evidence")
            && rows.OfType<JsonObject>().FirstOrDefault(row => ProblemPresentation.IsSigmaProcessFinding(ProblemJson.Text(row["rule_code"]))) is { } process
            && ProblemJson.Bool((await One(tx,
                "select to_regprocedure('public.sigma_process_finding_command544(bigint,bigint[])') is not null as available", null, ct))?["available"]))
        {
            var command = await One(tx, "select public.sigma_process_finding_command544(@id,@domains::bigint[]) as command",
                new() { ["id"] = ProblemJson.Long(process["id"]), ["domains"] = query.Domains }, ct);
            process["sigma_process_command"] = command?["command"]?.DeepClone();
        }
        await tx.CommitAsync(ct);
        var result = new JsonObject { ["generated_at_utc"] = ProblemJson.Iso(generated), ["status"] = "ok", ["source"] = "semantic_production_findings",
            ["state"] = runtimeState == "stale" ? "stale" : runtimeState is "inactive" or "unknown" ? "partial" : rows.Count > 0 ? "available" : "empty",
            ["items"] = rows, ["summary"] = summary, ["has_more"] = more, ["show_assignment"] = showAssignment, ["limits"] = new JsonObject { ["limit"] = query.Limit, ["details_per_finding"] = 20 },
            ["lifecycle"] = System.Text.Json.JsonSerializer.SerializeToNode(new { valid_statuses = FindingStatusInput.Statuses, allowed_transitions = FindingStatusInput.Transitions }),
            ["semantic_runtime"] = runtime, ["limitations"] = limitations };
        return result;
    }
    internal static readonly string[] DirectoryObjectRules = [
        "semantic.qw.dc-adminsdholder", "semantic.qw.dc-sid-history",
        "semantic.qw.dc-shadow-credentials", "semantic.qw.dc-laps-read"
    ];

    internal static async Task AttachDetails(NpgsqlTransaction tx, JsonArray rows, CancellationToken ct, bool queueList = false, bool storedPreview = false)
    {
        var ids = rows.OfType<JsonObject>().Where(r => !queueList || !ProblemPresentation.IsPasswordFinding(ProblemJson.Text(r["rule_code"])))
            .Select(r => ProblemJson.Long(r["id"])).ToArray();
        if (ids.Length == 0) return;
        var args = new Dictionary<string, object?> { ["ids"] = ids };
        var evidence = storedPreview ? new JsonArray() : await Rows(tx, """
            select * from (select e.*,
                min(domain_id) over(partition by finding_id) as identity_domain_min,
                max(domain_id) over(partition by finding_id) as identity_domain_max,
                count(*) over(partition by finding_id) as identity_event_count,
                row_number() over(partition by finding_id order by time_created_utc desc,event_db_id desc) as rn
                from finding_event_details337 e where finding_id=any(@ids)) ranked
            where rn<=20 order by finding_id,time_created_utc desc,event_db_id desc
            """, args, ct);
        args["objectFirstIds"] = rows.OfType<JsonObject>()
            .Where(row => DirectoryObjectRules.Contains(ProblemJson.Text(row["rule_code"])))
            .Select(row => ProblemJson.Long(row["id"])).ToArray();
        var entities = storedPreview ? new JsonArray() : await Rows(tx, """
            with deduplicated as(select distinct finding_id,entity_type,display_name,entity_role from finding_entities where finding_id=any(@ids) and coalesce(display_name,'')<>''),
            ranked as(select *,row_number() over(partition by finding_id order by
                case when finding_id=any(@objectFirstIds) and entity_role in ('target','target_entity') then 0
                     else case entity_role when 'actor' then 1 when 'target' then 2 when 'source' then 3 else 4 end end,display_name) as rn from deduplicated)
            select finding_id,entity_type,display_name,entity_role from ranked where rn<=25 order by finding_id,rn
            """, args, ct);
        var history = queueList || storedPreview ? new JsonArray() : await Rows(tx, """
            select id,finding_id,old_status,new_status,changed_at,changed_by,note from (
              select *,row_number() over(partition by finding_id order by changed_at desc,id desc) as rn from finding_status_history where finding_id=any(@ids)
            ) ranked where rn<=20 order by finding_id,changed_at desc,id desc
            """, args, ct);
        foreach (var row in rows.OfType<JsonObject>())
        {
            if (!storedPreview) {
                long id = ProblemJson.Long(row["id"]);
                foreach (var (key, source) in new[] { ("evidence", evidence), ("entities", entities), ("status_history", history) })
                    row[key] = new JsonArray(source.OfType<JsonObject>().Where(r => ProblemJson.Long(r["finding_id"]) == id).Select(r => r.DeepClone()).ToArray());
            }
            var observations = ProblemJson.Array(row["evidence"]).OfType<JsonObject>().ToArray();
            if (observations.Length > 0 && observations.Length == ProblemJson.Long(row["evidence_count"])) {
                string? Unique(Func<JsonObject, string> field) {
                    var values = observations.Select(field).Select(value => value.Trim()).Distinct().ToArray();
                    return values.Length == 1 && values[0] is not ("" or "-") ? values[0] : null;
                }
                string Account(JsonObject e, string name, string domain) => ProblemJson.Text(e[name]) is { Length: > 0 } user && user != "-"
                    ? ProblemJson.Text(e[domain]) is "" or "-" ? user : ProblemJson.Text(e[domain]) + "\\" + user : "";
                row["presentation_facts"] ??= new JsonObject {
                    ["account"] = Unique(e => Account(e, "target_user_name", "target_domain_name")),
                    ["actor"] = observations.All(e => ProblemJson.Text(e["channel"]) == "Security" &&
                        ProblemJson.Text(e["identity_provider"]) is "Microsoft-Windows-Security-Auditing" or "Microsoft-Windows-Eventlog")
                        ? Unique(e => Account(e, "subject_user_name", "subject_domain_name")) : null,
                    ["computer"] = Unique(e => ProblemJson.Text(e["hostname"])),
                    ["source"] = Unique(e => ProblemJson.Text(e["ip_address"])) };
            }
        }
    }

    private static async Task AttachFileRansomFacts(NpgsqlTransaction tx, JsonArray rows, long[]? domains, CancellationToken ct)
    {
        var fileRows = rows.OfType<JsonObject>().Where(row => ProblemJson.Text(row["rule_code"]) == "semantic.qw.file-ransom")
            .ToDictionary(row => ProblemJson.Long(row["id"]));
        if (fileRows.Count == 0 || !ProblemJson.Bool((await One(tx,
            "select to_regprocedure('public.file_ransom_problem_facts462(bigint[],bigint[])') is not null as available",
            null, ct))?["available"])) return;
        var facts = await Rows(tx, $"""
            select p.finding_id,(p.facts - 'subject_sid' - 'account_at')||jsonb_build_object('actor',left(name.account,256)) as facts
            from public.file_ransom_problem_facts462(@ids,@domains::bigint[]) p
            cross join lateral (select p.facts->>'subject_sid' as sid,
                (p.facts->>'account_at')::timestamptz as observed_at) a
            cross join lateral ({FileAuditAdEnrichment.AccountAtSql}) name
            """,
            new() { ["ids"] = fileRows.Keys.ToArray(), ["domains"] = domains }, ct);
        foreach (var fact in facts.OfType<JsonObject>())
            fileRows[ProblemJson.Long(fact["finding_id"])]["file_ransom_facts"] = fact["facts"]?.DeepClone();
    }

    internal static async Task AttachAdwsFacts(NpgsqlTransaction tx, IReadOnlyList<JsonObject> rows, CancellationToken ct)
    {
        long Id(JsonObject row) => ProblemJson.Long(row["id"] ?? row["representative"]?["id"]);
        var adwsIds = rows.Where(r => ProblemJson.Text(r["rule_code"]) == "semantic.qw.dc-adws-client")
            .Select(Id).Where(id => id > 0).Distinct().ToArray();
        if (adwsIds.Length > 0)
        {
            var clients = await Rows(tx, """
                with clients as materialized (
                    select distinct e.finding_id,e.domain_id,host(c.address) as address,c.connections,c.first_seen
                    from public.finding_event_copies337 e
                    join public.adws_clients621 c on e.event_id in (c.new_event,c.burst_event)
                        and e.fields->>'SourceAddress'=host(c.address)
                    where e.finding_id=any(@ids) and e.event_kind=5156
                ), inventory as materialized (
                    select d.domain_id,item
                    from (select distinct domain_id from clients) d
                    cross join lateral (
                        select payload_json from public.computers_v6_source_snapshots
                        where domain_id=d.domain_id and collection_status in ('complete','partial')
                        order by source_completed_at_utc desc,source_snapshot_id desc limit 1
                    ) snapshot
                    cross join lateral jsonb_array_elements(case when jsonb_typeof(snapshot.payload_json->'objects')='array'
                        then snapshot.payload_json->'objects' else '[]'::jsonb end) item
                    where item#>>'{sources,dns,status}'='observed' and item#>>'{sources,ad,status}'='observed'
                )
                select c.finding_id,jsonb_build_object('connections',c.connections,
                    'first',to_char(c.first_seen at time zone 'UTC','YYYY-MM-DD HH24:MI:SS "UTC"'),
                    'client',case when count(i.item)=1 then
                        left(min(coalesce(nullif(i.item->>'dnsHostName',''),i.item->>'name')),254) end) as facts
                from clients c left join inventory i on i.domain_id=c.domain_id
                    and (i.item->'ipv4s' ? c.address or i.item->'ipv6s' ? c.address)
                group by c.finding_id,c.connections,c.first_seen
                """, new() { ["ids"] = adwsIds }, ct);
            foreach (var row in rows)
                if (clients.OfType<JsonObject>().FirstOrDefault(item => ProblemJson.Long(item["finding_id"]) == Id(row)) is { } client)
                    row["presentation_facts"] = client["facts"]?.DeepClone();
        }
    }

    internal static async Task AttachKerberosFacts(NpgsqlTransaction tx, IReadOnlyList<JsonObject> rows, CancellationToken ct)
    {
        // Aggregate the complete linked proof, independently of the 20-row detail preview.
        // The API login cannot read the worker's private QW signal documents.
        long Id(JsonObject row) => ProblemJson.Long(row["id"] ?? row["representative"]?["id"]);
        var kerberosIds = rows.Where(r => ProblemJson.Text(r["rule_code"]) is
            "semantic.qw.kerberoasting" or "semantic.qw.asrep-roasting").Select(Id).Where(id => id > 0).Distinct().ToArray();
        if (kerberosIds.Length > 0) {
            var kerberos = await Rows(tx, """
                with latest_event as (
                    select distinct on(finding_id) finding_id,event_id,time_created_utc from finding_event_details337
                    where finding_id=any(@ids) and event_id in(4768,4769)
                    order by finding_id,time_created_utc desc,event_db_id desc
                )
                select e.finding_id,jsonb_build_object(
                    'account',case when count(distinct (lower(e.target_domain_name),lower(e.target_user_name)))=1
                        then left(min(case when nullif(e.target_user_name,'-') is not null
                            then concat_ws('\',nullif(e.target_domain_name,'-'),e.target_user_name) end),256) end,
                    'source',case when count(distinct e.ip_address)=1 then min(nullif(e.ip_address,'-')) end,
                    'count',count(distinct lower(btrim(e.service_name))) filter(where e.event_id=4769),
                    'encryption',case when bool_and(coalesce(lower(trim(c.method->>'TicketEncryptionType')) ~ '^(0x0*17|[+]?0*23)$',false))
                        then 'RC4' end,
                    'minutes',greatest(1,ceil(extract(epoch from (max(e.time_created_utc)-min(e.time_created_utc)))/60)),
                    'time',to_char(max(e.time_created_utc) at time zone 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"')
                ) as presentation_facts
                from latest_event latest join finding_event_details337 e on e.finding_id=latest.finding_id
                    and e.event_id=latest.event_id
                    and e.time_created_utc >= latest.time_created_utc -
                        (case when latest.event_id=4769 then @window else 0 end * interval '1 second')
                join finding_event_copies337 c on (c.finding_id,c.time_created_utc,c.event_id,c.evidence_role)
                    =(e.finding_id,e.time_created_utc,e.event_db_id,e.evidence_role)
                group by e.finding_id
                """, new() { ["ids"] = kerberosIds, ["window"] = new Semantic.Detections.IdentityAttackPolicy().KerberoastSeconds }, ct);
            foreach (var row in rows) {
                var facts = kerberos.OfType<JsonObject>().FirstOrDefault(r => ProblemJson.Long(r["finding_id"]) == Id(row));
                if (facts is not null) row["presentation_facts"] = facts["presentation_facts"]?.DeepClone();
            }
        }
    }

}
