using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Entities;
using Sli.Server.Reporting.V2;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Ad;

internal sealed class AdSecurityQuery
{
    public List<object?> Args { get; } = [];
    public string SelectSql { get; private set; } = "";
    internal string DailySql { get; private set; } = "";
    internal object?[] DailyArgs { get; private set; } = [];
    private string categorySql = "";
    private object?[] categoryArgs = [];
    internal string CategorySql => categorySql;
    internal object?[] CategoryArgs => categoryArgs;
    private int[] selected = [];
    internal int[] Selected=>selected;
    internal bool ChangeCounts { get; private set; }
    private string Param(object value) { Args.Add(value); return "$" + Args.Count; }
    const string TargetSid = "coalesce(nullif(nullif(btrim(event.target_user_sid),'-'),''),nullif(nullif(btrim(facts.account_target_sid),'-'),''))";
    const string TargetName = "coalesce(nullif(nullif(btrim(event.target_user_name),'-'),''),nullif(nullif(btrim(facts.account_target_name),'-'),''))";
    public static AdSecurityQuery Create(AdReportRequest r,JsonArray? cold=null,DateTimeOffset? cutoff=null,bool useColdFacts=false,
        IConfiguration? config=null,bool maintenance=false,bool includeCountedFailures=false,bool indexedChanges=false,
        bool includeColdChanges=true)
    {
        var q = new AdSecurityQuery(); var f = r.Filters;
        bool changes = f["changes_view"] is not null;
        string metadata=",event.day,event.event_count,event.first_seen_utc,event.last_seen_utc,event.summary_key,event.actor,event.target,event.source,event.computer,event.fields::text as compact_fields,event.fields->>'CallerComputerName' as caller_computer ";
        q.selected = f["event_id"] is not null ? [checked((int)f.Int("event_id"))]
            : (changes ? AdSecurity.ChangeEventIds() : AdReportStore.EventIds("security"))
                .Where(id => f.Text("category") is null || AdSecurity.Family(id) == f.Text("category")).ToArray();
        if (changes) q.selected = q.selected.Where(id => AdSecurity.ChangeView(id) is not null).ToArray();
        if (!changes && r.ExcludeAccountLockouts) q.selected = q.selected.Where(id => id != 4740).ToArray();
        string groupKey = "event.summary_key";
        string idKey = "coalesce(event.id,0)";
        string domain = q.Param(r.Domain), codes = q.Param(q.selected);
        string start = q.Param(r.Period!.Start.UtcDateTime), end = q.Param(r.Period.End.UtcDateTime);
        string? counted = includeCountedFailures && !changes && q.selected.Any(id => id is 4625 or 4771 or 4776)
            ? EntityShortSql.FailedLogonCounts(start, end, $"and c.domain_id={domain} and c.event_kind=any({codes})") : null;
        string joins = AdColdFactsSql.Joins(config, authentication:!changes, includeRecordId:changes, countedFailures:counted,
            indexedChanges:changes && indexedChanges ? (domain,start,end) : null, includeColdChanges:includeColdChanges);
        string day = "event.day";
        const string securityChannel = "(channel.value='Security' and ((event.event_id=1102 and provider.value='Microsoft-Windows-Eventlog') or (event.event_id<>1102 and provider.value='Microsoft-Windows-Security-Auditing')))";
        string lowerBound = changes ? $"event.time_created_utc>={start}"
            : $"(case when {day} is null then event.time_created_utc>={start} else {day}>=({start} at time zone 'UTC')::date end)";
        string scope = $" where event.domain_id={domain} and server.role='domain_controller' and {securityChannel} and {lowerBound} and event.time_created_utc<{end}";
        if (r.SecurityServers is { } servers) scope += $" and event.server_id=any({q.Param(servers)})";
        string selection = $"event.event_id=any({codes})";
        void Identity(string name, string sid, string value)
        {
            if (f.Text(name) is not {} filter) return;
            string p = q.Param(filter); selection += $" and (lower(coalesce({sid},''))=lower({p}) or lower(coalesce({value},''))=lower({p}))";
        }
        string actorName = changes
            ? "coalesce(nullif(nullif(btrim(event.method#>>'{$principals,SubjectUserName}'),''),'-'),nullif(nullif(btrim(event.fields->>'SubjectUserName'),''),'-'),event.subject_user_name)"
            : "event.subject_user_name";
        string actorSid = changes ? "coalesce(nullif(event.method#>>'{$principals,SubjectUserSid}','-'),nullif(event.fields->>'SubjectUserSid','-'),event.subject_user_sid)" : "event.subject_user_sid";
        string targetName = changes ? $"coalesce(event.method->'$principals'->>'TargetUserName',{TargetName})" : TargetName;
        string targetSid = changes
            ? $"coalesce({TargetSid},nullif(event.method->'$principals'->>'TargetSid','-'),nullif(event.method->'$principals'->>'TargetUserSid','-'))"
            : TargetSid;
        if (changes && maintenance)
        {
            if (q.selected.Contains(4719))
                selection += " and case when event.event_id=4719 then public.sli_audit_apply421(event.id,event.time_created_utc) is null else true end";
            if (q.selected.Any(id => AdSecurity.IsDirectoryChange(id)) && AdSecurity.OwnAuditGpo(config, r.Domain) is { } objectId)
                selection += $" and (not event.event_id=any({q.Param(AdSecurity.DirectoryChangeEventIds)}) or lower(trim(both '{{}}' from event.target)) is distinct from {q.Param(objectId.ToString())})";
        }
        Identity("actor", actorSid, actorName);
        if (changes && f.Text("target_account") is {} account)
        {
            // A member is the affected object on a membership change.
            string member = q.Param(account);
            selection += $" and ((not event.event_id=any({q.Param(AdHistory.Ids("SECURITY_EVENTS_GROUP_EVENT_IDS"))}) and (lower({targetSid})=lower({member}) or lower({targetName})=lower({member}) or lower({DomainChangeNames.ObjectDn})=lower({member}))) or lower(facts.membership_member_sid)=lower({member}) or lower(facts.membership_member_name)=lower({member}))";
        }
        else
        {
            Identity("target_account", targetSid, targetName);
            if (f["target_account"] is not null) selection += $" and not event.event_id=any({q.Param(AdHistory.Ids("SECURITY_EVENTS_GROUP_EVENT_IDS"))})";
        }
        Identity("group", targetSid, targetName);
        if (f["group"] is not null) selection += $" and event.event_id=any({q.Param(AdHistory.Ids("SECURITY_EVENTS_GROUP_EVENT_IDS"))})";
        if (f.Text("source_host") is {} host) selection += $" and lower(server.hostname)=lower({q.Param(host)})";
        if (f.Text("q") is {} text)
        {
            string fields = changes ? $",{DomainChangeNames.ObjectDn},(event.fields-'ObjectDN'-'NewObjectDN')::text, facts.account_name_before, facts.account_name_after"
                : counted is null ? "" : ",event.source,event.fields->'failed_logon_samples'";
            selection += $" and concat_ws(' ',{actorSid},{actorName},{targetSid},{targetName},facts.membership_member_sid,facts.membership_member_name,server.hostname{fields}) ilike {q.Param("%" + text.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_") + "%")}";
        }
        if (f["event_db_id"] is not null) selection += $" and event.id={q.Param(f.Int("event_db_id"))}";
        if (f["entity_id"] is not null)
        {
            string entity = q.Param(f.Int("entity_id"));
            string match = EntityShortSql.Matches(entity);
            if (changes && q.selected.Any(id => AdSecurity.IsDirectoryChange(id)))
                match = $"""
                    ({match} or (event.event_id in (5136,5137,5139,5141) and exists(
                        select 1 from ad_context_entity_aliases a
                        where a.domain_id=event.domain_id and a.entity_id={entity} and a.alias_type='object_guid'
                          and a.normalized_value=lower(btrim(event.target,chr(123)||chr(125))))))
                    """;
            selection += " and " + match;
        }
        if (f.Text("outcome") is {} outcome)
        {
            string mixed = q.Param(AdHistory.Ids("SECURITY_EVENTS_MIXED_OUTCOME_EVENT_IDS"));
            string changesWithImplicitSuccess = q.Param(AdHistory.Ids("SECURITY_CHANGE_AUDIT_SUCCESS_EVENT_IDS"));
            string Match(string value)
            {
                var values = AdHistory.Taxonomy["SECURITY_AUDIT_" + value.ToUpperInvariant() + "_KEYWORDS"]!.AsArray().Select(n => n!.GetValue<string>()).ToArray();
                return $"(lower(coalesce(keywords.value,''))=any({q.Param(values)}) or replace(lower(coalesce(keywords.value,'')),' ','') like '%audit{value}%')";
            }
            string auditFailure = Match("failure");
            string WithOutcome(string value)
            {
                var ids = AdHistory.Map("_SECURITY_EVENT_STATIC_OUTCOME_BY_EVENT_ID")
                    .Where(pair => pair.Value?.ToString() == value).Select(pair => int.Parse(pair.Key)).ToArray();
                string mixedOutcome = value == "failure" ? auditFailure : Match(value);
                string changeOutcome = value == "failure" ? auditFailure : $"not {auditFailure}";
                return $"(event.event_id=any({q.Param(ids)}) or (event.event_id=any({mixed}) and {mixedOutcome}) or (event.event_id=any({changesWithImplicitSuccess}) and {changeOutcome}))";
            }
            selection += outcome switch
            {
                "success" or "failure" => " and " + WithOutcome(outcome),
                _ => $" and not ({WithOutcome("success")} or {WithOutcome("failure")})",
            };
        }
        // Find present kinds in one pass. The short-store time indexes do not
        // index Windows event kinds: a probe for every absent kind repeatedly
        // scanned the same retained window. Cursor paging must not narrow it.
        string categoryJoins = joins;
        string where = $"{scope} and {selection}";
        q.categorySql = $"""
            with present as materialized (
                select event.event_id {categoryJoins} {where} group by event.event_id
            )
            select selected.event_id,case when exists(select 1 from semantic_processing_outbox
                where job_kind='normalize_event' and status in ('queued','leased')) then exists(select 1 {categoryJoins}
                {where} and event.event_id=selected.event_id
                and exists(select 1 from semantic_processing_outbox job where job.source_event_id=event.id
                    and job.job_kind='normalize_event' and job.status in ('queued','leased') offset 0)
                offset 0) else false end as processing_unfinished
            from present selected
            """;
        q.categoryArgs = q.Args.ToArray();
        q.DailyArgs = q.Args.ToArray();
        q.DailySql = $"select to_char(event.time_created_utc at time zone ${q.Args.Count + 1},'YYYY-MM-DD') as date,event.event_id,sum(event.event_count) as count " + joins + where + " group by 1,event.event_id order by 1,event.event_id";
        if (changes)
        {
            q.SelectChanges(r, joins, scope, selection, actorName, actorSid, targetName, targetSid);
            return q;
        }
        string pageWhere = "attempt_row=1", windowWhere = where;
        if (!string.IsNullOrEmpty(r.Cursor))
        {
            var before = AdSecurity.DecodeGroupCursor(r.Cursor, r.Domain, r.Period, f);
            string time = q.Param(before.Time.UtcDateTime);
            windowWhere += $" and event.time_created_utc<={time}";
            pageWhere += $" and (time_created_utc,coalesce(event_db_id,0),summary_key)<({time},{q.Param(before.Id)},{q.Param(before.Group)})";
        }
        string limit = q.Param(r.Limit + 1);
        string timeLimit = string.IsNullOrEmpty(r.Cursor) ? limit : $"({limit}+1)";
        // Each distinct timestamp contributes at least one displayed row. Seek at
        // most limit+1 timestamps using the time index (one extra for a fully
        // consumed cursor timestamp), then keep every event at
        // those times so reimports/pairs stay intact, including at the cursor.
        // This bounds the pairing windows without cutting a group in half.
        // Pair different Windows failure event kinds one-to-one, without a time bucket.
        // Missing client/account identities cannot establish a shared attempt.
        // Both grouping steps precede the cursor so a pair cannot cross pages.
        string attempt = "summary_key," + "server_id,time_created_utc,target_key,client_key,attempt_ordinal,case when failed and target_key is not null and client_key is not null and target_key<>'—' and client_key<>'—' and target_key!~'^%%[0-9]+$' and client_key!~'^%%[0-9]+$' then 0 else event_db_id end";
        q.SelectSql = $"""
            with page_times as materialized (
                select distinct event.time_created_utc {categoryJoins} {windowWhere}
                order by event.time_created_utc desc limit {timeLimit}
            ), source_rows as (
                select event.id as event_db_id,event.domain_id,event.server_id,event.channel_id,event.provider_id,event.event_record_id,event.event_id,event.time_created_utc,
                    server.hostname as source_host,keywords.value as audit_keywords,event.subject_user_sid,event.subject_user_name,
                    {TargetSid} as target_user_sid,{TargetName} as target_user_name,
                    facts.membership_member_sid,facts.membership_member_name,facts.account_name_before,facts.account_name_after,facts.result_code,event.source_core_sha256,facts.source_facts_sha256 {metadata},
                    lower(coalesce(nullif(nullif(btrim({TargetName}),'-'),''),nullif(nullif(btrim({TargetSid}),'-'),''))) as target_key,
                    lower(coalesce(nullif(nullif(btrim(event.ip_address),'-'),''),nullif(nullif(btrim(event.workstation_name),'-'),''))) as client_key,
                    (event.event_id in (4625,4771) or event.event_id=4776 and lower(coalesce(keywords.value,''))=any({q.Param(AdHistory.Taxonomy["SECURITY_AUDIT_FAILURE_KEYWORDS"]!.AsArray().Select(n => n!.GetValue<string>()).ToArray())})) as failed,
                    row_number() over(partition by {groupKey},event.server_id,event.channel_id,event.provider_id,event.event_record_id,event.event_id,event.time_created_utc,
                        case when event.event_record_id>0 then 0 else {idKey} end order by event.id desc) as import_row
                {joins} {windowWhere}
                    and event.time_created_utc>=(select min(time_created_utc) from page_times)
            ), attempt_events as (
                select *,row_number() over(partition by summary_key,server_id,time_created_utc,target_key,client_key,event_id,failed order by event_db_id desc) as attempt_ordinal
                from source_rows where import_row=1
            ), attempt_rows as (
                select *,row_number() over(partition by {attempt} order by event_db_id desc) as attempt_row,
                    array_remove(array_agg(event_db_id) over(partition by {attempt}),null) as related_event_db_ids
                from attempt_events
            )
            select * from attempt_rows where {pageWhere} order by time_created_utc desc,coalesce(event_db_id,0) desc,summary_key desc limit {limit}
            """;
        return q;
    }

    private void SelectChanges(AdReportRequest request, string joins, string scope, string selection,
        string actorName, string actorSid, string targetName, string targetSid)
    {
        ChangeCounts = true;
        string view = Param(request.Filters.Text("changes_view")!);
        var categories = AdSecurity.ChangeViews.Skip(1).Select(name =>
            (Name: name, Codes: Param(selected.Where(id => AdSecurity.ChangeView(id) == name).ToArray()))).ToArray();
        string category = string.Join(" ", categories.Select(pair => $"when event.event_id=any({pair.Codes}) then '{pair.Name}'"));
        string counts = string.Join(", ", AdSecurity.ChangeViews.Select(name =>
            $"count(*) filter (where tab='{name}' and group_anchor=event_db_id) as \"{name}\""));
        const string requiresField = "4719,4728,4729,4732,4733,4756,4757";
        string groupId = request.Filters.Text("repeat_mode") == "collapsed"
            ? $"case when event_id=5136 or event_db_id in (select unnest(ids) from membership_groups) or initiator_key is null or object_key is null or (event_id in ({requiresField}) and object_field is null) then event_db_id else 0 end"
            : "event_db_id";
        string filter = request.Filters["batch"] is not null
            ? $"group_anchor={Param(request.Filters.Int("batch"))}"
            : "group_anchor=event_db_id";
        // The Home preview excludes lockouts, but its link opens the full Changes report.
        // Exclude only after grouping by event_id, before ordering and limiting the preview.
        // This preserves the all-tab count and never loads lockout details for the preview.
        if (request.ExcludeAccountLockouts) filter += " and event_id<>4740";
        bool ascending = request.Filters.Text("changes_order") == "asc";
        string order = ascending ? "asc" : "desc";
        string comparison = ascending ? ">" : "<";
        string seek = "";
        if (request.Cursor is {} cursor)
        {
            var after = AdSecurity.DecodeGroupCursor(cursor, request.Domain, request.Period!, request.Filters);
            seek = $"where (time_created_utc,event_db_id){comparison}({Param(after.Time.UtcDateTime)},{Param(after.Id)})";
        }
        string limit = Param(request.Limit + 1);
        string NativeValue(string value) => $"btrim(coalesce({value},'')) not in ('','-','—')";
        string AuditValue(string key, string alias, string prefix = "")
        {
            string Clean(string field) => $"nullif(nullif(nullif(btrim({prefix}operation_values->>'{field}'),''),'-'),'—')";
            return $"left(coalesce({Clean(key)},{Clean(alias)}),512)";
        }
        string auditDelta = AuditValue("AuditPolicyChanges", "audit_policy_changes");
        string AttributeValue(string group)
        {
            var names = AdHistory.Taxonomy[$"_SECURITY_EVENT_{group}_ATTRIBUTE_FIELDS"]!.AsArray()
                .Where(pair => pair![1]!.ToString() != "old_user_account_control")
                .SelectMany(pair => pair![0]!.AsArray().Select(name => name!.ToString())).ToArray();
            return $"exists(select 1 from jsonb_each_text(fields) attribute where attribute.key=any({Param(names)}) and {NativeValue("attribute.value")})";
        }
        string accountAttributes = AttributeValue("ACCOUNT");
        string groupAttributes = AttributeValue("GROUP");
        string namedMember = $"({NativeValue("membership_member_name")} or {NativeValue("membership_member_sid")})";
        string namedGroup = $"({NativeValue("target_user_name")} or {NativeValue("target_user_sid")})";
        const string stableOperation = "4720,4722,4725,4726,4727,4730,4731,4734,4740,4754,4758,4767";
        // A filter can select the main operation without selecting its companion record.
        // Read neighboring operation types inside the same domain and time bounds.
        string sourceFilter = request.Export ? selection : $"event.event_id=any({Param(AdSecurity.ChangeEventIds())})";
        // Adjacent records on the same controller can describe the same operation.
        // Keep independent attribute changes and records with more than one candidate.
        string sideEvents = request.Export ? "select null::bigint as side_id,null::bigint as main_id where false" : $"""
            with neighbors as (
                select side.event_db_id,side.event_id,side.server_id,side.initiator_key,side.object_key,
                    side.time_created_utc,side.compact_fields,neighbor.record_id,true as is_side
                from candidates side
                cross join lateral (values (side.event_record_id-1),(side.event_record_id+1)) neighbor(record_id)
                where side.event_record_id>0 and side.event_id in (4735,4737,4755,4738)
                  and side.initiator_key is not null and side.object_key is not null
                union all
                select primary_event.event_db_id,primary_event.event_id,primary_event.server_id,
                    primary_event.initiator_key,primary_event.object_key,primary_event.time_created_utc,null,
                    primary_event.event_record_id,false
                from candidates primary_event
                where primary_event.event_record_id>0 and primary_event.event_id in (4732,4733,4728,4729,4756,4757,4720,4722,4725,4726)
                  and primary_event.initiator_key is not null and primary_event.object_key is not null
            ), same_record as (
                select neighbors.*,
                    array_agg(event_db_id) filter (where not is_side) over record_key as primary_ids,
                    array_agg(event_id) filter (where not is_side) over record_key as primary_kinds,
                    array_agg(time_created_utc) filter (where not is_side) over record_key as primary_times
                from neighbors
                window record_key as (partition by server_id,record_id,initiator_key,object_key order by event_db_id
                    rows between unbounded preceding and unbounded following)
            )
            select side.event_db_id as side_id, min(primary_event.event_db_id) as main_id
            from same_record side
            cross join lateral unnest(side.primary_ids,side.primary_kinds,side.primary_times)
                primary_event(event_db_id,event_id,time_created_utc)
            cross join lateral (select side.compact_fields::jsonb as fields) native
            where side.is_side and primary_event.time_created_utc between side.time_created_utc - interval '2 seconds'
                and side.time_created_utc + interval '2 seconds' and (
                (side.event_id,primary_event.event_id) in ((4735,4732),(4735,4733),(4737,4728),(4737,4729),(4755,4756),(4755,4757))
                    and not exists(select 1 from jsonb_each_text(fields) attr where {NativeValue("attr.value")})
                or side.event_id=4738 and primary_event.event_id in (4720,4722,4725,4726)
                    and not exists(select 1 from jsonb_each_text(fields - array['OldUacValue','NewUacValue']) attr where {NativeValue("attr.value")})
                    and (not {NativeValue("fields->>'OldUacValue'")} and not {NativeValue("fields->>'NewUacValue'")}
                         or case when fields->>'OldUacValue' ~* '^0x[0-9a-f]+$' and length(fields->>'OldUacValue')<=10
                                   and fields->>'NewUacValue' ~* '^0x[0-9a-f]+$' and length(fields->>'NewUacValue')<=10 then
                             (('x'||lpad(substr(fields->>'OldUacValue',3),8,'0'))::bit(32)::int #
                              ('x'||lpad(substr(fields->>'NewUacValue',3),8,'0'))::bit(32)::int) = 1
                             and (('x'||lpad(substr(fields->>'NewUacValue',3),8,'0'))::bit(32)::int & 1) =
                                 case primary_event.event_id when 4722 then 0 when 4725 then 1 end
                         else false end)
            )
            group by side.event_db_id having count(*)=1
            """;
        const string attributeWhitespace = """U&'\0009\000A\000B\000C\000D\0020\0085\00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000'""";
        // The source contains Windows events only. Preserve the earlier record as
        // evidence and never infer a pair from the member and timestamp alone.
        // Keep larger sequences out of repeat grouping so add/remove/add stays visible.
        string membershipGroups = request.Export || request.Filters.Text("repeat_mode") != "collapsed"
            ? "select null::bigint[] as ids where false"
            : """
                select array_agg(event_db_id order by event_record_id) as ids
                from candidates
                where event_id in (4728,4729,4732,4733,4756,4757)
                  and initiator_key is not null and object_key is not null
                  and object_field is not null and object_field not in ('s-1-0-0','—')
                group by domain_id,server_id,initiator_key,object_key,object_field,
                         date_trunc('second',time_created_utc)
                having count(*)>2 or (count(*)=2 and bool_and(matches_filter)
                   and (min(event_id),max(event_id)) in ((4728,4729),(4732,4733),(4756,4757))
                   and min(event_record_id)>0 and max(event_record_id)>min(event_record_id)
                   and bool_and(coalesce(audit_keywords,'') not ilike '%failure%')
                   and min(coalesce(audit_keywords,''))=max(coalesce(audit_keywords,'')))
            """;
        string directoryPairs = request.Export || request.Filters.Text("repeat_mode") != "collapsed" || !selected.Contains(5136)
            ? "select null::bigint as side_id,null::bigint as main_id,null::text as old_value,null::text as new_value where false"
            : $"""
            select side_id,main_id,old_value,new_value from (
                select min(event_db_id) filter(where op_type='%%14675') as side_id,
                    min(event_db_id) filter(where op_type='%%14674') as main_id,
                    min(btrim(operation_values->>'AttributeValue',{attributeWhitespace})) filter(where op_type='%%14675') as old_value,
                    min(btrim(operation_values->>'AttributeValue',{attributeWhitespace})) filter(where op_type='%%14674') as new_value
                from candidates
                where event_id=5136 and op_correlation is not null and op_object_guid is not null and object_field is not null
                  and object_field <> 'member'
                group by domain_id,server_id,op_correlation,op_object_guid,object_field
                having count(*)=2 and bool_and(matches_filter is true and template_marker is null and initiator_key is not null)
                    and count(distinct initiator_key)=1
                    and min(time_created_utc) filter(where op_type='%%14675')<=min(time_created_utc) filter(where op_type='%%14674')
            ) pairs where {NativeValue("old_value")} and {NativeValue("new_value")}
                and old_value !~ '^%%[0-9]+$' and new_value !~ '^%%[0-9]+$'
            {CertificateTemplateChange.Pairs}
            """;
        string directorySamPairs = request.Export || request.Filters.Text("repeat_mode") != "collapsed" || !selected.Contains(5136)
            ? "select null::bigint as side_id,null::bigint as main_id where false"
            : $"""
            select side.event_db_id as side_id, min(primary_event.event_db_id) as main_id
            from candidates side
            join ad_context_entity_aliases guid_alias
                on guid_alias.domain_id=side.domain_id
                and guid_alias.alias_type='object_guid'
                and guid_alias.normalized_value=lower(btrim(side.op_object_guid::text,chr(123)||chr(125)))
            join ad_context_entity_aliases sid_alias
                on sid_alias.domain_id=guid_alias.domain_id
                and sid_alias.entity_id=guid_alias.entity_id
                and sid_alias.alias_type='object_sid'
            left join directory_pairs dp
                on dp.main_id=side.event_db_id
            join candidates primary_event
                on primary_event.domain_id=side.domain_id
                and primary_event.server_id=side.server_id
                and primary_event.initiator_key=side.initiator_key
                and primary_event.object_key=upper(sid_alias.normalized_value)
                and primary_event.time_created_utc between side.time_created_utc - interval '2 seconds'
                    and side.time_created_utc + interval '2 seconds'
                and (
                    (side.object_field='member' and (
                        side.op_type='%%14674' and primary_event.event_id in (4728,4732,4756)
                        or side.op_type='%%14675' and primary_event.event_id in (4729,4733,4757)
                    )
                    and nullif(lower(btrim(side.operation_values->>'AttributeValue',{attributeWhitespace})),'') not in ('','-')
                    and (
                        lower(btrim(coalesce(primary_event.membership_member_name,''),{attributeWhitespace}))
                            = lower(btrim(side.operation_values->>'AttributeValue',{attributeWhitespace}))
                        or lower(btrim(coalesce(primary_event.membership_member_sid,''),{attributeWhitespace}))
                            = lower(btrim(side.operation_values->>'AttributeValue',{attributeWhitespace}))
                        or exists (
                            select 1 from ad_context_entity_aliases ma1
                            join ad_context_entity_aliases ma2
                                on ma2.domain_id=ma1.domain_id and ma2.entity_id=ma1.entity_id
                            where ma1.domain_id=side.domain_id
                              and ma1.normalized_value=lower(btrim(side.operation_values->>'AttributeValue',{attributeWhitespace}))
                              and ma2.normalized_value in (
                                  lower(btrim(coalesce(primary_event.membership_member_sid,''),{attributeWhitespace})),
                                  lower(btrim(coalesce(primary_event.membership_member_name,''),{attributeWhitespace}))
                              )
                        )
                    ))
                    or (side.object_field='useraccountcontrol'
                        and primary_event.event_id in (4722,4725)
                        and dp.old_value ~ '^[0-9]+$' and length(dp.old_value)<=10
                        and dp.new_value ~ '^[0-9]+$' and length(dp.new_value)<=10
                        and (dp.old_value::bigint # dp.new_value::bigint) = 2
                        and (dp.new_value::bigint & 2) = case primary_event.event_id when 4722 then 0 when 4725 then 2 end
                    )
                )
            where side.event_id=5136
              and side.op_object_guid is not null
              and side.object_field in ('member','useraccountcontrol')
              and side.initiator_key is not null
              and side.template_marker is null
            group by side.event_db_id
            having count(distinct primary_event.event_db_id)=1
            """;
        string problemColumns = "", problemJoin = "", auditJoin = "";
        string auditProblem = "null::bigint";
        if (request.ChangeProblemDomains is not { Length: 0 })
        {
            string domains = request.ChangeProblemDomains is null ? "null" : Param(request.ChangeProblemDomains);
            // Resolve evidence IDs first. Keep the ID constraint inside the
            // visibility lookup so the protected view is not scanned for each event.
            string visibleFindings = $"""
                cross join lateral (
                    select findings.id,findings.rule_code,findings.severity
                    from findings_active findings
                    where findings.id=linked.finding_id and {EventsJournalReader.ProblemLinkVisibility(domains)}
                    offset 0
                ) findings
                """;
            if (request.Filters.Text("repeat_mode") == "collapsed" && selected.Contains(4719))
            {
                auditProblem = "audit_link.problem_id";
                auditJoin = $"""
                    left join lateral (
                        select findings.id as problem_id
                        from (
                            select distinct finding_id from finding_event_details337
                            where event.event_id=4719 and event_db_id=event.id
                        ) linked
                        {visibleFindings}
                        order by case findings.severity when 'critical' then 0 when 'high' then 1 when 'medium' then 2 else 3 end, findings.id desc
                        limit 1
                    ) audit_link on true
                    """;
            }
            string evidence = request.Filters["batch"] is not null || request.Filters.Text("repeat_mode") != "collapsed"
                ? "select page.event_db_id"
                : "select event_db_id from grouped where tab=page.tab and group_anchor=page.event_db_id";
            problemColumns = ",problem_link.problem_id,problem_link.problem_severity";
            problemJoin = $"""
                left join lateral (
                    select findings.id as problem_id,findings.severity as problem_severity
                    from (
                        select distinct finding_id from finding_event_details337 where event_db_id in (
                            with main_events as ({evidence})
                            select event_db_id from main_events
                            union all select side_id from side_links join main_events on main_id=event_db_id
                        )
                    ) linked
                    {visibleFindings}
                    order by (findings.id=page.audit_problem_id) desc nulls last,
                        (page.event_id=4740 and findings.rule_code='semantic.qw.password-brute-force') desc,
                        case findings.severity when 'critical' then 0 when 'high' then 1 when 'medium' then 2 else 3 end, findings.id desc
                    limit 1
                ) problem_link on true
                """;
        }
        SelectSql = $"""
            with candidates as materialized (
                select event.id as event_db_id,event.domain_id,event.server_id,event.event_record_id,event.event_id,event.time_created_utc,
                    server.hostname as source_host,channel.value as event_channel,keywords.value as audit_keywords,
                    {actorSid} as subject_user_sid, {actorName} as subject_user_name,
                    coalesce(event.method->'$principals'->>'SubjectDomainName',event.fields->>'SubjectDomainName') as subject_domain_name,
                    {targetSid} as target_user_sid,{targetName} as target_user_name,
                    facts.membership_member_sid,facts.membership_member_name,facts.account_name_before,facts.account_name_after,
                    facts.result_code,event.source_core_sha256,facts.source_facts_sha256,
                    case when event.event_id=5136 and event.method ? '$certificate_template' then (event.fields-'AttributeValue')::text
                         else event.fields::text end as compact_fields,
                    {CertificateTemplateChange.Projection},
                    {DomainChangeNames.Projection},
                    coalesce(event.fields->>'CallerComputerName',event.fields->>'CallerComputer') as caller_computer,
                    coalesce(event.method->'$principals'->>'IpAddress', event.method->'$principals'->>'ClientAddress',
                             event.method->'$principals'->>'SourceNetworkAddress',event.source) as source_ip,
                    {selection} as matches_filter,
                    {auditProblem} as audit_problem_id,
                    case {category} end as change_view,
                    case when event.event_id in ({string.Join(',', AdSecurity.DirectoryChangeEventIds)}) then event.target end as directory_target,
                    case when {actorSid} ~* '^S-1-[0-9]+(-[0-9]+)+$' and {actorSid}<>'S-1-0-0' then
                        case when {actorSid} in ('S-1-5-18','S-1-5-19','S-1-5-20') then server.id||':' else '' end || upper({actorSid})
                         when event.event_id=4740 and lower(split_part({actorName},chr(92),-1))=lower(split_part(server.hostname,'.',1)||'$')
                         then 'controller:'||server.id
                         when event.event_id=5136 and {actorName} is not null then
                            'subject:'||lower(nullif(event.method->'$principals'->>'SubjectDomainName','-'))||chr(92)||lower({actorName})
                    end as initiator_key,
                    case when event.event_id in ({string.Join(',', AdSecurity.DirectoryChangeEventIds)}) then 'directory:'||lower(nullif(btrim(event.target,chr(123)||chr(125)),''))
                         when event.event_id=4719 then 'audit:'||server.id
                         when event.event_id=4739 then 'domain:'||event.domain_id
                         when {targetSid} ~* '^S-1-[0-9]+(-[0-9]+)+$' and {targetSid}<>'S-1-0-0' then upper({targetSid})
                    end as object_key,
                    case when event.event_id in (4728,4729,4732,4733,4756,4757)
                            then lower(coalesce(nullif(nullif(btrim(facts.membership_member_sid),'-'),''),
                                                nullif(nullif(btrim(facts.membership_member_name),'-'),'')))
                         when event.event_id=5136 then lower(nullif(btrim(event.fields->>'AttributeLDAPDisplayName'),''))
                         when event.event_id=4719 then lower(nullif(btrim(event.fields->>'SubcategoryGuid'),''))
                    end as object_field,
                    case when event.event_id=5136 and event.method ? '$certificate_template' then null
                         when event.event_id not in ({stableOperation},4728,4729,4732,4733,4756,4757)
                         then event.fields end as operation_values,
                    case when event.event_id=5136 and pg_input_is_valid(event.target,'uuid')
                        then nullif(event.target::uuid,'00000000-0000-0000-0000-000000000000'::uuid) end as op_object_guid,
                    case when event.event_id=5136 and pg_input_is_valid(event.fields->>'OpCorrelationID','uuid')
                        then nullif((event.fields->>'OpCorrelationID')::uuid,'00000000-0000-0000-0000-000000000000'::uuid) end as op_correlation,
                    case when event.event_id=5136 then event.fields->>'OperationType' end as op_type
                {joins} {auditJoin} {scope} and {sourceFilter} and event.day is null and event.id>0
            ), directory_pairs as materialized ({directoryPairs}
            ), noop_directory_pairs as materialized (
                select side_id, main_id from directory_pairs
                where old_value is not null and new_value is not null
                  and btrim(old_value) = btrim(new_value)
            ), directory_sam_pairs as materialized ({directorySamPairs}
            ), membership_groups as materialized ({membershipGroups}
            ), membership_pairs as materialized (
                select ids[1] as side_id,ids[2] as main_id from membership_groups where cardinality(ids)=2
            ), companion_records as ({sideEvents}
            ), side_links as materialized (
                select companion.side_id,coalesce(pair.main_id,companion.main_id) as main_id
                from companion_records companion left join membership_pairs pair on pair.side_id=companion.main_id
                union all select dp.side_id,coalesce(pair.main_id,sam.main_id,dp.main_id) as main_id
                from directory_pairs dp
                left join directory_sam_pairs sam on sam.side_id=dp.main_id
                left join membership_pairs pair on pair.side_id=sam.main_id
                union all select sam.side_id,coalesce(pair.main_id,sam.main_id) as main_id
                from directory_sam_pairs sam
                left join membership_pairs pair on pair.side_id=sam.main_id
                union all select side_id,main_id from membership_pairs
            ), matched_side_ids as materialized (
                select side_links.side_id
                from side_links
                join candidates main on main.event_db_id=side_links.main_id
                where main.matches_filter
                union all select side_id from noop_directory_pairs
                union all select main_id from noop_directory_pairs
            ), grouped as materialized (
                select candidates.*,tabs.tab,first_value(event_db_id) over batch as group_anchor,
                    count(*) over batch as repeat_count,min(time_created_utc) over batch as first_seen_utc,
                    bool_or(event_id=4719 and {auditDelta} is not null)
                        over batch as audit_has_value,
                    audit_problem_id is not null
                        and min(coalesce(source_host,'')) over batch=max(coalesce(source_host,'')) over batch as audit_batch_same_host,
                    audit_problem_id is not null and count(initiator_key) over batch=count(*) over batch
                        and min(initiator_key) over batch=max(initiator_key) over batch as audit_batch_same_actor
                from candidates cross join lateral (values ('all'),(change_view)) tabs(tab)
                where matches_filter and not exists(
                    select 1 from matched_side_ids excluded where excluded.side_id=candidates.event_db_id
                )
                window batch as (partition by tab,audit_problem_id,event_id,
                    case when audit_problem_id is null then server_id end,
                    case when audit_problem_id is null then initiator_key end,
                    case when audit_problem_id is null then object_key end,
                    case when audit_problem_id is null then object_field end,
                    case when audit_problem_id is null then audit_keywords end,
                    case when audit_problem_id is null then result_code end,
                    case when audit_problem_id is null then operation_values end,
                    case when audit_problem_id is null then caller_computer end,
                    case when audit_problem_id is null then source_ip end,
                    case when audit_problem_id is null then {groupId} end
                    order by time_created_utc desc,event_db_id desc rows between unbounded preceding and unbounded following)
            ), selected_rows as materialized (
                select * from grouped where tab={view} and {filter}
            ), column_values as (
                select
                    case event_id
                        when 4738 then {accountAttributes}
                        when 4735 then {groupAttributes}
                        when 4737 then {groupAttributes}
                        when 4755 then {groupAttributes}
                        when 4764 then {NativeValue("coalesce(fields->>'NewGroupType',fields->>'new_group_type')")}
                        when 4781 then {NativeValue("account_name_after")}
                        when 4719 then audit_has_value
                        when 4739 then {NativeValue("fields->>'MinPasswordLength'")} or {NativeValue("fields->>'PasswordHistoryLength'")} or {NativeValue("fields->>'LockoutThreshold'")}
                        when 5136 then template_origin is not null or op_type in ('%%14674','%%14675') or lower(fields->>'AttributeLDAPDisplayName') in ('description','displayname','userprincipalname','versionnumber','samaccountname','grouptype','gpoptions','useraccountcontrol','member')
                            and {NativeValue("fields->>'AttributeValue'")}
                        else event_id in ({stableOperation},5137,5139,5141)
                            or event_id in (4723,4724)
                            or (event_id in (4728,4729,4732,4733,4756,4757) and {namedMember} and {namedGroup})
                    end as has_value, event_id in (4723,4724)
                        or event_id=5136 and {NativeValue("fields->>'AttributeLDAPDisplayName'")} as field_only
                from selected_rows cross join lateral (select compact_fields::jsonb as fields) native
            ), columns as (
                select coalesce(bool_or(has_value or field_only),false) as column_field,
                       coalesce(bool_or(has_value),false) as column_value,
                       count(*)>0 as column_result
                from column_values
            ), counts as (
                select {counts},(select count(*) from selected_rows) as display_count from grouped
            ), page as (
                select * from selected_rows {seek} order by time_created_utc {order},event_db_id {order} limit {limit}
            ), audit_deltas as materialized (
                select member.tab,member.group_anchor,jsonb_agg(distinct delta.value order by delta.value) as observed_values,
                    jsonb_agg(distinct pair.setting order by pair.setting) as audit_settings
                from grouped member
                join page anchor on anchor.tab=member.tab and anchor.event_db_id=member.group_anchor
                cross join lateral (values ({AuditValue("AuditPolicyChanges", "audit_policy_changes", "member.")},
                    {AuditValue("SubcategoryGuid", "audit_subcategory_guid", "member.")})) delta(value,guid)
                cross join lateral (values (jsonb_build_object('subcategory_guid',delta.guid,'observed_value',delta.value))) pair(setting)
                where {Param(request.Filters["batch"] is null)} and anchor.audit_problem_id is not null
                    and anchor.repeat_count>1 and anchor.group_anchor=anchor.event_db_id
                    and {NativeValue("delta.value")}
                group by member.tab,member.group_anchor
            )
            select page.*,counts.*,columns.*{problemColumns},previous.old_value as directory_previous_value,
                previous.main_id is not null as directory_pair,
                audit_deltas.observed_values as audit_delta_values,
                audit_deltas.audit_settings as audit_setting_values,
                (select min(btrim(side.operation_values->>'AttributeValue',{attributeWhitespace}))
                 from side_links join candidates side on side.event_db_id=side_id
                 where side_links.main_id=page.event_db_id and side.event_id=5136 and side.object_field='member'
                   and nullif(btrim(side.operation_values->>'AttributeValue',{attributeWhitespace}),'') is not null) as side_member_name,
                (select jsonb_agg(jsonb_build_object('event_db_id',side_id,'event_id',side.event_id,
                    'event_record_id',side.event_record_id,'time_created_utc',side.time_created_utc) order by side.time_created_utc,side_id)
                 from side_links join candidates side on side.event_db_id=side_id where main_id=page.event_db_id) as side_events
            from counts cross join columns left join page on true
            left join directory_pairs previous on previous.main_id=page.event_db_id
            left join audit_deltas on audit_deltas.tab=page.tab and audit_deltas.group_anchor=page.event_db_id
            {problemJoin}
                order by page.time_created_utc {order},page.event_db_id {order}
            """;
    }
    public async Task<JsonObject> CategoriesAsync(NpgsqlConnection db, CancellationToken ct)
    {
        var rows = await ReadAsync(db, categorySql, ct, categoryArgs); var result = new JsonObject();
        foreach (string family in AdHistory.Map("_SECURITY_EVENT_FAMILY_BY_EVENT_ID").Select(p => p.Value!.GetValue<string>()).Distinct().Order(StringComparer.Ordinal))
        {
            var matches = rows.Where(r => AdSecurity.Family(r.Int("event_id")) == family).ToArray();
            string state = !selected.Any(id => AdSecurity.Family(id) == family) ? "not_selected" : matches.Any(r => r["processing_unfinished"]?.GetValue<bool>() == true) ? "processing_unfinished" : matches.Length > 0 ? "retained_match_present" : "no_retained_match";
            result[family] = Obj(new { state });
        }
        return result;
    }
    public static async Task ResolveEntitiesAsync(NpgsqlConnection db, List<JsonObject> events, long domain, CancellationToken ct)
    {
        var sids = events.SelectMany(e => new[] { e.Text("subject_user_sid"), e.Text("target_user_sid"), e.Text("membership_member_sid") }).Where(s => s is not null).Select(s => s!.ToLowerInvariant()).Distinct().ToArray();
        if (sids.Length == 0) return;
        var aliases = await ReadAsync(db, """
            select alias.normalized_value,min(alias.entity_id) as entity_id from ad_context_entity_aliases alias
            join entities_v2 entity on entity.id=alias.entity_id
            where alias.domain_id=$1 and alias.alias_type='object_sid' and alias.normalized_value=any($2)
            and entity.domain_id=$1 and entity_v2_is_active(entity.id)
            group by alias.normalized_value having count(distinct alias.entity_id)=1
            """, ct, domain, sids);
        foreach (var e in events) foreach (var (field, key) in new[] { ("subject_user_sid", "actor_entity_id"), ("target_user_sid", "target_entity_id"), ("membership_member_sid", "member_entity_id") })
            if (aliases.FirstOrDefault(a => a.Text("normalized_value") == e.Text(field)?.ToLowerInvariant()) is {} alias) e[key] = alias["entity_id"]!.DeepClone();
    }
}
