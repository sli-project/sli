using System.Globalization;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Auth;
using Sli.Server.Access.Administration;
using Sli.Server.Problems;
using static Sli.Server.Notifications.NotificationInput;

namespace Sli.Server.Notifications;

public sealed partial class NotificationAdministrationRepository
{
    private static readonly string[] FailureKinds =
        ["agent_offline", "collection_failed", "worker_failed", "disk_full", "disk_forecast", "backup_failed"];

    private static NotificationException InvalidRule() => new("invalid_notification_rule");
    private static NotificationException RuleConflict() => new("notification_rule_conflict", 409);

    // Two legacy kinds come only from policies that new installations do not have.
    // Saved rules and templates are still validated against the whole catalog.
    private static Task<JsonArray> OfferedKinds(NpgsqlConnection db, CancellationToken ct) => Rows(db, null, """
        select k.kind,k.category from notification_kinds681 k
        where k.kind not in ('security.privileged_group_member_added','security.scheduled_task_created')
           or exists(select 1 from public.semantic_risk_policies p
                     where p.definition_json->>'scenario_kind'=k.kind and p.lifecycle_status<>'deprecated')
        order by k.category,k.kind
        """, ct);

    private static void ValidateRule(JsonObject rule, JsonArray catalog)
    {
        foreach (string field in new[] { "kinds", "categories", "subtypes", "domains", "objects" })
        {
            rule[field] ??= new JsonArray();
            if (rule[field] is not JsonArray values || values.Count > 128) throw InvalidRule();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var item in values)
            {
                if (item is not JsonValue v || !v.TryGetValue<string>(out var value) || value != value.Trim()
                    || value.Length is < 1 or > 512 || value.Any(char.IsControl) || !seen.Add(value)) throw InvalidRule();
                if (field == "kinds" && !catalog.Any(k => k!["kind"]!.ToString() == value)
                    || field == "categories" && !catalog.Any(k => k!["category"]!.ToString() == value)
                    || field == "subtypes" && !FailureKinds.Contains(value)) throw InvalidRule();
            }
        }
        rule["schedule"] ??= "always";
        rule["outside"] ??= "digest";
        rule["digest_time"] ??= "09:00";
        rule["minimum_severity"] ??= "low";
        rule.TryAdd("reminder_hours", null);
        rule.TryAdd("escalation", null);
        Keys(rule, "name", "enabled", "object_kind", "minimum_severity", "kinds", "categories", "subtypes",
            "domains", "objects", "recipients", "schedule", "outside", "digest_time", "reminder_hours", "escalation");
        string name = Text(rule, "name"), kind = Text(rule, "object_kind");
        _ = Boolean(rule, "enabled");
        if (name.Length is < 1 or > 128 || name.Trim() != name || name.Any(char.IsControl)
            || kind is not ("semantic_finding" or "system_status")
            || (kind == "semantic_finding" ? rule["subtypes"]!.AsArray().Count != 0 :
                rule["kinds"]!.AsArray().Count + rule["categories"]!.AsArray().Count != 0)
            || ProblemNotification.Rank(Text(rule, "minimum_severity")) == 0
            || Text(rule, "schedule") is not ("always" or "working_hours")
            || Text(rule, "outside") is not ("digest" or "critical_only")
            || !TimeOnly.TryParseExact(Text(rule, "digest_time"), "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out _)
            || rule["recipients"] is not JsonArray { Count: >= 1 and <= 64 }
            || rule.ToJsonString().Length > 32768) throw InvalidRule();
        if (rule["reminder_hours"] is not null) Positive(rule, "reminder_hours", 8760);
        var destinations = new HashSet<(string, long)>();
        foreach (var item in Destinations(rule))
        {
            if (item == rule["escalation"])
            {
                Keys(item, "channel", "recipient_user_id", "minutes");
                Positive(item, "minutes", 525600);
            }
            else Keys(item, "channel", "recipient_user_id");
            string channel = Text(item, "channel");
            long user = Positive(item, "recipient_user_id");
            if (channel is not ("telegram" or "smtp" or "syslog" or "webhook")
                || !destinations.Add((channel, channel is "syslog" or "webhook" ? 0 : user))) throw InvalidRule();
        }
    }

    private static IEnumerable<JsonObject> Destinations(JsonObject rule)
    {
        foreach (var item in rule["recipients"]!.AsArray()) yield return item as JsonObject ?? throw InvalidRule();
        if (rule["escalation"] is { } escalation) yield return escalation as JsonObject ?? throw InvalidRule();
    }

    public async Task<JsonObject> RulesAsync(Principal actor, string action, JsonObject? input,
        ProblemAccess? problems, bool operations, string language, CancellationToken ct)
    {
        await using var db = await database.OpenAsync(ct);
        var catalog = await Rows(db, null, "select kind,category from notification_kinds681 order by category,kind", ct);
        if (action is "templates" or "templates/preview")
            return await TemplatesAsync(db, actor, action, input, catalog, problems, operations, ct);
        if (input is null)
        {
            var rules = await Rows(db, null, """
                with failures as (
                    select distinct on (l.rule_id) l.rule_id,a.result_code,a.finished_at
                    from notification_last681 l
                    join notification_outbox j on j.rule_id=l.rule_id and j.created_at=l.fired_at
                    join lateral (
                        select state,result_code,finished_at from notification_attempts
                        where job_id=j.id and state not in ('cancelled','dry_run') order by attempt desc limit 1
                    ) a on true
                    where j.channel='smtp' and (j.rule_stage in ('initial','digest')
                        or (j.rule_stage is null and j.subscription_id=l.rule_id
                            and j.delivery_reason is distinct from 'repeat'
                            and j.system_status->>'transition' is distinct from 'reminder'))
                      and ((j.object_kind='semantic_finding' and l.system_status is null
                            and public.notification_finding_object(j.object_id)=l.finding_id)
                        or (j.object_kind='system_status' and l.finding_id is null and j.system_status=l.system_status))
                      and a.state in ('retry','failed','blocked','delivery_unknown')
                    order by l.rule_id,a.finished_at desc,j.id desc
                )
                select r.id,r.revision,r.position,r.options,r.legacy,
                    f.result_code as smtp_failure_code,f.finished_at as smtp_failure_at,
                    exists(select 1 from notification_subscriptions s where s.id=r.id) as migrated,l.fired_at,l.finding_id,l.system_status,(select value from public.platform_settings where key='server.timezone') as server_zone
                from notification_rule_list681 r left join notification_last681 l on l.rule_id=r.id
                left join failures f on f.rule_id=r.id
                order by r.position,r.id
                """, ct);
            if (problems is not null) await AttachProblemTitles(db, rules, problems, language, ct);
            foreach (var item in rules.OfType<JsonObject>())
            {
                var zone = StatusZone(item);
                if (operations && item["system_status"] is JsonObject status)
                    item["problem_title"] = NotificationMessage.SystemHeadline(status, language, zone);
                item.Remove("system_status");
                item.Remove("finding_id");
                if (item["problem_title"] is null) item.Remove("fired_at");
                if (item["fired_at"] is null || item["smtp_failure_at"] is null)
                {
                    item.Remove("smtp_failure_code");
                    item.Remove("smtp_failure_at");
                }
            }
            return new JsonObject { ["items"] = rules, ["catalog"] = await OfferedKinds(db, ct),
                ["subtypes"] = new JsonArray(FailureKinds.Select(x => (JsonNode?)x).ToArray()) };
        }
        if (action == "reorder")
        {
            Keys(input, "ids");
            if (input["ids"] is not JsonArray ids || ids.Count == 0) throw InvalidRule();
            Guid[] order = ids.Select(i => Id(i?.ToString() ?? "")).ToArray();
            if (order.Distinct().Count() != order.Length) throw InvalidRule();
            await using var reorder = await db.BeginTransactionAsync(ct);
            await Execute(db, reorder, "lock table notification_rules681 in share row exclusive mode", ct);
            await using var move = Command(db, reorder, """
                update notification_rules681 r set position=i.pos
                from unnest(@ids) with ordinality i(id,pos)
                where r.id=i.id and (select count(*) from notification_rules681)=cardinality(@ids)
                """, ("ids", order));
            if (await move.ExecuteNonQueryAsync(ct) != order.Length) throw RuleConflict();
            await Audit(db, reorder, actor, "notification_subscription_update", "notification", "rules", new { operation = "reorder" }, ct);
            await reorder.CommitAsync(ct);
            return new JsonObject { ["ids"] = ids.DeepClone() };
        }
        bool delete = action.EndsWith("/delete", StringComparison.Ordinal);
        bool create = action == "";
        bool preview = action == "preview";
        Guid key = create || preview ? Guid.NewGuid() : Id(delete ? action[..^7] : action);
        long revision = create || preview ? 0 : Positive(input, "revision");
        input.Remove("revision");
        if (delete) Keys(input);
        else
        {
            ValidateRule(input, catalog);
            bool system = Text(input, "object_kind") == "system_status";
            if (system ? !operations : problems is null) throw new NotificationException("notifications_access_denied", 403);
            Func<long, CancellationToken, Task> require = system ? recipients.RequireSystemStatusAsync : recipients.RequireAsync;
            foreach (long user in Destinations(input).Select(d => Positive(d, "recipient_user_id")).Append(actor.Id).Distinct())
                await require(user, ct);
            if (preview) return await PreviewAsync(db, input, system, problems, language, ct);
        }

        await using var tx = await db.BeginTransactionAsync(ct);
        string name = delete ? "" : Text(input, "name");
        bool generated = false;
        if (!create)
        {
            var existing = await Rows(db, tx, """
                select r.id,v.options->>'name' as name,
                    exists(select 1 from notification_subscriptions s where s.id=r.id) as migrated
                from notification_rules681 r join notification_rule_list681 v using(id)
                where r.id=@id and r.revision=@rev for update of r
                """,
                ct, ("id", key), ("rev", revision));
            if (existing.Count == 0) throw RuleConflict();
            string previous = existing[0]!["name"]!.ToString();
            if (delete) name = previous;
            generated = existing[0]!["migrated"]!.GetValue<bool>() && name == previous;
            await Execute(db, tx, """
                update notification_subscriptions set rule_id=@id,enabled=false,revision=revision+1,updated_at=clock_timestamp()
                    where id=@id or rule_id=@id;
                update notification_outbox set state='cancelled',result_code='subscription_changed',lease_token=null,
                    lease_until=null,updated_at=clock_timestamp()
                    where (subscription_id=@id or rule_id=@id) and state in ('pending','retry','sending');
                """, ct, ("id", key));
        }
        if (delete) await Execute(db, tx, "delete from notification_rules681 where id=@id", ct, ("id", key));
        else
        {
            await Execute(db, tx, create
                ? "insert into notification_rules681(id,options) values(@id,@options::jsonb)"
                : "update notification_rules681 set options=@options::jsonb,revision=revision+1 where id=@id",
                ct, ("id", key), ("options", input.ToJsonString()));
            foreach (var destination in Destinations(input))
                await Execute(db, tx, """
                    insert into notification_subscriptions(id,rule_id,owner_user_id,recipient_user_id,channel,enabled,object_kind)
                    values(gen_random_uuid(),@id,@owner,@user,@channel,@enabled,@kind)
                    on conflict(rule_id,channel,recipient_user_id) where rule_id is not null
                    do update set enabled=excluded.enabled,object_kind=excluded.object_kind
                    """, ct, ("id", key), ("owner", actor.Id), ("user", Positive(destination, "recipient_user_id")),
                    ("channel", Text(destination, "channel")), ("enabled", Boolean(input, "enabled")), ("kind", Text(input, "object_kind")));
        }
        await Audit(db, tx, actor, "notification_subscription_update", "notification", key.ToString(),
            new { operation = delete ? "delete" : create ? "create" : "update", revision }, ct);
        await ActionJournal.AppendAsync(tx, actor.Type, actor.Id, actor.Username, actor.JournalAddress, "notifications",
            "notification_subscription_update", generated ? "notification_migrated_rule" : "notification_rule",
            key.ToString(), name, null, [], ct);
        await tx.CommitAsync(ct);
        return new JsonObject { ["id"] = key.ToString(), ["revision"] = revision + 1, ["deleted"] = delete };
    }

    private static async Task<JsonObject> PreviewAsync(NpgsqlConnection db, JsonObject rule, bool system,
        ProblemAccess? access, string language, CancellationToken ct)
    {
        if (!system && !access!.Fields("identity_basic", "technical"))
            throw new NotificationException("notifications_access_denied", 403);
        const string security = """
            select f.id as finding_id,null::jsonb as payload,f.severity,
                f.first_seen_utc::timestamptz as occurred_at,
                f.status in ('active','review','closed','false_positive') as accepted,
                left(coalesce(nullif(f.target,''),f.actor),512) as object
            from public.findings_active f
            where f.first_seen_utc::timestamptz between statement_timestamp()-interval '24 hours' and statement_timestamp()
              and public.is_semantic_finding_published_v1(f.id)
              and (f.rule_code<>'semantic.qw.file-acl-broad-write' or public.semantic_finding_in_domains_v265(f.id,null))
              and (@domains::bigint[] is null or public.semantic_finding_in_domains_v265(f.id,@domains))
            """;
        const string failures = """
            select null::bigint as finding_id,payload,public.notification_status_severity681(payload->>'title') as severity,
                observed_at as occurred_at,recovered_at is not null as accepted,
                left(coalesce(payload->>'object',payload->>'subject'),512) as object
            from public.notification_failures681
            where observed_at between statement_timestamp()-interval '24 hours' and statement_timestamp()
            """;
        var rows = await Rows(db, null, "with problems as (" + (system ? failures : security) + """
            )
            select p.finding_id,p.payload,p.object,p.severity as object_severity,plan.due as time,
                plan.channel,plan.recipient as recipient_user_id,plan.stage,(select value from public.platform_settings where key='server.timezone') as server_zone
            from problems p
            cross join lateral public.notification_facts681(p.finding_id,p.payload) facts
            cross join lateral public.notification_plan681(@rule::jsonb,p.severity,p.occurred_at,p.accepted) plan
            where public.notification_match681(@rule::jsonb,facts.kind,p.severity,facts.domains,facts.objects)
              and plan.due<=statement_timestamp()
            order by plan.due desc,plan.channel,plan.recipient
            """, ct, ("rule", rule.ToJsonString()), ("domains", system ? null : access!.Scope("security.queue").Domains()));
        if (!system) await AttachProblemTitles(db, rows, access!, language, ct);
        foreach (var row in rows.OfType<JsonObject>())
        {
            var zone = StatusZone(row);
            if (row["payload"] is JsonObject status)
                row["problem_title"] = NotificationMessage.SystemHeadline(status, language, zone);
            row.Remove("payload");
            row.Remove("finding_id");
        }
        return new JsonObject { ["items"] = rows, ["count"] = rows.Count };
    }
}
