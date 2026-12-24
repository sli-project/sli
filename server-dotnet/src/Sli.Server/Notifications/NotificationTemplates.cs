using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Access.Administration;
using Sli.Server.Agents.SnapshotPublication;
using Sli.Server.Auth;
using Sli.Server.Problems;
using static Sli.Server.Notifications.NotificationInput;

namespace Sli.Server.Notifications;

public sealed partial class NotificationAdministrationRepository
{
    private static async Task<JsonObject> TemplatesAsync(NpgsqlConnection db, Principal actor, string action,
        JsonObject? input, JsonArray catalog, ProblemAccess? access, bool operations, CancellationToken ct)
    {
        if (input is null)
            return new()
            {
                ["catalog"] = await OfferedKinds(db, ct), ["subtypes"] = new JsonArray(FailureKinds.Select(x => (JsonNode?)x).ToArray()),
                ["defaults"] = new JsonObject { ["en"] = NotificationTemplate.BuiltIn("en"), ["ru"] = NotificationTemplate.BuiltIn("ru") },
                ["items"] = await Rows(db, null, "select kind,language,body from public.notification_templates703", ct)
            };
        Keys(input, "kind", "language", "body");
        string kind = Text(input, "kind"), language = Text(input, "language"), body = Text(input, "body");
        bool failure = FailureKinds.Contains(kind);
        if (language is not ("en" or "ru") || kind != "default" && !failure && !catalog.Any(x => x!["kind"]!.ToString() == kind))
            throw new NotificationException("invalid_notification_template");
        if (kind == "default" ? access is null && !operations : failure ? !operations : access is null)
            throw new NotificationException("notifications_access_denied", 403);
        NotificationTemplate.Render(body);
        if (action == "templates/preview")
            return await TemplatePreviewAsync(db, kind, language, body, access, operations, ct);

        await using var tx = await db.BeginTransactionAsync(ct);
        bool reset = body == NotificationTemplate.BuiltIn(language);
        var changed = kind == "default" && reset
            ? await Mutate(db, tx, "delete from public.notification_templates703 where kind=@kind and language=@language returning kind",
                ct, ("kind", kind), ("language", language))
            : await Mutate(db, tx, """
                insert into public.notification_templates703(kind,language,body) values(@kind,@language,@body)
                on conflict(kind,language) do update set body=excluded.body
                where notification_templates703.body is distinct from excluded.body returning kind
                """, ct, ("kind", kind), ("language", language), ("body", body));
        await Audit(db, tx, actor, "notification_subscription_update", "notification_template", kind, new { language }, ct);
        if (changed is not null)
        {
            string code = kind == "default" ? "notify.templateDefault" : "notify.kind." + kind;
            string title = ProblemJson.Text(ProblemPresentation.Message(code, language)["text"]);
            if (title == code) title = ProblemJson.Text(ProblemPresentation.Message("notify.unknownKind", language)["text"]);
            await ActionJournal.AppendAsync(tx, actor.Type, actor.Id, actor.Username, actor.JournalAddress, "notifications",
                reset ? "notification_template_reset" : "notification_template_saved", "notification_template",
                kind + ":" + language, title + " · " + language.ToUpperInvariant(), null,
                new JsonArray(new JsonObject { ["field"] = "text", ["redacted"] = true }), ct);
        }
        await tx.CommitAsync(ct);
        return new() { ["kind"] = kind, ["language"] = language, ["body"] = body };
    }

    private static async Task<JsonObject> TemplatePreviewAsync(NpgsqlConnection db, string kind, string language,
        string body, ProblemAccess? access, bool operations, CancellationToken ct)
    {
        bool security = access?.Fields("identity_basic", "technical") == true && !FailureKinds.Contains(kind);
        bool system = operations && (kind == "default" || FailureKinds.Contains(kind));
        if (!security && !system) throw new NotificationException("notifications_access_denied", 403);
        var rows = await Rows(db, null, """
            with latest as (
                (select f.id,f.last_seen_utc::timestamptz as event_time,null::jsonb as payload
                 from public.findings_active f
                 where @security and f.last_seen_utc is not null and (@kind='default' or f.rule_code in (@kind,'semantic.'||@kind))
                   and public.is_semantic_finding_published_v1(f.id)
                   and (f.rule_code<>'semantic.qw.file-acl-broad-write' or public.semantic_finding_in_domains_v265(f.id,null))
                   and (@domains::bigint[] is null or public.semantic_finding_in_domains_v265(f.id,@domains))
                 order by f.last_seen_utc::timestamptz desc,f.id desc limit 1)
                union all
                (select null::bigint,observed_at,payload from public.notification_failures681
                 where @system and (@kind='default' or payload->>'title'=@kind)
                 order by observed_at desc,event_id desc limit 1)
                order by event_time desc limit 1
            )
            select l.event_time,l.payload,f.id,f.rule_code,
                coalesce(f.severity,public.notification_status_severity681(l.payload->>'title')) as severity,
                f.first_seen_utc,f.last_seen_utc,f.repeat_count,f.evidence_count,
                left(f.actor,2048) as actor,left(f.target,2048) as target,
                coalesce(e.source,case when f.source ~ '^[0-9a-fA-F.:]+$' then left(f.source,64) end) as source,
                e.controller,
                case when f.rule_code not in ('semantic.qw.password-brute-force','semantic.qw.password-spray')
                     then e.controller end as computer,
                (select facts from public.password_queue_presentation399(f.id,f.rule_code) where f.id is not null) as presentation_facts,
                (select value from public.platform_settings where key='server.timezone') as zone
            from latest l left join public.findings_active f on f.id=l.id
            left join lateral (
                select case when count(distinct host)=1 then min(host) end as controller,
                       case when count(distinct address)=1 then min(address) end as source
                from (
                    select case when hostname not in ('','-') then hostname end as host,
                           case when ip_address not in ('','-','::','0.0.0.0') then ip_address end as address
                    from public.finding_event_details337 where finding_id=l.id
                ) events
            ) e on true
            """, ct, ("kind", kind), ("security", security), ("system", system),
            ("domains", security ? access!.Scope("security.queue").Domains() : null));
        if (rows.FirstOrDefault() is not JsonObject row) return new() { ["preview"] = null };
        if (!ProblemJson.Stamp(row["event_time"], out var at)) throw new FormatException();
        bool status = row["payload"] is JsonObject;
        var job = new NotificationJob(Guid.Empty, Guid.Empty, 1, status ? "system_status" : "semantic_finding",
            Guid.Empty, 0, 0, Guid.Empty, at.UtcDateTime, ProblemJson.Text(row["severity"]), "live", 0);
        string baseUrl = Uri.TryCreate(Environment.GetEnvironmentVariable("SLI_PUBLIC_URL"), UriKind.Absolute, out var uri)
            && uri.Scheme == "https" && uri.UserInfo.Length == 0 ? uri.GetLeftPart(UriPartial.Authority) : "";
        var zone = row["zone"] is null ? null : AdSnapshotSchedule.FindIanaZone(row["zone"]!.ToString());
        string link = status ? "/app/admin/status" : "/app/report/security.problems?id=" + ProblemJson.Long(row["id"]);
        string text = NotificationMessage.Format(job, baseUrl, row["payload"]?.AsObject() ?? row, access, language, zone, body);
        return new() { ["preview"] = new JsonObject { ["text"] = text, ["link"] = link, ["time"] = row["event_time"]!.DeepClone() } };
    }
}
