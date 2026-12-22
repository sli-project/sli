using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Sli.Server.Problems;
namespace Sli.Server.Notifications;
public sealed record NotificationJob(Guid Id,Guid Subscription,long Revision,string Kind,Guid ObjectId,long Recipient,int Attempts,Guid Lease,DateTime Created,string? Severity,string Reason,int Delay)
{
    public string? Channel {get;init;}
    public JsonElement? ReportRun {get;init;}
    public long? ReportChannelRevision {get;init;}
    internal bool Abandoned {get;init;}
    internal bool Resumed {get;init;}
    internal string? RuleStage {get;init;}
    internal NotificationJob[] Digest {get;init;} = [];
}
public static class NotificationMessage
{
    internal static string ProblemLink(string baseUrl, long id)
    {
        baseUrl = baseUrl.TrimEnd('/');
        if (!baseUrl.EndsWith("/app", StringComparison.Ordinal)) baseUrl += "/app";
        return $"{baseUrl}/report/security.problems?id={id.ToString(CultureInfo.InvariantCulture)}";
    }

    public static string Format(NotificationJob job, string baseUrl, JsonObject? finding, ProblemAccess? access,
        string language = "en", TimeZoneInfo? zone = null, string? template = null)
    {
        if (job.Kind == "report_schedule") return ReportScheduleDelivery.Digest(job, baseUrl);
        baseUrl = baseUrl.TrimEnd('/');
        if (!baseUrl.EndsWith("/app", StringComparison.Ordinal)) baseUrl += "/app";
        string M(string key, JsonObject? args = null) => ProblemJson.Text(ProblemPresentation.Message("notifications.message." + key, language, args)["text"]);
        if (job.Kind == "test_problem") return $"{M("test")}\n{baseUrl}/report/notifications.deliveries";
        if (job.Kind == "system_status" && finding is not null)
        {
            string title = SystemHeadline(finding, language, zone);
            string url = $"{baseUrl}/admin/status";
            string message = $"{title}\n{url}";
            if (template is null) return message;
            string subject = ProblemJson.Text(finding["object"] ?? finding["subject"]);
            if (subject.StartsWith('{'))
            {
                try
                {
                    var data = JsonNode.Parse(subject) as JsonObject;
                    subject = ProblemJson.Text(data?["name"] ?? data?["path"]);
                }
                catch (JsonException) { subject = ""; }
            }
            return NotificationTemplate.Render(template, new()
            {
                ["message"] = message, ["problem"] = title, ["link"] = url,
                ["severity"] = ProblemJson.Text(ProblemPresentation.Message(
                    "reports.v2.security.problems.columns.severity.labels." + job.Severity, language)["text"]),
                ["object"] = Line(subject, 200), ["time"] = FormatTime(job.Created, zone)
            });
        }
        if (job.Kind != "semantic_finding" || finding is null || access is null || ProblemJson.Long(finding["id"]) is not > 0)
            throw new FormatException();

        ApplySeverity(finding, job.Severity);
        var row = ProblemPresentation.Finding(finding, access, language, queue: true, includeDescription: true);
        string rule = ProblemJson.Text(finding["rule_code"]);
        var facts = new List<string>();
        var parameters = ProblemPresentation.RuleParameters(finding, access, language);
        string LocalTime(DateTimeOffset at) => FormatTime(at, zone);
        bool hasEvidenceTime = ProblemJson.Stamp(finding["notification_evidence_at"], out var evidence);
        string headline = Headline(finding, row, parameters, language, resumed: job.Resumed);
        if (job.Reason == "repeat")
        {
            if (!hasEvidenceTime) throw new FormatException();
            headline = M("repeat", new() { ["title"] = headline, ["time"] = LocalTime(evidence) });
        }
        var lines = new List<string> { headline };
        string what = Line(ProblemJson.Text(row["what_happened"]), 384);
        bool process = ProblemPresentation.IsSigmaProcessFinding(rule);
        if ((process || Semantic.Detections.IdentityAttacks.IsRoasting(rule.StartsWith("semantic.", StringComparison.Ordinal) ? rule[9..] : rule)) && what.Length > 0)
            lines.Add(what);
        void Fact(string key, string value)
        {
            value = Line(value, 160);
            if (value.Length > 0) facts.Add(M(key, new() { ["value"] = value }));
        }
        if (ProblemPresentation.IsPasswordFinding(rule)) {
            if (rule == "semantic.qw.password-brute-force") Fact("account", ProblemJson.Text(row["entity_text"]));
            Fact("source", ProblemJson.Text(row["actor_text"]));
        } else if (!process) {
            Fact("source", ProblemJson.Text(parameters["source"]));
            Fact("computer", ProblemJson.Text(parameters["computer"]));
        }
        long count = ProblemJson.Long(row["occurrence_count"]);
        if (count <= 0 && finding["presentation_facts"]?["version"] is not null && ProblemPresentation.IsPasswordFinding(rule))
            count = ProblemJson.Long(finding["presentation_facts"]?["attempts"]);
        if (count <= 0)
            count = ProblemPresentation.IsPasswordFinding(rule)
                ? Math.Max(ProblemJson.Long(finding["evidence_count"]), ProblemJson.Long(parameters["count"]))
                : 1 + Math.Max(0, ProblemJson.Long(row["repeat_count"]));
        if (count > 0) Fact("count", count.ToString(CultureInfo.InvariantCulture));
        if (hasEvidenceTime)
        {
            if (job.Reason != "repeat") Fact("event", LocalTime(evidence));
            Fact("detected", LocalTime(job.Created));
        }
        else
        {
            if (ProblemJson.Stamp(row["first_seen_utc"], out var first))
                Fact("first", LocalTime(first));
            if (job.Reason == "pipeline_delay" && job.Delay > 0)
                Fact("late", job.Delay.ToString(CultureInfo.InvariantCulture));
        }
        if (facts.Count > 0) lines.Add(string.Join(" · ", facts));
        if (ProblemPresentation.HasRuleMessage(rule, "next", language) ||
            ProblemJson.Text(row["presentation_messages"]?["next_text"]?["code"]).StartsWith("security.problems.presentation.", StringComparison.Ordinal)) {
            string action = ActionLine(row);
            if (action.Length > 0) lines.Add(action);
        }
        lines.Add(ProblemLink(baseUrl, ProblemJson.Long(row["id"])));
        string original = string.Join('\n', lines);
        if (template is null) return original;

        string Safe(JsonNode? value, int limit = 256) => Line(ProblemJson.Text(value), limit);
        string source = Safe(parameters["source"]);
        string duration = "";
        var details = finding["presentation_facts"];
        if (ProblemJson.Stamp(details?["first"] ?? finding["first_seen_utc"], out var start) &&
            ProblemJson.Stamp(details?["last"] ?? finding["last_seen_utc"], out var end) && end >= start)
        {
            var span = end - start;
            string unit = span.TotalHours >= 1 ? "hours" : span.TotalMinutes >= 1 ? "minutes" : "seconds";
            duration = ProblemJson.Text(ProblemPresentation.Message("security.problems.presentation.campaign_span." + unit,
                language, new() { ["hours"] = (int)span.TotalHours, ["minutes"] = span.Minutes, ["seconds"] = span.Seconds })["text"]);
        }
        return NotificationTemplate.Render(template, new()
        {
            ["message"] = original, ["severity"] = Safe(row["severity_message"]?["text"]),
            ["problem"] = Safe(row["title_text"], 384), ["object"] = Safe(row["entity_text"]),
            ["initiator"] = Safe(parameters["actor"]),
            ["source_ip"] = System.Net.IPAddress.TryParse(source, out _) ? source : "",
            ["dc"] = access.Fields("technical") ? Safe(finding["controller"]) : "",
            ["time"] = hasEvidenceTime ? LocalTime(evidence) :
                ProblemJson.Stamp(finding["last_seen_utc"] ?? finding["first_seen_utc"], out var seen) ? LocalTime(seen) : "",
            ["count"] = count > 0 ? count.ToString(CultureInfo.InvariantCulture) : "",
            ["duration"] = duration, ["fix"] = ActionLine(row), ["link"] = lines[^1]
        });
    }

    internal static string ActionLine(JsonObject row) => Line(ProblemJson.Text(row["next_text"]), 640);

    static string FormatTime(DateTimeOffset at, TimeZoneInfo? zone) =>
        TimeZoneInfo.ConvertTime(at, zone ?? TimeZoneInfo.Local).ToString("dd.MM HH:mm", CultureInfo.InvariantCulture);

    internal static string SystemHeadline(JsonObject finding, string language, TimeZoneInfo? zone = null)
    {
        string M(string key, JsonObject? args = null) => ProblemJson.Text(ProblemPresentation.Message("notifications.message." + key, language, args)["text"]);
        string title = ProblemJson.Text(finding["title"]) switch
        {
            "agent_offline" => M("system.agent_offline"),
            "collection_failed" => M("system.collection_failed"),
            "worker_failed" => M("system.worker_failed"),
            "notification_counter_unreadable" => M("system.notification_counter_unreadable"),
            "backup_failed" => M("system.backup_failed"),
            "update_failed" => M("system.update_failed"),
            "update_available" => M("system.update_available"),
            "disk_full" => M("system.disk_full"),
            "disk_forecast" => M("system.disk_forecast"),
            _ => throw new FormatException()
        };
        string subject = ProblemJson.Text(finding["subject"]);
        string kind = ProblemJson.Text(finding["title"]);
        if (kind is "disk_full" or "disk_forecast" && subject.StartsWith('{'))
        {
            var storageFacts = JsonNode.Parse(subject)!.AsObject();
            string place = ProblemJson.Text(storageFacts["place"]);
            if (place is not ("database" or "inbox" or "backups")) throw new FormatException();
            string free = Operations.OpsJson.Human(ProblemJson.Long(storageFacts["free_bytes"]));
            var culture = CultureInfo.GetCultureInfo(language == "ru" ? "ru-RU" : "en-US");
            string forecast = storageFacts["forecast_days"] is JsonValue value && value.TryGetValue<double>(out var days)
                ? days.ToString("0.#", culture) : "—";
            title = M("system.storage", new()
            {
                ["title"] = title, ["place"] = M("system.storage." + place),
                ["path"] = Line(ProblemJson.Text(storageFacts["path"]), 512), ["free"] = free, ["forecast"] = forecast,
            });
            subject = "";
        }
        if (kind is "agent_offline" or "collection_failed" && subject.StartsWith('{'))
        {
            JsonObject? details;
            try { details = JsonNode.Parse(subject) as JsonObject; }
            catch (JsonException) { details = null; } // Older rows contain a plain host name.
            if (details?["name"] is JsonValue name && name.TryGetValue<string>(out var host))
            {
                subject = host;
                if (ProblemJson.Stamp(details["last_seen"], out var last))
                    title = M("system.offline_since", new() { ["time"] = last.UtcDateTime.ToString("dd.MM HH:mm 'UTC'", CultureInfo.InvariantCulture) });
                if (details["failed"] is JsonArray failed)
                {
                    var names = failed.OfType<JsonObject>().Select(row => ProblemJson.Text(row["module"]) switch
                    {
                        "sli.ad-snapshot" => M("system.ad"),
                        "sli.gpo-snapshot" => M("system.gpo"),
                        _ => Line(ProblemJson.Text(row["channel"]), 80)
                    }).Where(value => value.Length > 0).Distinct();
                    title += " · " + Line(string.Join(", ", names), 240);
                }
            }
        }
        if (kind == "backup_failed")
        {
            var parts = subject.Split('|', 2);
            if (parts.Length != 2 || !parts[1].StartsWith("backupRuns.", StringComparison.Ordinal)
                || !DateTimeOffset.TryParse(parts[0], CultureInfo.InvariantCulture, DateTimeStyles.None, out var at))
                throw new FormatException();
            subject = FormatTime(at, zone) + " · " + ProblemJson.Text(ProblemPresentation.Message(parts[1], language)["text"]);
        }
        if (kind == "worker_failed")
            subject = ProblemJson.Text(ProblemPresentation.Message(subject, language)["text"]);
        subject = Line(subject, 200);
        if (subject.Length > 0) title += " · " + subject;
        else if (ProblemJson.Text(finding["title"]) is "agent_offline" or "collection_failed") title += " · " + M("system.unknown_computer");
        var args = new JsonObject { ["title"] = title };
        title = ProblemJson.Text(finding["transition"]) switch
        {
            "failed" => title,
            "recovered" => M("system.recovered", args),
            "reminder" => M("system.reminder", args),
            _ => throw new FormatException()
        };
        return title;
    }

    internal static string ProblemHeadline(JsonObject finding, string? severity, ProblemAccess access, string language)
    {
        ApplySeverity(finding, severity);
        return Headline(finding, ProblemPresentation.Finding(finding, access, language, queue: true, includeDescription: true),
            ProblemPresentation.RuleParameters(finding, access, language), language, forJournal: true);
    }

    private static void ApplySeverity(JsonObject finding, string? severity)
    {
        if (severity is not ("critical" or "high" or "medium" or "low")) return;
        finding["severity"] = severity;
        if (severity != "critical" && finding["presentation_facts"] is JsonObject facts) facts.Remove("password_success");
    }

    private static string Headline(JsonObject finding, JsonObject row, JsonObject parameters, string language, bool forJournal = false, bool resumed = false)
    {
        string rule = ProblemJson.Text(finding["rule_code"]);
        string title = ProblemPresentation.HasRuleMessage(rule, "title", language) ? ProblemJson.Text(row["title_text"]) : "";
        if (title.Length == 0) title = ProblemJson.Text(ProblemPresentation.Message("notifications.message.problem", language)["text"]);
        title = SeverityTitle(finding, title, language);
        if (resumed && finding["severity_raised"]?.GetValue<bool>() != true)
            title = ProblemJson.Text(ProblemPresentation.Message("notifications.message.resumed", language, new() { ["title"] = title })["text"]);
        string label = ProblemJson.Text(row["severity_message"]?["text"]);
        if (label.Length == 0) label = ProblemJson.Text(ProblemPresentation.Message("notifications.message.info", language)["text"]);

        // The spray entity repeats the source and account count already in its journal title.
        var entity = forJournal && rule == "semantic.qw.password-spray" ? null : row["entity_text"];
        var subjects = new[] { entity, parameters["account"], parameters["target"], parameters["member"], parameters["source"], parameters["computer"], parameters["actor"] }
            .Select(value => Line(ProblemJson.Text(value), 120)).Where(value => value.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase).Where(value => !title.Contains(value, StringComparison.OrdinalIgnoreCase)).Take(2);
        return Line(string.Join(" · ", new[] { label, title }.Concat(subjects)), 384);
    }

    internal static string SeverityTitle(JsonObject finding, string title, string language) =>
        finding["severity_raised"]?.GetValue<bool>() == true
            ? ProblemJson.Text(ProblemPresentation.Message("notifications.message.raised", language, new() { ["title"] = title })["text"])
            : title;

    internal static string Line(string value, int limit)
    {
        value = Regex.Replace(value, @"\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b", "", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        // Transport bodies are plain text. Keep host strings from introducing another URI scheme.
        value = value.Replace("://", ":∕∕", StringComparison.Ordinal);
        return string.Concat(value.EnumerateRunes().Where(r => System.Text.Rune.GetUnicodeCategory(r) is not
            (UnicodeCategory.Format or UnicodeCategory.Surrogate)).Take(limit).Select(r =>
                System.Text.Rune.IsControl(r) || System.Text.Rune.IsWhiteSpace(r) ? " " : r.ToString())).Trim();
    }
}
