using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Sli.Server.Problems;

internal static class ProblemCohorts
{
    internal static string PasswordFacts(string alias) =>
        $"case when {alias}.rule_code in ('semantic.qw.password-brute-force','semantic.qw.password-spray') " +
        $"then public.password_problem_facts395({alias}.id,{alias}.rule_code) end";
    internal static string Queue(string population, string where, string status, string accepted, string partition = "", bool owners = false, bool usePasswordProjection = false, bool useQueueRead = false, bool useStoredRows = false, bool activity = false) => Sql(useQueueRead ? "queue-stored-groups" : "queue-groups", usePasswordProjection, useStoredRows)
        .Replace("__POPULATION__", population).Replace("__WHERE__", where).Replace("__STATUS__", status).Replace("__ACCEPTED__", accepted)
        .Replace("__ACTIVITY_COLUMNS__", activity ?
            "findings.rule_code,findings.last_seen_utc::timestamptz as activity_last,min(findings.created_at) over (partition by cohort.key__PARTITION__) as first_created," +
            // The trend counts a folded line from its members active in the period.
            "password.facts as member_facts,counted.occurrences as member_occurrences,findings.severity as member_severity," : "")
        .Replace("__PARTITION__", partition)
        .Replace("__ACTIVITY_STATS__", activity ? "rule_code,min(created_at) over cohort as first_created," : "")
        .Replace("__ACTIVITY_GROUP__", activity ? "rule_code,view_key,owner,first_created," : "")
        .Replace("__PASSWORD_QUIET_SECONDS__", Semantic.Detections.PasswordAttacks.QuietSeconds.ToString(CultureInfo.InvariantCulture)).Replace("__ASSIGNEE__", owners ? "findings.assigned_to" : "null::text")
        .Replace("__COHORT__", useStoredRows ? "" : Sql(useQueueRead ? "queue-stored-cohort" : "queue-cohort", usePasswordProjection));
    internal static string Sql(string name, bool usePasswordProjection = false, bool useStoredRows = false) {
        using var stream = typeof(ProblemCohorts).Assembly.GetManifestResourceStream($"Sli.Server.Problems.{name}.sql")!;
        using var reader = new StreamReader(stream);
        string sql = reader.ReadToEnd().Replace("__RETAINED_COHORT__", name == "legacy-queue-cohort" ? Sql("cohort") : "");
        if (name == "queue-stored-groups") {
            sql = sql.Replace("__ORDINARY_COHORT__", useStoredRows ? "findings.ordinary_cohort" : "cohort.key")
                .Replace("__STORED_QUEUE_ROWS__", useStoredRows ? "true" : "false")
                .Replace("__ORIGINAL_COHORT__", useStoredRows ? "ordinary_cohort" : """
                    case when password_projection[1]->>'cohort_key' is not null then
                        jsonb_build_array('password',rule_code,password_projection[1]->>'cohort_key')::text collate "C"
                        else ordinary_cohort end
                    """)
                .Replace("__PASSWORD_PROJECTION__", useStoredRows ? "array[findings.password_facts,findings.password_aliases]" : """
                    case when findings.rule_code in ('semantic.qw.password-brute-force','semantic.qw.password-spray') then
                        (select array[facts,aliases] from (__PASSWORD_EVIDENCE__) password) end
                    """)
                .Replace("__QUEUE_WITNESSES__", useStoredRows ? "findings.domain_ids,findings.occurrences as stored_occurrences" :
                    "witnesses.domain_ids,witnesses.group_additions,witnesses.log_clears,witnesses.audit_changes")
                .Replace("__QUEUE_OCCURRENCES__", useStoredRows ? "findings.stored_occurrences" : """
                    case findings.rule_code
                        when 'semantic.qw.privileged-group-addition' then greatest(1,findings.group_additions)
                        when 'semantic.qw.security-log-cleared' then greatest(1,findings.log_clears)
                        when 'semantic.qw.audit-disabled' then greatest(1,findings.audit_changes)
                        when 'semantic.qw.password-brute-force' then coalesce((findings.facts->>'attempts')::bigint,greatest(findings.evidence_count,1))
                        when 'semantic.qw.password-spray' then coalesce((findings.facts->>'attempts')::bigint,greatest(findings.evidence_count,1))
                        else 1+greatest(findings.repeat_count,0) end
                    """);
        }
        if (name is "queue-cohort" or "queue-stored-groups") sql = sql.Replace("__PASSWORD_EVIDENCE__", usePasswordProjection
            ? "select facts,aliases from public.password_queue_presentation399(findings.id,findings.rule_code)"
            : "select public.password_problem_facts395(findings.id,findings.rule_code) as facts,null::jsonb as aliases");
        return sql;
    }
    // Retained membership keys contain identity SIDs and numeric scope IDs only.
    internal static bool RequiresTechnical(JsonArray key) =>
        key[0]?.ToString() is not ("finding" or "group" or "membership");

    // Only a reference to an admitted finding crosses the field boundary.
    internal static JsonArray PublicKey(JsonArray key, long id, bool technical) =>
        technical || !RequiresTechnical(key) ? key : new JsonArray("group", id);

    internal static JsonArray Parse(string raw) {
        try {
            if (raw.Length > 4096 || JsonNode.Parse(raw) is not JsonArray a) throw new FormatException();
            bool Text(JsonNode? n, int max = 2048) => n is JsonValue v && v.TryGetValue<string>(out var s) && s.Length > 0 && s.Length <= max;
            bool Id(JsonNode? n) => n is JsonValue v && v.TryGetValue<long>(out var id) && id > 0;
            bool Day(JsonNode? n) => Text(n) && DateOnly.TryParseExact(n!.ToString(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _);
            bool valid = a.Count == 2 && a[0]?.ToString() is "finding" or "group" && Id(a[1]);
            valid |= a.Count == 6 && a[0]?.ToString() == "queue" && Text(a[1], 512) && Text(a[2]) && Text(a[3]) && a[4] is JsonArray names && names.All(n => Text(n)) && Day(a[5]);
            valid |= a.Count == 3 && a[0]?.ToString() is "rule-object" or "rule-source" && Text(a[1], 512) && Text(a[2]);
            valid |= a.Count == 3 && a[0]?.ToString() == "password" && ProblemPresentation.IsPasswordFinding(a[1]?.ToString() ?? "") &&
                a[2]?.ToString() is { } hash && Regex.IsMatch(hash, @"\A[a-f0-9]{64}\z");
            valid |= a.Count == 2 && a[0]?.ToString() is "password-source" or "password-account-minute" or "password-guess-address" &&
                Text(a[1], 64) && Regex.IsMatch(a[1]!.ToString(), @"\A[a-f0-9]{64}\z");
            valid |= a.Count == 4 && a[0]?.ToString() == "rule-entity" && Text(a[1], 512) && Text(a[2]) && Text(a[3]);
            bool membership = a.Count == 7 && a[0]?.ToString() == "membership";
            valid |= (membership || a.Count == 6 && a[0]?.ToString() == "object") && Text(a[1], 512) && Id(a[2]) && Id(a[3]) && a.Skip(4).SkipLast(1).All(n => Text(n) && (!membership || Regex.IsMatch(n!.ToString(), @"\AS-1-(?:\d+-)*\d+\z"))) && Day(a[^1]);
            if (!valid) throw new FormatException(); return a;
        }
        catch (Exception e) when (e is FormatException or System.Text.Json.JsonException or InvalidOperationException) { throw new ProblemException("problem_cohort_invalid"); }
    }
}
