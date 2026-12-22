using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Ingress;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;

namespace Sli.Server.InstallationSetup;

public static partial class SetupCollectionHealth
{
    // Only event inputs. Snapshot, file and NPS rules have other sources.
    internal static IEnumerable<(string Rule, int[] Events, int[][] Needs)> DcDetections()
    {
        foreach (var (rule, events) in DcDetectionEvents())
        {
            int[][] needs = rule switch
            {
                IdentityAttacks.GoldenTicket or IdentityAttacks.GoldenEncryption or IdentityAttacks.GoldenSid
                    or IdentityAttacks.PassTicket => events.Select(code => new[] { code }).ToArray(),
                PasswordAttacks.Success => [[4624], [4625, 4771]],
                IdentityAttacks.NewAdmin => [[4720], [4728, 4732, 4756]],
                "qw.privileged-group-addition" => [[4728, 4732, 4756]],
                _ => [events]
            };
            yield return (rule, events, needs);
        }
    }

    private static IEnumerable<(string Rule, int[] Events)> DcDetectionEvents()
    {
        foreach (var group in DcAuditEvents.Events.GroupBy(pair => pair.Value.Id))
            yield return (group.Key, group.Select(pair => pair.Key).ToArray());
        yield return (DcAuditEvents.Shadow, [5136]);
        yield return (DcAuditEvents.Admin, [5136]);
        yield return (DcAuditEvents.History, [4765, 4766, 5136]);
        yield return (DcAuditEvents.Laps, [4662]);
        yield return (DcAuditEvents.Print, [.. DcAuditPlan.PrintIds, 4697, 7045]);
        yield return ("l1-dc-scheduled-task-created", [4698]);
        yield return ("l1-dc-service-installed", [4697, 7045]);
        yield return ("l1-audit-policy-changed", [4719]);
        yield return ("l1-eventlog-cleared", [1102, 104]);
        yield return ("l1-privileged-group-member-added", [4728, 4732, 4756]);
        foreach (var rule in PasswordAttacks.Rules) yield return (rule, [4625, 4771, 4776]);
        yield return (PasswordAttacks.Success, [4624, 4625, 4771, 4776]);
        yield return ("qw.disabled-account-logon", [4625, 4776]);
        yield return ("qw.account-decoy", SemanticProduction.AccountAuthentication);
        yield return ("qw.account-watch", SemanticProduction.AccountWatch);
        yield return ("qw.kerberoasting", [4769]);
        yield return ("qw.asrep-roasting", [4768]);
        // All ticket rules require continuous 4768 and 4769 coverage on every DC.
        yield return (IdentityAttacks.GoldenTicket, [4768, 4769]);
        yield return (IdentityAttacks.GoldenEncryption, [4768, 4769]);
        yield return (IdentityAttacks.GoldenSid, [4624, 4768, 4769]);
        yield return (IdentityAttacks.PassTicket, [4768, 4769]);
        yield return ("qw.logon-fanout", [4624]);
        yield return (IdentityAttacks.DcSync, [4662]);
        yield return (IdentityAttacks.NewAdmin, [4720, 4728, 4732, 4756]);
        yield return ("qw.privileged-group-addition", [4720, 4728, 4732, 4756]);
        yield return ("qw.security-log-cleared", [1102, 104]);
        yield return ("qw.audit-disabled", [4719]);
        yield return ("qw.ransom-precursor", [4688, 4104]);
        yield return ("qw.agent-tamper", [7036, 7040, 7045, 4688, 4104]);
        yield return ("qw.agent-silenced", [4688, 4104, 1102, 104, 4719]);
    }

    private static string? Subcategory(int code) => code switch
    {
        4624 or 4625 or 4648 => "logon",
        4634 or 4647 => "logoff",
        4672 => "special_logon",
        4768 or 4771 => "kerberos_authentication_service",
        4769 or 4770 => "kerberos_service_ticket_operations",
        4776 => "credential_validation",
        4728 or 4729 or 4732 or 4733 or 4756 or 4757 => "security_group_management",
        4720 or 4722 or 4723 or 4724 or 4725 or 4726 or 4738 or 4740 or 4767 or 4781 => "user_account_management",
        5156 => "filtering_platform_connection",
        5136 => "directory_service_changes",
        4765 or 4766 => "user_account_management",
        4662 => "directory_service_access",
        4794 => "other_account_management",
        4698 or 4702 => "other_object_access",
        4697 => "security_system_extension",
        4612 or 4621 => "system_integrity",
        4616 => "security_state_change",
        4704 or 4705 => "authorization_policy_change",
        4865 or 4866 or 4867 => "authentication_policy_change",
        4719 or 4906 or 4907 or 4912 => "audit_policy_change",
        4688 => "process_creation",
        4104 => DcAuditPlan.ScriptBlock,
        _ => null
    };

    internal static JsonArray? DcDetectionGaps(JsonObject agent, JsonArray modules, DateTimeOffset now)
    {
        var live = AgentPolicyAssignments.FindCurrent(Array(agent["assigned_modules"]), AdDcModule.ModuleId);
        if (live?["config"] is not JsonObject config || agent["machine_role"]?.ToString() is not (null or "domain_controller"))
            return null;
        var channels = Channels(AdDcModule.ModuleId, config).ToHashSet();
        var allowed = (config["allow_event_ids"] as JsonArray)?.Select(id => N(id)).ToHashSet();
        var policy = AgentDcAuditConsent.Effective(agent);
        var groups = (policy["dc_audit_groups"] as JsonArray)?.Select(g => T(g)).ToHashSet();
        var refused = modules.OfType<JsonObject>().Where(m => T(m["module_id"]) == AdDcModule.ModuleId)
            .SelectMany(m => Array(m["channels"])).OfType<JsonObject>()
            .Where(c => T(c["failure_reason"]) == "read_error").Select(c => T(c["channel"])).ToHashSet();
        var report = agent["windows_audit"] as JsonObject;
        var observed = AgentDcAuditPlanService.HasCurrentObservation(report, N(agent["policy_revision"]),
            N(agent["applied_policy_revision"]), (int)N(policy["interval_seconds"], 60), now);
        var failed = new HashSet<string>();
        var causes = new Dictionary<string, string>();
        var missingSuccess = new HashSet<string>();
        var missingFailure = new HashSet<string>();
        if (observed)
        {
            foreach (var row in Array(report!["dc_settings"]).OfType<JsonObject>())
                if (row["enabled"]?.GetValue<bool>() == false || !B(row["enabled"]) &&
                    T(row["state"]) is "access_denied" or "unavailable" or "conflict" or "missing")
                {
                    string name = T(row["name"]);
                    failed.Add(name);
                    if (T(row["state"]) is "managed_by_gpo" or "access_denied" or "unavailable" or "conflict")
                        causes[name] = T(row["state"]);
                }
            foreach (var row in Array(report["families"]?["domain_controller"]?["required"]).OfType<JsonObject>())
            {
                if (T(row["state"]) == "managed_by_gpo") causes[T(row["subcategory"])] = "managed_by_gpo";
                if (B(row["success"]) && row["actual_success"]?.GetValue<bool>() == false)
                    missingSuccess.Add(T(row["subcategory"]));
                if (B(row["failure"]) && row["actual_failure"]?.GetValue<bool>() == false)
                    missingFailure.Add(T(row["subcategory"]));
            }
        }

        bool MissingAudit(string name, int code) => failed.Contains(name)
            || code is not (4625 or 4771 or 4766) && missingSuccess.Contains(name)
            || code is (4625 or 4766 or 4771 or 4776 or 4794 or 4723 or 4724) && missingFailure.Contains(name);

        var gaps = new JsonArray();
        foreach (var (rule, events, needs) in DcDetections())
        {
            var missing = new JsonArray();
            var unavailable = new HashSet<int>();
            foreach (int code in events)
            {
                var channel = code switch { 104 or 7036 or 7040 or 7045 or >= 5827 and <= 5831 => "System", 4104 => DcAuditPlan.PowerShell,
                    316 or 808 => DcCursor.PrintAdmin, _ => "Security" };
                var group = DcAuditPlan.Groups.FirstOrDefault(pair => pair.Value.EventIds.Contains(code)
                    && pair.Value.Channels.Contains(channel)).Key;
                // The print log comes with the process group on agents that can read it.
                if (DcAuditPlan.PrintIds.Contains(code)) group = "processes";
                // Only backup key reads require backup key consent.
                if (rule == DcAuditEvents.BackupKey) group = DcAuditPlan.DpapiBackupKey;
                if (rule is IdentityAttacks.DcSync or DcAuditEvents.Laps) group = "directory_changes";
                string? reason = group is null ? "unavailable"
                    : code == 5156 && (!B(policy["manage_windows_audit"]) || !B(policy[DcAuditPlan.AdwsConsent])
                        || allowed?.Contains(code) != true || groups?.Contains(group) != true) ? group
                    : rule == DcAuditEvents.BackupKey && (!B(policy["manage_windows_audit"]) || !B(policy[DcAuditPlan.BackupKeyConsent])
                        || failed.Contains(DcAuditPlan.DpapiBackupKey)) ? DcAuditPlan.DpapiBackupKey
                    : rule == IdentityAttacks.DcSync && failed.Contains(DcAuditPlan.ReplicationRights) ? DcAuditPlan.ReplicationRights
                    : !channels.Contains(channel) || refused.Contains(channel) || failed.Contains(channel) ? channel
                    : allowed?.Contains(code) == false || groups?.Contains(group) == false ? group
                    : Subcategory(code) is { } name && MissingAudit(name, code) ? name : null;
                if (code == 4688 && rule is ("qw.ransom-precursor" or "qw.agent-tamper" or "qw.agent-silenced")
                    && observed && report!["command_line_enabled"]?.GetValue<bool>() == false)
                {
                    unavailable.Add(code);
                    missing.Add(new JsonObject { ["event_id"] = code, ["name"] = "process_command_line", ["cause"] = "missing" });
                }
                if (reason is not null)
                {
                    unavailable.Add(code);
                    string cause = reason == "unavailable" ? "unsupported"
                        : reason == channel && refused.Contains(channel) ? "read_error"
                        : causes.GetValueOrDefault(reason, "missing");
                    missing.Add(new JsonObject { ["event_id"] = code, ["name"] = reason, ["cause"] = cause });
                }
            }
            if (missing.Count == 0) continue;
            var gap = new JsonObject { ["rule"] = rule, ["missing"] = missing };
            if (needs.All(group => group.Any(code => !unavailable.Contains(code)))) gap["partial"] = true;
            gaps.Add(gap);
        }
        return gaps;
    }
}
