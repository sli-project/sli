using System.Text.Json.Nodes;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

public static class WorkstationAuditPlan
{
    public const string AdminHeader = "X-SLI-Admin-Events";
    public const string AdminCapability = "admin_events_v1";
    public const string Accounts = "local_accounts";
    public const string Services = "service_installation";
    public static readonly AuditRequirement AccountRequirement = new("user_account_management", "0cce9235-69ae-11d9-bed3-505054503030", 1);
    public const string SupportHeader = "X-SLI-Workstation-Audit-Plan";
    public const string GroupsKey = "workstation_audit_groups";
    public const string CommandLineKey = "workstation_audit_command_line";
    public const string ReportKey = "workstation_audit_support";

    public sealed record Group(string Family, int[] EventIds, string[] Subcategories);

    public static readonly IReadOnlyDictionary<string, Group> Groups = new Dictionary<string, Group>(StringComparer.Ordinal)
    {
        ["logons"] = new("logons", [4624, 4625], ["logon"]),
        [WorkstationSessions.Group] = new(WorkstationSessions.Family, WorkstationSessions.EventIds, ["other_logon"]),
        ["local_admins"] = new("local_admins", [4732, 4733], ["security_group_management"]),
        [Accounts] = new("local_admins", WorkstationPolicy.LocalAccountIds, ["user_account_management"]),
        [Services] = new("protection", [4697], ["security_system_extension"]),
        ["scheduled_tasks"] = new("protection", [4698, 4699, 4700, 4701, 4702], ["other_object_access"]),
        ["processes"] = new("processes", [4688], ["process_creation"]),
        ["usb"] = new("usb", [6416], ["pnp_activity"]),
        [HostIntegrityAudit.Integrity] = new("protection", [5038], ["system_integrity"]),
        [HostIntegrityAudit.Devices] = new("protection", [6423, 6424], ["pnp_activity"]),
    };

    public static bool Allows(WorkstationPolicy policy, string group) =>
        group is Accounts or "scheduled_tasks"
            ? Groups[group].EventIds.Any(id => policy.EventEnabled(id, Groups[group].Family))
            : Groups[group].EventIds.All(id => policy.EventEnabled(id, Groups[group].Family));

    public static string[] ReadGroups(JsonNode? node)
    {
        if (node is not JsonArray values || values.Count > Groups.Count)
            throw new AgentException("agent_collection_policy_invalid");
        var selected = new HashSet<string>(StringComparer.Ordinal);
        foreach (var value in values)
            if (!JsonRead.TryString(value, out var name) || !Groups.ContainsKey(name) || !selected.Add(name))
                throw new AgentException("agent_collection_policy_invalid");
        return Groups.Keys.Where(selected.Contains).ToArray();
    }

    public static AuditRequirement[] Requirements(string group)
    {
        var spec = Groups[group];
        return group switch
        {
            Accounts => [AccountRequirement],
            WorkstationSessions.Group => [WorkstationSessions.Requirement],
            HostIntegrityAudit.Integrity => [HostIntegrityAudit.IntegrityRequirement],
            HostIntegrityAudit.Devices => [HostIntegrityAudit.DeviceRequirement],
            _ => WindowsAuditManager.Families[spec.Family].Where(row => spec.Subcategories.Contains(row.Name)).ToArray(),
        };
    }

    public static AuditRequirement[] IntegrityObservation(WorkstationPolicy policy) =>
        HostIntegrityAudit.Groups.Where(group => group != HostIntegrityAudit.Boot && Allows(policy, group))
            .SelectMany(Requirements).ToArray();
}
