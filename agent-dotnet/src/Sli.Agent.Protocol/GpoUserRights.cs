using System.Text.Json.Nodes;

namespace Sli.Agent.Protocol;

// Closed list of Microsoft-documented Windows User Rights Assignment constants
// (winnt.h privileges and logon rights). Keep synchronized with
// scripts/ad_context/GpoReportContract.psm1 ($script:SLIUserRightNames).
public static class GpoUserRights
{
    public static readonly IReadOnlyList<string> Names =
    [
        "SeAssignPrimaryTokenPrivilege",
        "SeAuditPrivilege",
        "SeBackupPrivilege",
        "SeBatchLogonRight",
        "SeChangeNotifyPrivilege",
        "SeCreateGlobalPrivilege",
        "SeCreatePagefilePrivilege",
        "SeCreatePermanentPrivilege",
        "SeCreateSymbolicLinkPrivilege",
        "SeCreateTokenPrivilege",
        "SeDebugPrivilege",
        "SeDelegateSessionUserImpersonatePrivilege",
        "SeDenyBatchLogonRight",
        "SeDenyInteractiveLogonRight",
        "SeDenyNetworkLogonRight",
        "SeDenyRemoteInteractiveLogonRight",
        "SeDenyServiceLogonRight",
        "SeEnableDelegationPrivilege",
        "SeImpersonatePrivilege",
        "SeIncreaseBasePriorityPrivilege",
        "SeIncreaseQuotaPrivilege",
        "SeIncreaseWorkingSetPrivilege",
        "SeInteractiveLogonRight",
        "SeLoadDriverPrivilege",
        "SeLockMemoryPrivilege",
        "SeMachineAccountPrivilege",
        "SeManageVolumePrivilege",
        "SeNetworkLogonRight",
        "SeProfileSingleProcessPrivilege",
        "SeRelabelPrivilege",
        "SeRemoteInteractiveLogonRight",
        "SeRemoteShutdownPrivilege",
        "SeRestorePrivilege",
        "SeSecurityPrivilege",
        "SeServiceLogonRight",
        "SeShutdownPrivilege",
        "SeSyncAgentPrivilege",
        "SeSystemEnvironmentPrivilege",
        "SeSystemProfilePrivilege",
        "SeSystemtimePrivilege",
        "SeTakeOwnershipPrivilege",
        "SeTcbPrivilege",
        "SeTimeZonePrivilege",
        "SeTrustedCredManAccessPrivilege",
        "SeUndockPrivilege",
        "SeUnsolicitedInputPrivilege",
    ];

    private static readonly Dictionary<string, string> ByLower =
        Names.ToDictionary(name => name.ToLowerInvariant(), name => name, StringComparer.Ordinal);

    public static string? CanonicalName(string? name) =>
        string.IsNullOrWhiteSpace(name) ? null : ByLower.GetValueOrDefault(name.Trim().ToLowerInvariant());

    public static bool IsHiddenRow(JsonObject row) =>
        Text(row["category"]) == "User Rights Assignment"
        && Text(row["path"]) == "UserRightsAssignment"
        && Text(row["setting_name"]) == "значение скрыто";

    public static bool IsKnownRightNode(JsonObject row)
    {
        if (Text(row["category"]) != "User Rights Assignment"
            || Text(row["path"]) != "UserRightsAssignment"
            || Text(row["setting_name"]) is not { } name
            || CanonicalName(name) is null)
            return false;
        if (row["source_xml_path"] is JsonValue xmlPath && xmlPath.TryGetValue<string>(out var xml)
            && xml.Length > 0 && !xml.Contains("UserRightsAssignment", StringComparison.Ordinal))
            return false;
        return true;
    }

    public static bool IsReadable(JsonObject row) =>
        IsKnownRightNode(row) && Text(row["value_display"]) is { } value && value != "значение скрыто";

    private static string? Text(JsonNode? node) =>
        node is JsonValue scalar && scalar.TryGetValue<string>(out var text) ? text : null;
}
