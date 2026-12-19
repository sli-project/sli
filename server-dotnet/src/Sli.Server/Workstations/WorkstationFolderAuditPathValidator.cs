using Sli.Agent.Core;

namespace Sli.Server.Workstations;

internal static class WorkstationFolderAuditPathValidator
{
    internal const int MaxTargetsPerStation = WorkstationFolderAudit.MaxTargets;
    internal const int MaxPathLength = 260;

    internal static string ValidateAndNormalize(string? rawPath)
    {
        string path = rawPath?.Trim() ?? "";
        if (path.Length > MaxPathLength || path.Any(char.IsControl))
            throw new WorkstationException("folder_audit_path_invalid", 400);

        if (WorkstationFolderAudit.TryValidatePath(path, out var normalized, out var reason))
            return normalized;

        throw new WorkstationException(reason switch
        {
            "root_drive_blocked" => "folder_audit_path_root_forbidden",
            "blocked_system_path" or "blocked_users_root" => "folder_audit_path_system_forbidden",
            "unc_not_allowed" => "folder_audit_path_unc_forbidden",
            "traversal_not_allowed" => "folder_audit_path_traversal_forbidden",
            _ => "folder_audit_path_invalid"
        }, 400);
    }
}
