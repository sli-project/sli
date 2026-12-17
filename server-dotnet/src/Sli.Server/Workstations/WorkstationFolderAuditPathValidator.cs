using System.Text.RegularExpressions;

namespace Sli.Server.Workstations;

internal static partial class WorkstationFolderAuditPathValidator
{
    internal const int MaxTargetsPerStation = 16;
    internal const int MaxPathLength = 260;

    private static readonly HashSet<string> ForbiddenSystemRoots = new(StringComparer.OrdinalIgnoreCase)
    {
        "Windows",
        "Program Files",
        "Program Files (x86)",
        "ProgramData",
        "System Volume Information",
        "$Recycle.Bin",
    };

    private static readonly char[] ForbiddenChars = ['*', '?', '<', '>', '|', '"', '/'];

    [GeneratedRegex(@"^[A-Za-z]:\\.+$", RegexOptions.CultureInvariant)]
    private static partial Regex DriveRootRegex();

    internal static string ValidateAndNormalize(string? rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
            throw new WorkstationException("folder_audit_path_invalid", 400);

        string trimmed = rawPath.Trim();
        if (trimmed.Length > MaxPathLength || trimmed.Any(char.IsControl))
            throw new WorkstationException("folder_audit_path_invalid", 400);

        if (trimmed.StartsWith(@"\\", StringComparison.Ordinal))
            throw new WorkstationException("folder_audit_path_unc_forbidden", 400);

        if (trimmed.IndexOfAny(ForbiddenChars) >= 0)
            throw new WorkstationException("folder_audit_path_invalid", 400);

        if (trimmed.Length >= 2 && trimmed[1] == ':' && (trimmed.Length == 2 || trimmed.TrimEnd('\\').Length <= 2))
            throw new WorkstationException("folder_audit_path_root_forbidden", 400);

        if (!DriveRootRegex().IsMatch(trimmed))
            throw new WorkstationException("folder_audit_path_invalid", 400);

        if (trimmed.IndexOf(':', 2) >= 0)
            throw new WorkstationException("folder_audit_path_invalid", 400);

        string withoutTrailing = trimmed.TrimEnd('\\');
        if (withoutTrailing.Length <= 2)
            throw new WorkstationException("folder_audit_path_root_forbidden", 400);

        string relative = withoutTrailing[3..];
        if (relative.Length == 0 || relative.Contains(@"\\", StringComparison.Ordinal))
            throw new WorkstationException("folder_audit_path_invalid", 400);

        string[] segments = relative.Split('\\');
        if (segments.Length < 1)
            throw new WorkstationException("folder_audit_path_root_forbidden", 400);

        foreach (string segment in segments)
        {
            if (string.IsNullOrWhiteSpace(segment) || segment.EndsWith(' ') || segment.EndsWith('.'))
            {
                if (segment is "." or "..")
                    throw new WorkstationException("folder_audit_path_traversal_forbidden", 400);
                throw new WorkstationException("folder_audit_path_invalid", 400);
            }
            if (segment is "." or "..")
                throw new WorkstationException("folder_audit_path_traversal_forbidden", 400);
        }

        string top = segments[0];
        if (ForbiddenSystemRoots.Contains(top))
            throw new WorkstationException("folder_audit_path_system_forbidden", 400);

        if (string.Equals(top, "Users", StringComparison.OrdinalIgnoreCase) && segments.Length < 3)
            throw new WorkstationException("folder_audit_path_system_forbidden", 400);

        return char.ToUpperInvariant(withoutTrailing[0]) + ":\\" + string.Join('\\', segments);
    }
}
