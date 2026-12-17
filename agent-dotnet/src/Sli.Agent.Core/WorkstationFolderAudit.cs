using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

public sealed record WorkstationFolderAuditTarget(
    string TargetId,
    string Path,
    bool Recursive,
    bool AuditRead,
    bool AuditWriteDelete,
    bool AuditPermissions,
    bool AuditDenials);

public static class WorkstationFolderAudit
{
    public const int MaxTargets = 16;
    public const int DefaultEventsPerMinute = 60;
    public const string ReportKey = "folder_audit_targets";
    public const string FileSystemAuditGuid = "0cce921d-69ae-11d9-bed3-505054503030";
    public const string EveryoneSid = "S-1-1-0";

    // FileSystemRights bitmasks matching FileAuditPolicy SACL semantics.
    public const int ReadRightsMask = 0x00000001; // ReadData / ListDirectory
    public const int WriteDeleteRightsMask = 0x00010046; // WriteData | AppendData | DeleteSubdirectoriesAndFiles | Delete
    public const int PermissionsRightsMask = 0x000C0000; // ChangePermissions | TakeOwnership
    public const int AllAuditRightsMask = ReadRightsMask | WriteDeleteRightsMask | PermissionsRightsMask; // 0x000D0047
    private const uint WriteDeletePermEventMask = 0x000D0156; // WriteData | AppendData | WriteEA | DeleteChild | WriteAttributes | Delete | WriteDac | WriteOwner
    private const uint WriteDeleteEventMask = 0x00010156;
    private const uint PermissionsEventMask = 0x000C0000;
    private const uint DeleteCapableEventMask = 0x00010040; // Delete | DeleteSubdirectoriesAndFiles

    private const int AceObjectInherit = 1;
    private const int AceContainerInherit = 2;
    private const int AceSuccessfulAccess = 64;
    private const int AceFailedAccess = 128;

    public static readonly int[] EventIds = [4660, 4663, 4670];

    private static readonly Regex TargetIdPattern = new(@"\A[a-zA-Z0-9_.:-]{1,128}\z", RegexOptions.CultureInvariant);
    private static readonly Regex DrivePathPattern = new(@"\A[A-Za-z]:\\.+\z", RegexOptions.CultureInvariant);
    private static readonly HashSet<string> BlockedTopLevel = new(StringComparer.OrdinalIgnoreCase)
    {
        "Windows",
        "Program Files",
        "Program Files (x86)",
        "ProgramData",
        "System Volume Information",
        "$Recycle.Bin",
    };

    private static readonly HashSet<string> SystemSids = new(StringComparer.OrdinalIgnoreCase)
    {
        "",
        "S-1-0-0",
        "S-1-5-7",
        "S-1-5-18",
        "S-1-5-19",
        "S-1-5-20",
    };

    private static readonly string[] ServiceSidPrefixes = ["S-1-5-80-", "S-1-5-82-", "S-1-5-90-", "S-1-5-96-"];

    public static IReadOnlyList<WorkstationFolderAuditTarget> ParseTargets(JsonNode? node)
    {
        if (node is null) return [];
        if (node is not JsonArray array || array.Count > MaxTargets) throw new InvalidOperationException();

        var targets = new List<WorkstationFolderAuditTarget>(array.Count);
        var seenIds = new HashSet<string>(StringComparer.Ordinal);
        string[] allowedKeys =
        [
            "target_id", "path", "recursive", "audit_read", "audit_write_delete", "audit_permissions", "audit_denials"
        ];

        foreach (var item in array)
        {
            if (item is not JsonObject obj || obj.Any(pair => !allowedKeys.Contains(pair.Key)))
                throw new InvalidOperationException();
            if (!JsonRead.TryString(obj["target_id"], out var targetId) || !TargetIdPattern.IsMatch(targetId) || !seenIds.Add(targetId))
                throw new InvalidOperationException();
            if (!JsonRead.TryString(obj["path"], out var path) || string.IsNullOrWhiteSpace(path) || path.Length > 4096 || path.Any(c => c < 32))
                throw new InvalidOperationException();

            bool Flag(string key, bool fallback)
            {
                if (!obj.ContainsKey(key)) return fallback;
                if (obj[key] is not JsonValue value || !value.TryGetValue<bool>(out var flag))
                    throw new InvalidOperationException();
                return flag;
            }

            targets.Add(new WorkstationFolderAuditTarget(
                targetId,
                path,
                Flag("recursive", true),
                Flag("audit_read", false),
                Flag("audit_write_delete", false),
                Flag("audit_permissions", false),
                Flag("audit_denials", false)));
        }

        return targets;
    }

    public static bool ValidateTargets(IReadOnlyList<WorkstationFolderAuditTarget> targets, out string reason)
    {
        if (targets.Count > MaxTargets)
        {
            reason = "too_many_targets";
            return false;
        }
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var target in targets)
        {
            if (!TargetIdPattern.IsMatch(target.TargetId) || !ids.Add(target.TargetId))
            {
                reason = "invalid_target_id";
                return false;
            }
            if (!TryValidatePath(target.Path, out _, out reason))
                return false;
        }
        reason = "";
        return true;
    }

    public static bool TryValidatePath(string? rawPath, out string normalizedPath, out string reason)
    {
        normalizedPath = "";
        if (string.IsNullOrWhiteSpace(rawPath) || rawPath.Length > 4096)
        {
            reason = "invalid_path";
            return false;
        }
        if (rawPath.Any(c => c < 32 || "*?\"<>|/".Contains(c)))
        {
            reason = "invalid_characters";
            return false;
        }
        if (rawPath.StartsWith(@"\\", StringComparison.Ordinal))
        {
            reason = "unc_not_allowed";
            return false;
        }
        if (!DrivePathPattern.IsMatch(rawPath))
        {
            reason = "invalid_drive_path";
            return false;
        }
        if (rawPath[2..].Contains(':'))
        {
            reason = "invalid_colon";
            return false;
        }

        var trimmed = rawPath.Length > 3 ? rawPath.TrimEnd('\\') : rawPath;
        if (trimmed.Length <= 3)
        {
            reason = "root_drive_blocked";
            return false;
        }

        var segments = trimmed[3..].Split('\\');
        if (segments.Length == 0 || segments.Any(segment => segment.Length == 0))
        {
            reason = "empty_path_segment";
            return false;
        }
        if (segments.Any(segment => segment is "." or ".." || segment.TrimEnd(' ', '.') != segment))
        {
            reason = "traversal_not_allowed";
            return false;
        }
        if (BlockedTopLevel.Contains(segments[0]))
        {
            reason = "blocked_system_path";
            return false;
        }
        if (segments.Length == 1 && segments[0].Equals("Users", StringComparison.OrdinalIgnoreCase))
        {
            reason = "blocked_users_root";
            return false;
        }
        if (segments.Length < 2)
        {
            reason = "depth_below_minimum";
            return false;
        }

        normalizedPath = char.ToUpperInvariant(rawPath[0]) + ":\\" + string.Join('\\', segments);
        reason = "";
        return true;
    }

    public static bool HasAnyAuditFlag(WorkstationFolderAuditTarget target) =>
        target.AuditRead || target.AuditWriteDelete || target.AuditPermissions || target.AuditDenials;

    public static int RequiredFileSystemAuditMask(IEnumerable<WorkstationFolderAuditTarget> targets)
    {
        int mask = 0;
        foreach (var target in targets)
        {
            if (!TryValidatePath(target.Path, out _, out _)) continue;
            if (target.AuditRead || target.AuditWriteDelete || target.AuditPermissions) mask |= 1;
            if (target.AuditDenials) mask |= 2;
        }
        return mask;
    }

    public static (int SuccessMask, int FailureMask, int InheritanceFlags) BuildAuditSpec(WorkstationFolderAuditTarget target)
    {
        int successMask = (target.AuditRead ? ReadRightsMask : 0)
            | (target.AuditWriteDelete ? WriteDeleteRightsMask : 0)
            | (target.AuditPermissions ? PermissionsRightsMask : 0);
        int failureMask = target.AuditDenials ? AllAuditRightsMask : 0;
        int inheritFlags = target.Recursive ? (AceObjectInherit | AceContainerInherit) : 0;
        return (successMask, failureMask, inheritFlags);
    }

    public static JsonArray BuildDesiredAces(WorkstationFolderAuditTarget target)
    {
        var (successMask, failureMask, inheritFlags) = BuildAuditSpec(target);
        var aces = new JsonArray();
        if (successMask != 0)
        {
            aces.Add(new JsonObject
            {
                ["sid"] = EveryoneSid,
                ["flags"] = inheritFlags | AceSuccessfulAccess,
                ["mask"] = successMask,
            });
        }
        if (failureMask != 0)
        {
            aces.Add(new JsonObject
            {
                ["sid"] = EveryoneSid,
                ["flags"] = inheritFlags | AceFailedAccess,
                ["mask"] = failureMask,
            });
        }
        return aces;
    }

    public static string ConfigDigest(WorkstationFolderAuditTarget target, string normalizedPath)
    {
        var payload = new JsonObject
        {
            ["target_id"] = target.TargetId,
            ["path"] = normalizedPath,
            ["recursive"] = target.Recursive,
            ["audit_read"] = target.AuditRead,
            ["audit_write_delete"] = target.AuditWriteDelete,
            ["audit_permissions"] = target.AuditPermissions,
            ["audit_denials"] = target.AuditDenials,
        };
        return Convert.ToHexStringLower(SHA256.HashData(CanonicalJson.ToBytes(payload)));
    }

    public static (bool Allowed, string? TargetId) MatchEvent(
        JsonObject row,
        Dictionary<string, string?> data,
        IReadOnlyList<WorkstationFolderAuditTarget> targets,
        Dictionary<(string Sid, string ProcessId, string HandleId), string>? deleteHandles = null)
    {
        if (targets.Count == 0 || !JsonRead.TryInteger(row["event_id"], out var rawId)
            || rawId < 4660 || rawId > 4670 || (int)rawId is not (4660 or 4663 or 4670))
            return (false, null);

        int eventId = (int)rawId;
        var objectType = data.GetValueOrDefault("ObjectType");
        if (!string.IsNullOrEmpty(objectType) && !objectType.Equals("File", StringComparison.OrdinalIgnoreCase))
            return (false, null);

        var rawObjectName = data.GetValueOrDefault("ObjectName");
        WorkstationFolderAuditTarget? matched = null;
        if (!string.IsNullOrWhiteSpace(rawObjectName))
        {
            if (rawObjectName.StartsWith(@"\??\", StringComparison.Ordinal))
                rawObjectName = rawObjectName[4..];
            if (!TryNormalizeEventPath(rawObjectName, out var objectPath))
                return (false, null);
            matched = FindBestTarget(objectPath, targets);
        }
        else if (eventId == 4660 && deleteHandles is not null
            && TryHandleKey(data, out var handleKey)
            && deleteHandles.TryGetValue(handleKey, out var correlatedTargetId))
        {
            matched = targets.FirstOrDefault(t => t.TargetId == correlatedTargetId && HasAnyAuditFlag(t) && TryValidatePath(t.Path, out _, out _));
        }

        if (matched is null)
            return (false, null);

        var accessMask = ParseNumber(data.GetValueOrDefault("AccessMask"));
        bool isWriteDeletePerm = eventId is 4660 or 4670 || (accessMask & WriteDeletePermEventMask) != 0;
        if (!isWriteDeletePerm && IsNoisyReadAccount(data))
            return (false, null);

        var keywords = ParseNumber(row["keywords"]?.ToString()) ?? 0;
        bool isFailure = (keywords & 0x0010000000000000UL) != 0 && (keywords & 0x0020000000000000UL) == 0;
        if (isFailure)
        {
            if (!matched.AuditDenials) return (false, null);
        }
        else if (eventId == 4670)
        {
            if (!matched.AuditPermissions) return (false, null);
        }
        else if (eventId == 4660)
        {
            if (!matched.AuditWriteDelete) return (false, null);
        }
        else if (accessMask is { } mask)
        {
            bool isWriteDelete = (mask & WriteDeleteEventMask) != 0;
            bool isPerm = (mask & PermissionsEventMask) != 0;
            bool wantsWriteDelete = isWriteDelete && matched.AuditWriteDelete;
            bool wantsPerm = isPerm && matched.AuditPermissions;
            bool wantsRead = !isWriteDelete && !isPerm && matched.AuditRead;
            if (!wantsWriteDelete && !wantsPerm && !wantsRead) return (false, null);
        }

        if (eventId == 4663 && deleteHandles is not null && accessMask is { } deleteMask && (deleteMask & DeleteCapableEventMask) != 0
            && TryHandleKey(data, out var key))
        {
            if (deleteHandles.Count >= 4096) deleteHandles.Clear();
            deleteHandles[key] = matched.TargetId;
        }

        return (true, matched.TargetId);
    }

    private static WorkstationFolderAuditTarget? FindBestTarget(string objectPath, IReadOnlyList<WorkstationFolderAuditTarget> targets)
    {
        WorkstationFolderAuditTarget? best = null;
        int bestLength = -1;
        foreach (var target in targets)
        {
            if (!HasAnyAuditFlag(target) || !TryValidatePath(target.Path, out var targetPath, out _))
                continue;
            bool matches = objectPath.Equals(targetPath, StringComparison.OrdinalIgnoreCase)
                || target.Recursive && objectPath.StartsWith(targetPath + "\\", StringComparison.OrdinalIgnoreCase);
            if (matches && targetPath.Length > bestLength)
            {
                best = target;
                bestLength = targetPath.Length;
            }
        }
        return best;
    }

    private static bool TryNormalizeEventPath(string rawPath, out string normalizedPath)
    {
        normalizedPath = "";
        if (rawPath.Length is < 4 or > 4096 || rawPath.Any(c => c < 32 || "*?\"<>|/".Contains(c)))
            return false;
        if (!DrivePathPattern.IsMatch(rawPath) || rawPath[2..].Contains(':'))
            return false;
        var trimmed = rawPath.Length > 3 ? rawPath.TrimEnd('\\') : rawPath;
        if (trimmed.Length <= 3) return false;
        var segments = trimmed[3..].Split('\\');
        if (segments.Length == 0 || segments.Any(s => s.Length == 0 || s is "." or ".." || s.TrimEnd(' ', '.') != s))
            return false;
        normalizedPath = char.ToUpperInvariant(rawPath[0]) + ":\\" + string.Join('\\', segments);
        return true;
    }

    private static bool IsNoisyReadAccount(Dictionary<string, string?> data)
    {
        var sid = data.GetValueOrDefault("SubjectUserSid") ?? "";
        if (SystemSids.Contains(sid) || ServiceSidPrefixes.Any(prefix => sid.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)))
            return true;
        var name = data.GetValueOrDefault("SubjectUserName") ?? "";
        return name.EndsWith('$');
    }

    private static bool TryHandleKey(Dictionary<string, string?> data, out (string Sid, string ProcessId, string HandleId) key)
    {
        var sid = data.GetValueOrDefault("SubjectUserSid") ?? "";
        var processId = data.GetValueOrDefault("ProcessId") ?? "";
        var handleId = data.GetValueOrDefault("HandleId") ?? "";
        if (sid.Length > 0 && processId.Length > 0 && ParseNumber(handleId) is > 0)
        {
            key = (sid, processId, handleId);
            return true;
        }
        key = default;
        return false;
    }

    private static ulong? ParseNumber(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        bool hex = text.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
        return ulong.TryParse(hex ? text.AsSpan(2) : text.AsSpan(),
            hex ? NumberStyles.HexNumber : NumberStyles.Integer,
            CultureInfo.InvariantCulture, out var value)
            ? value : null;
    }
}
