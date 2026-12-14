using System.Globalization;
using System.Text.Json.Nodes;
using Sli.Server.Storage.Direct;

namespace Sli.Server.Storage.Archive;

// Filesystem availability must not gate normal short-row ingestion or queries.
// Consume the optional field only after authenticating the entire admission.
internal readonly record struct ArchiveAdmission(string Root, IArchiveVolume? Volume)
{
    internal static ArchiveAdmission Validate(JsonNode row, DateTime now)
    {
        string Required(string key) => row[key]?.GetValue<string>() ?? throw new InvalidOperationException("storage_v2_admission_required");
        DateTime Timestamp(string key) => DateTimeOffset.Parse(Required(key), CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal).UtcDateTime;
        var record = new DirectRuntimeRecord(Required("route"), Required("authority"), Required("preflight_digest"),
            Required("archive_root"), row["evidence"]!.AsObject(), Required("authorized_by"), Timestamp("authorized_at"),
            Timestamp("expires_at"), row["revoked_at"] is null ? null : Timestamp("revoked_at"), Required("authorization_digest"));
        var authorized = DirectRuntimeAuthorization.Validate(record, now);
        if (!record.Evidence.ContainsKey("archive_volume")) return new(authorized.ArchiveRoot, null);
        if (record.AuthorizedAt > now || record.Authority != "storage-v2-fresh-bootstrap/v1"
            || record.AuthorizedBy != "sli-native-installer" || record.Evidence["version"]?.ToJsonString() != "1")
            throw new IOException("archive_binding_invalid");
        return new(authorized.ArchiveRoot, ArchiveVolume.Parse(authorized.ArchiveRoot, record.Evidence));
    }
}

internal interface IArchiveVolume
{
    bool ReadOnly { get; }
    void Verify(string root, ArchiveDirectory current);
}

internal sealed record ArchiveVolume(string Mode, string Uuid, string Target, string FsRoot, string MarkerSha256) : IArchiveVolume
{
    internal const string Local = "/var/lib/sli/evidence/storage-v2-archive";
    internal const string External = "/srv/sli-event-archive/storage-v2-archive";
    internal const string Marker = ".sli-event-archive-v1";
    const string SharedParent = "/var/lib/sli/evidence";
    public bool ReadOnly => Mode == "external";

    internal static ArchiveVolume Parse(string root, JsonObject evidence)
    {
        static string Text(JsonNode? node) => node is JsonValue value && value.TryGetValue<string>(out var text)
            ? text : throw new IOException("archive_binding_invalid");
        if (evidence["archive_volume"] is not JsonObject body || body.Count != 6
            || body["version"]?.ToJsonString() != "1" || Text(evidence["archive_root"]) != root)
            throw new IOException("archive_binding_invalid");
        string mode = Text(body["mode"]), uuid = Text(body["uuid"]), target = Text(body["target"]),
            fsroot = Text(body["fsroot"]), digest = Text(body["marker_sha256"]);
        bool placement = mode switch
        {
            "local" => root == Local && target is "/" or "/var" or "/var/lib",
            "external" => root == External && target == "/srv/sli-event-archive",
            _ => false
        };
        if (!placement || !Guid.TryParseExact(uuid, "D", out var id) || id == Guid.Empty || id.ToString("D") != uuid
            || digest.Length != 64 || !digest.All(char.IsAsciiHexDigitLower)
            || fsroot.Length is < 1 or > 512 || fsroot[0] != '/' || fsroot != "/" && fsroot[1..].Split('/').Any(name =>
                name is "" or "." or ".." || !name.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.')))
            throw new IOException("archive_binding_invalid");
        return new(mode, uuid, target, fsroot, digest);
    }

    static string Device(ArchiveDirectory directory) =>
        FormattableString.Invariant($"{directory.Device >> 32}:{(uint)directory.Device}");

    internal void VerifyMount(ArchiveDirectory current, ArchiveDirectory target, IEnumerable<string> mounts,
        IEnumerable<string> udev)
    {
        // Use the mount IDs only to join this namespace's statx and mountinfo.
        // Probe UUID by major:minor, since systemd PrivateDevices hides /dev.
        if (current.Mount == 0 || target.Mount == 0 || target.Device != current.Device
            || !udev.Where(line => line.StartsWith("E:ID_FS_UUID=", StringComparison.Ordinal))
                    .SequenceEqual(["E:ID_FS_UUID=" + Uuid]))
            throw new IOException("archive_medium_unconfirmed");
        string device = Device(current);
        bool recorded = false, actual = false;
        foreach (string line in mounts)
        {
            int space = line.IndexOf(' ');
            if (space < 1 || !ulong.TryParse(line.AsSpan(0, space), NumberStyles.None, CultureInfo.InvariantCulture, out ulong id)
                || id != target.Mount && id != current.Mount) continue;
            string[] fields = line.Split(' ');
            int separator = Array.IndexOf(fields, "-");
            if (separator < 6 || fields.Length <= separator + 1 || fields[2] != device || fields[separator + 1] is not ("ext4" or "xfs"))
                throw new IOException("archive_mount_invalid");
            if (id == target.Mount)
            {
                if (recorded || fields[3] != FsRoot || fields[4] != Target) throw new IOException("archive_mount_changed");
                recorded = true;
            }
            if (id == current.Mount)
            {
                // ReadWritePaths may add this exact bind to a service's view.
                // Require the original target and its exact subdirectory too.
                if (actual || id != target.Mount && (Mode != "local" || fields[4] != SharedParent
                    || fields[3] != FsRoot.TrimEnd('/') + SharedParent[Target.TrimEnd('/').Length..]))
                    throw new IOException("archive_mount_changed");
                actual = true;
            }
        }
        if (!recorded || !actual) throw new IOException("archive_medium_unconfirmed");
    }

    public void Verify(string root, ArchiveDirectory current)
    {
        if (!ArchiveLinuxIo.Supported || root != (ReadOnly ? External : Local))
            throw new IOException("archive_medium_unconfirmed");
        using var pinned = ArchiveLinuxIo.Pin(root, current);
        var target = ArchiveDirectory.Inspect(Target);
        if (ReadOnly && ArchiveDirectory.Inspect("/").Device == current.Device)
            throw new IOException("archive_medium_unconfirmed");
        VerifyMount(current, target, File.ReadLines("/proc/self/mountinfo"),
            File.ReadLines("/run/udev/data/b" + Device(current)));
        using var file = ArchiveLinuxIo.File(pinned, Marker);
        VerifyMarker(file);
        if (ArchiveDirectory.InspectLinux(file.SafeFileHandle, false) != ArchiveDirectory.InspectLinux(pinned, false, Marker)
            || ArchiveDirectory.Inspect(root) != current || ArchiveDirectory.Inspect(Target) != target)
            throw new IOException("archive_medium_changed");
    }

    internal void VerifyMarker(Stream stream)
    {
        if (stream.Length != 32) throw new IOException("archive_marker_unconfirmed");
        byte[] marker = new byte[32];
        stream.ReadExactly(marker);
        if (stream.ReadByte() != -1 || !string.Equals(ArchiveCodec.Hash(marker), MarkerSha256, StringComparison.OrdinalIgnoreCase))
            throw new IOException("archive_marker_unconfirmed");
    }
}
