using System.Text.Json.Nodes;
using Sli.Server.Storage.Archive;
using Sli.Server.Storage.Direct;
using Xunit;

namespace Sli.Server.Tests.Storage;

public sealed class ArchiveVolumeTests
{
    const string Uuid = "a2a54eda-9bee-45c3-a499-6e4d9a6eb995";
    static readonly byte[] Token = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
    static readonly string Hash = ArchiveCodec.Hash(Token).ToLowerInvariant();
    static readonly ArchiveDirectory Device = new((8UL << 32) | 2, 51, 30);
    static readonly string[] Udev = ["E:ID_FS_UUID=" + Uuid];
    static readonly string[] External = ["30 20 8:2 /events /srv/sli-event-archive ro - ext4 /dev/fixture rw"];
    static CancellationToken Ct => TestContext.Current.CancellationToken;

    internal static JsonObject Evidence() => new()
    {
        ["kind"] = "fresh-event-store", ["version"] = 1, ["archive_root"] = ArchiveVolume.External,
        ["archive_volume"] = new JsonObject { ["version"] = 1, ["mode"] = "external", ["uuid"] = Uuid,
            ["target"] = "/srv/sli-event-archive", ["fsroot"] = "/events", ["marker_sha256"] = Hash }
    };

    internal static JsonObject Admission(JsonObject evidence)
    {
        var now = DateTime.UtcNow;
        var record = new DirectRuntimeRecord("v2", "storage-v2-fresh-bootstrap/v1", new string('a', 64),
            ArchiveVolume.External, evidence, "sli-native-installer", now.AddHours(-1), now.AddHours(1), null, "");
        return new JsonObject { ["route"] = record.Route, ["authority"] = record.Authority, ["preflight_digest"] = record.PreflightDigest,
            ["archive_root"] = record.ArchiveRoot, ["evidence"] = evidence, ["authorized_by"] = record.AuthorizedBy,
            ["authorized_at"] = record.AuthorizedAt.ToString("O"), ["expires_at"] = record.ExpiresAt.ToString("O"),
            ["revoked_at"] = null, ["authorization_digest"] = DirectRuntimeAuthorization.Digest(record) };
    }

    [Fact]
    public void Evidence_is_authenticated_and_a_malformed_binding_never_downgrades_to_a_path()
    {
        var row = Admission(Evidence());
        Assert.True(ArchiveAdmission.Validate(row, DateTime.UtcNow).Volume!.ReadOnly);
        row["evidence"]!.AsObject().Remove("archive_volume");
        Assert.Throws<InvalidOperationException>(() => ArchiveAdmission.Validate(row, DateTime.UtcNow));
        foreach (string key in new[] { "version", "uuid", "fsroot", "target", "mode", "marker_sha256" })
        {
            var evidence = Evidence();
            evidence["archive_volume"]![key] = "invalid";
            Assert.Throws<IOException>(() => ArchiveAdmission.Validate(Admission(evidence), DateTime.UtcNow));
        }
        var empty = Evidence();
        empty["archive_volume"] = null;
        Assert.Throws<IOException>(() => ArchiveAdmission.Validate(Admission(empty), DateTime.UtcNow));
    }

    [Fact]
    public void External_identity_requires_the_exact_mount_and_uuid_and_accepts_a_new_mount_id_after_return()
    {
        var volume = ArchiveVolume.Parse(ArchiveVolume.External, Evidence());
        volume.VerifyMount(Device, Device, External, Udev);
        foreach (string[] mounts in new[] { Array.Empty<string>(), External.Concat(External).ToArray(),
            new[] { External[0].Replace("/events ", "/wrong ") }, new[] { External[0].Replace("8:2", "8:1") },
            new[] { External[0].Replace("/srv/sli-event-archive", "/") } })
            Assert.Throws<IOException>(() => volume.VerifyMount(Device, Device, mounts, Udev));
        Assert.Throws<IOException>(() => volume.VerifyMount(Device, Device, External, []));
        Assert.Throws<IOException>(() => volume.VerifyMount(Device, Device, External, ["E:ID_FS_UUID=other"]));
        Assert.Throws<IOException>(() => volume.VerifyMount(Device, Device, External, [..Udev, ..Udev]));
        var remounted = Device with { Mount = 56, Inode = 99 };
        volume.VerifyMount(remounted, remounted, [External[0].Replace("30 ", "56 ")], Udev);
        volume.VerifyMarker(new MemoryStream(Token));
        Assert.Throws<IOException>(() => volume.VerifyMarker(new MemoryStream(new byte[32])));
        Assert.Throws<IOException>(() => volume.VerifyMarker(new MemoryStream(new byte[33])));
    }

    [Theory]
    [InlineData("/", "/", "/var/lib/sli/evidence")]
    [InlineData("/var/lib", "/data", "/data/sli/evidence")]
    public void Local_archive_accepts_only_its_exact_systemd_evidence_bind(string target, string root, string boundRoot)
    {
        var volume = new ArchiveVolume("local", Uuid, target, root, Hash);
        var service = Device with { Mount = 44 };
        string original = $"30 12 8:2 {root} {target} ro - xfs /dev/fixture rw";
        string child = $"44 30 8:2 {boundRoot} /var/lib/sli/evidence rw - xfs /dev/fixture rw";
        volume.VerifyMount(Device, Device, [original], Udev);
        volume.VerifyMount(service, Device, [original, child], Udev);
        Assert.Throws<IOException>(() => volume.VerifyMount(service, Device, [child], Udev));
        Assert.Throws<IOException>(() => volume.VerifyMount(service, Device, [original, child.Replace(boundRoot, "/wrong")], Udev));
    }

    sealed class Fixture : IArchiveVolume, IDisposable
    {
        internal readonly string Root = Directory.CreateTempSubdirectory("archive-binding-").FullName;
        internal string Marker => Path.Combine(Root, ArchiveVolume.Marker);
        public bool ReadOnly { get; set; }
        public void Verify(string root, ArchiveDirectory directory)
        {
            Assert.Equal(Root, root);
            using var marker = File.OpenRead(Marker);
            ArchiveVolume.Parse(ArchiveVolume.External, Evidence()).VerifyMarker(marker);
        }
        public void Dispose() => Directory.Delete(Root, recursive: true);
    }

    [Fact]
    public async Task Empty_directory_missing_marker_and_changed_marker_block_writes_and_cached_reads_until_return()
    {
        using var fixture = new Fixture();
        var admission = new ArchiveAdmission(fixture.Root, fixture);
        var manifest = new ArchivePublisherTests.MemoryManifest();
        Assert.ThrowsAny<IOException>(() => new ArchivePublisher(admission, manifest));
        Assert.Empty(Directory.EnumerateFileSystemEntries(fixture.Root));
        File.WriteAllBytes(fixture.Marker, Token);
        fixture.ReadOnly = true;
        Assert.Throws<UnauthorizedAccessException>(() => new ArchivePublisher(admission, manifest));
        var inspection = new ArchiveObjectStore(fixture.Root, initialize: false, binding: fixture);
        Assert.Throws<UnauthorizedAccessException>(() => inspection.Prepare("attempt", [1]));
        Assert.Throws<UnauthorizedAccessException>(() => inspection.QuarantinePartial("attempt"));
        Assert.Empty(Directory.EnumerateDirectories(fixture.Root));
        fixture.ReadOnly = false;
        var publisher = new ArchivePublisher(admission, manifest);
        await publisher.PublishDirectAsync("fixture", [new() { ["id"] = 1L }], [], Ct);
        var block = Assert.Single(manifest.Blocks.Values);
        var reader = new ArchiveReader(fixture.Root, manifest, fixture);
        Dictionary<ArchiveBlock, IReadOnlyList<JsonObject>> cache = [];
        Assert.Equal(1, (long)reader.ReadEventFromBlock(block, 1, cache, Ct)["id"]!);
        File.WriteAllBytes(fixture.Marker, new byte[32]);
        Assert.Throws<IOException>(() => reader.ReadEventFromBlock(block, 1, cache, Ct));
        Assert.Throws<IOException>(() => new ArchiveReader(fixture.Root, manifest, fixture));
        await Assert.ThrowsAsync<IOException>(() => publisher.PublishDirectAsync("lost", [new() { ["id"] = 2L }], [], Ct));
        Assert.Single(manifest.Blocks);
        File.WriteAllBytes(fixture.Marker, Token);
        Assert.Single(reader.ReadBlockRows(block));
        fixture.ReadOnly = true;
        Assert.Single(new ArchiveReader(fixture.Root, manifest, fixture).ReadBlockRows(block));
        fixture.ReadOnly = false;
        await publisher.PublishDirectAsync("lost", [new() { ["id"] = 2L }], [], Ct);
        Assert.Equal(2, manifest.Blocks.Count);
        File.WriteAllBytes(block.ObjectLocation, new byte[checked((int)block.CompressedBytes)]);
        Assert.Throws<InvalidDataException>(() => reader.ReadBlockRows(block));
    }

    [Fact]
    public void Losing_the_marker_blocks_existing_and_fresh_readers_until_proof_returns()
    {
        using var fixture = new Fixture();
        File.WriteAllBytes(fixture.Marker, Token);
        var reader = new ArchiveObjectStore(fixture.Root, initialize: false, binding: fixture);
        reader.CheckBinding();
        File.Delete(fixture.Marker);
        Assert.ThrowsAny<IOException>(reader.CheckBinding);
        Assert.ThrowsAny<IOException>(() => new ArchiveObjectStore(fixture.Root, initialize: false, binding: fixture));
        Assert.Empty(Directory.EnumerateFileSystemEntries(fixture.Root));
        File.WriteAllBytes(fixture.Marker, Token);
        new ArchiveObjectStore(fixture.Root, initialize: false, binding: fixture).CheckBinding();
    }

    [Fact]
    public void Linux_statx_openat_and_renameat2_pin_the_original_storage_after_path_replacement()
    {
        using var fixture = new Fixture();
        string root = Directory.CreateDirectory(Path.Combine(fixture.Root, "archive")).FullName;
        string detached = Path.Combine(fixture.Root, "detached");
        var before = ArchiveDirectory.Inspect(root);
        if (!ArchiveLinuxIo.Supported)
        {
            Assert.Throws<PlatformNotSupportedException>(() => ArchiveLinuxIo.Pin(root, before));
            Assert.Empty(Directory.EnumerateFileSystemEntries(root));
            return;
        }
        Assert.NotEqual(0UL, before.Mount);
        using var directory = ArchiveLinuxIo.Pin(root, before);
        Assert.Equal(before, ArchiveDirectory.InspectLinux(directory, true));
        ArchiveLinuxIo.CreateDirectory(directory, "staging");
        ArchiveLinuxIo.CreateDirectory(directory, "published");
        using var from = ArchiveLinuxIo.Child(directory, "staging", ArchiveDirectory.Inspect(Path.Combine(root, "staging")));
        using var to = ArchiveLinuxIo.Child(directory, "published", ArchiveDirectory.Inspect(Path.Combine(root, "published")));

        // Bind synthetic mountinfo to these temporary descriptors. No real
        // mount changes, block devices, udev files or privileged calls.
        string device = FormattableString.Invariant($"{before.Device >> 32}:{(uint)before.Device}");
        string row = FormattableString.Invariant($"{before.Mount} 1 {device} /events /srv/sli-event-archive ro - xfs fixture rw");
        ArchiveVolume.Parse(ArchiveVolume.External, Evidence()).VerifyMount(before, before, [row], Udev);
        Directory.Move(root, detached);
        Directory.CreateDirectory(root);
        Assert.Throws<IOException>(() => ArchiveLinuxIo.Pin(root, before));
        using (var file = ArchiveLinuxIo.File(from, "part", create: true))
        {
            before.RequireSameVolume(ArchiveDirectory.InspectLinux(file.SafeFileHandle, false));
            file.Write(Token);
            file.Flush(true);
        }
        ArchiveLinuxIo.Sync(from);
        ArchiveLinuxIo.Move(from, "part", to, "block");
        ArchiveLinuxIo.Sync(to);
        ArchiveLinuxIo.Sync(from);
        using (var file = ArchiveLinuxIo.File(to, "block"))
            ArchiveVolume.Parse(ArchiveVolume.External, Evidence()).VerifyMarker(file);
        using (var file = ArchiveLinuxIo.File(from, "second", create: true)) file.WriteByte(7);
        Assert.Throws<IOException>(() => ArchiveLinuxIo.Move(from, "second", to, "block"));
        Assert.Equal(Token, File.ReadAllBytes(Path.Combine(detached, "published", "block")));
        Assert.True(File.Exists(Path.Combine(detached, "staging", "second")));
        Assert.Empty(Directory.EnumerateFileSystemEntries(root));
        Directory.Delete(root);
        Directory.Move(detached, root);
        using var restored = ArchiveLinuxIo.Pin(root, before);
        Assert.Equal(before, ArchiveDirectory.InspectLinux(restored, true));
    }

    [Fact]
    public void Linux_descriptor_checks_refuse_symlink_ancestors_files_and_parent_traversal()
    {
        using var fixture = new Fixture();
        File.WriteAllBytes(fixture.Marker, Token);
        var current = ArchiveDirectory.Inspect(fixture.Root);
        if (!ArchiveLinuxIo.Supported)
        {
            var volume = ArchiveVolume.Parse(ArchiveVolume.External, Evidence());
            Assert.Throws<IOException>(() => volume.Verify(ArchiveVolume.External, current));
            Assert.Equal(Token, File.ReadAllBytes(fixture.Marker));
            return;
        }
        using var root = ArchiveLinuxIo.Pin(fixture.Root, current);
        string actual = Directory.CreateDirectory(Path.Combine(fixture.Root, "actual")).FullName;
        var child = ArchiveDirectory.Inspect(actual);
        Directory.CreateSymbolicLink(Path.Combine(fixture.Root, "directory-link"), actual);
        File.CreateSymbolicLink(Path.Combine(fixture.Root, "file-link"), fixture.Marker);
        Assert.Throws<IOException>(() => ArchiveLinuxIo.Pin(Path.Combine(fixture.Root, "directory-link"), child));
        Assert.Throws<IOException>(() => ArchiveLinuxIo.Child(root, "directory-link", child));
        Assert.Throws<IOException>(() => ArchiveLinuxIo.File(root, "file-link"));
        Assert.Throws<IOException>(() => ArchiveLinuxIo.File(root, "../other", create: true));
        Assert.Throws<IOException>(() => ArchiveLinuxIo.File(root, ArchiveVolume.Marker, create: true));
        Assert.Equal(Token, File.ReadAllBytes(fixture.Marker));
    }

    [Fact]
    public async Task Marker_change_after_rename_keeps_staging_and_recovers_the_same_bytes()
    {
        using var fixture = new Fixture();
        File.WriteAllBytes(fixture.Marker, Token);
        var manifest = new ArchivePublisherTests.MemoryManifest();
        bool interrupt = true;
        var publisher = new ArchivePublisher(new ArchiveAdmission(fixture.Root, fixture), manifest, path =>
        {
            if (interrupt && Path.GetFileName(path) == "published") File.WriteAllBytes(fixture.Marker, new byte[32]);
        });
        Task Publish() => publisher.PublishDirectAsync("mid-sync", [new() { ["id"] = 1L }], [], Ct);
        await Assert.ThrowsAsync<IOException>(Publish);
        var staged = Assert.Single(manifest.Blocks.Values);
        Assert.Equal("staging", staged.State);
        Assert.Equal(0, manifest.PublishCalls);
        var original = File.ReadAllBytes(staged.ObjectLocation);
        interrupt = false;
        File.WriteAllBytes(fixture.Marker, Token);
        await Publish();
        Assert.Equal(1, manifest.PublishCalls);
        Assert.Equal(original, File.ReadAllBytes(staged.ObjectLocation));
    }
}
