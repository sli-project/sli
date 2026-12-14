using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
using Sli.Server.Storage.Lifecycle;

namespace Sli.Server.Storage.Archive;

// Same-volume create-new/flush/immutable rename protocol. Directory fsync mirrors RadiusEvidenceStore.
internal sealed class ArchiveObjectStore
{
    readonly string root;
    readonly Action<string> syncDirectory;
    readonly IArchiveVolume? binding;
    readonly bool writable;
    private ArchiveDirectory? opened;
    readonly Dictionary<string,ArchiveDirectory> writerDirectories = new(
        OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
    internal static bool SupportsRoot(string root) => Path.IsPathFullyQualified(root);
    internal ArchiveObjectStore(string root, Action<string>? syncDirectory = null, bool initialize = true, IArchiveVolume? binding = null)
    {
        this.binding = binding;
        writable = initialize && binding?.ReadOnly != true;
        this.syncDirectory = binding is null ? syncDirectory ?? Sync : path =>
        {
            if (OperatingSystem.IsLinux())
            {
                using var pinned = PinDirectory(path);
                ArchiveLinuxIo.Sync(pinned);
            }
            syncDirectory?.Invoke(path);
            CheckRoot();
        };
        if (!SupportsRoot(root)) throw new InvalidDataException("archive_root_absolute_required");
        this.root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        CheckAncestors(this.root);
        if (binding is not null)
        {
            if (initialize && binding.ReadOnly) throw new UnauthorizedAccessException("archive_read_only");
            CheckRoot(); // Even an empty archive must prove its volume. Never recreate its root.
        }
        else if (initialize && !Directory.Exists(this.root))
        {
            // An explicit first publication can create its leaf on the
            // existing local filesystem. Do not reconstruct a missing parent.
            string parent = Path.GetDirectoryName(this.root) ?? throw new IOException("archive_parent_missing");
            var volume = ArchiveDirectory.Inspect(parent);
            Directory.CreateDirectory(this.root);
            volume.RequireSameVolume(ArchiveDirectory.Inspect(this.root));
            if (ArchiveDirectory.Inspect(parent) != volume) throw new IOException("archive_medium_changed");
        }
        if (binding is null && (initialize || Directory.Exists(this.root))) opened = ArchiveDirectory.Inspect(this.root);
        if (!initialize) return;
        foreach (var name in new[] { "staging", "published", "quarantine" })
        {
            CheckRoot();
            string path = Path.Combine(this.root, name);
            CheckAncestors(path);
            if (binding is not null && OperatingSystem.IsLinux())
            {
                using var pinned = PinDirectory(this.root);
                ArchiveLinuxIo.CreateDirectory(pinned, name);
            }
            else Directory.CreateDirectory(path);
            var current = ArchiveDirectory.Inspect(path);
            CheckRoot().RequireSameVolume(current);
            writerDirectories.Add(path, current);
            this.syncDirectory(this.root);
        }
        CheckRoot();
    }
    private ArchiveDirectory CheckRoot()
    {
        var current = ArchiveDirectory.Inspect(root);
        // A reader may be constructed before its first block exists.
        lock (writerDirectories)
        {
            if ((opened ??= current) != current) throw new IOException("archive_medium_changed");
        }
        binding?.Verify(root, current);
        return current;
    }

    internal void CheckBinding()
    {
        if (binding is not null) CheckRoot();
    }

    void RequireWriter()
    {
        if (!writable || binding?.ReadOnly == true) throw new UnauthorizedAccessException("archive_read_only");
    }

    SafeFileHandle PinDirectory(string directory)
    {
        var identity = CheckRoot();
        if (directory == root) return ArchiveLinuxIo.Pin(root, identity);
        if (Path.GetDirectoryName(directory) != root || Path.GetFileName(directory) is not ("staging" or "published" or "quarantine"))
            throw new IOException("archive_directory_invalid");
        using var parent = ArchiveLinuxIo.Pin(root, identity);
        var child = ArchiveDirectory.Inspect(directory);
        identity.RequireSameVolume(child);
        if (writerDirectories.TryGetValue(directory, out var pinned) && pinned != child)
            throw new IOException("archive_directory_changed");
        return ArchiveLinuxIo.Child(parent, Path.GetFileName(directory), child);
    }

    FileStream OpenFile(string path, bool create = false)
    {
        if (binding is not null && OperatingSystem.IsLinux())
        {
            using var parent = PinDirectory(Path.GetDirectoryName(path)!);
            return ArchiveLinuxIo.File(parent, Path.GetFileName(path), create);
        }
        if (create) return new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        ArchiveDirectory.RequireRegularFile(path);
        return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
    }

    internal string Final(string name) => ObjectPath("published", name);
    internal string Partial(string name) => ObjectPath("staging", name + ".partial");
    string ObjectPath(string directory, string name)
    {
        if (string.IsNullOrWhiteSpace(name) || Path.GetFileName(name) != name || name.IndexOfAny(['/', '\\', ':']) >= 0 || name is "." or "..")
            throw new InvalidDataException("archive_object_name_invalid");
        string path = Path.Combine(root, directory, name); RequirePath(path); return path;
    }
    internal void RequirePath(string path)
    {
        if (!Path.IsPathFullyQualified(path)) throw new InvalidDataException("archive_object_outside_root");
        var absolute = Path.GetFullPath(path);
        string relative = Path.GetRelativePath(root, absolute);
        if (relative == ".." || relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal) || Path.IsPathFullyQualified(relative))
            throw new InvalidDataException("archive_object_outside_root");
        CheckAncestors(absolute);
        RequireDirectory(relative == "." ? root : Path.GetDirectoryName(absolute)!);
    }

    private void RequireDirectory(string directory)
    {
        var current = ArchiveDirectory.Inspect(directory);
        CheckRoot().RequireSameVolume(current);
        if (writerDirectories.TryGetValue(directory, out var pinned) && pinned != current)
            throw new IOException("archive_directory_changed");
    }
    static void CheckAncestors(string path)
    {
        for (string? current = path; current is not null; current = Path.GetDirectoryName(current))
        {
            // GetAttributes observes dangling symlinks too; File.Exists would silently miss them.
            try { if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0) throw new IOException("archive_reparse_path_refused"); }
            catch (FileNotFoundException) { }
            catch (DirectoryNotFoundException) { }
        }
    }
    internal bool VerifySample(string path, long size, string sha256)
    {
        if (size <= 256 * 1024)
        {
            if (!string.Equals(ArchiveCodec.Hash(ReadBounded(path, size)), sha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("archive_compressed_hash_mismatch");
            return true;
        }
        RequirePath(path);
        using var file = OpenFile(path);
        if (size > ArchiveCodec.MaxCompressedBytes || file.Length != size
            || Lifecycle.StorageLifecycleBoundedIo.FileIdentity(file.SafeFileHandle).Device != CheckRoot().Device)
            throw new IOException("archive_sample_unavailable");
        RequirePath(path);
        return false;
    }

    internal byte[] ReadBounded(string path, long size)
    {
        if (size is < 1 or > ArchiveCodec.MaxCompressedBytes) throw new InvalidDataException("archive_compressed_out_of_bounds");
        RequirePath(path);
        using var input = OpenFile(path);
        var before = StorageLifecycleBoundedIo.FileIdentity(input.SafeFileHandle);
        if (before.Device != CheckRoot().Device)
            throw new IOException("archive_medium_changed");
        if (input.Length != size) throw new InvalidDataException("archive_compressed_size_mismatch");
        byte[] bytes = new byte[checked((int)size)]; input.ReadExactly(bytes);
        int trailing = input.ReadByte();
        RequirePath(path);
        if (before != StorageLifecycleBoundedIo.FileIdentity(input.SafeFileHandle))
            throw new IOException("archive_file_changed");
        if (trailing != -1) throw new InvalidDataException("archive_compressed_size_mismatch");
        return bytes;
    }
    internal void Verify(string path, byte[] expected)
    {
        var bytes = ReadBounded(path, expected.Length);
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(bytes), SHA256.HashData(expected))) throw new InvalidDataException("archive_object_hash_mismatch");
    }
    internal void QuarantinePartial(string name)
    {
        RequireWriter();
        string partial = Partial(name), quarantine = ObjectPath("quarantine", name + ".hash-mismatch");
        AtomicMove(partial, quarantine);
        syncDirectory(Path.GetDirectoryName(quarantine)!); syncDirectory(Path.GetDirectoryName(partial)!);
    }
    internal void SyncPublicationDirectories(string final)
    {
        RequireWriter();
        RequirePath(final);
        string staging = Path.Combine(root,"staging"); CheckAncestors(staging); RequireDirectory(staging);
        // A visible final object may be the result of a rename whose directory fsync failed.
        // Recovery must complete BOTH syncs before the database can expose it as published.
        syncDirectory(Path.GetDirectoryName(final)!); syncDirectory(staging);
    }
    internal string Prepare(string name, byte[] compressed)
    {
        RequireWriter();
        var final = Final(name);
        if (File.Exists(final)) { Verify(final, compressed); return final; }
        string partial = ObjectPath("staging", name + ".partial");
        if (File.Exists(partial))
        {
            try { Verify(partial, compressed); }
            catch (InvalidDataException)
            {
                QuarantinePartial(name);
                throw;
            }
        }
        else
        {
            using (var file = OpenFile(partial, create: true))
            {
                RequirePath(partial);
                if (Lifecycle.StorageLifecycleBoundedIo.FileIdentity(file.SafeFileHandle).Device != CheckRoot().Device)
                    throw new IOException("archive_medium_changed");
                file.Write(compressed);
                file.Flush(true);
            }
            syncDirectory(Path.GetDirectoryName(partial)!);
            Verify(partial, compressed);
        }
        return partial;
    }
    internal void Publish(string prepared, string final, byte[] compressed)
    {
        RequireWriter();
        Verify(prepared, compressed); RequirePath(final);
        if (prepared == final) { SyncPublicationDirectories(final); return; }
        try { AtomicMove(prepared, final); }
        catch (IOException) when (File.Exists(final))
        {
            Verify(final, compressed);
            // Never unlink a pathname after an intervening mount or file change.
            if (binding is null) File.Delete(prepared);
        }
        SyncPublicationDirectories(final);
        Verify(final, compressed);
    }
    [DllImport("libc", EntryPoint = "open", SetLastError = true)] static extern int Open(string path, int flags);
    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)] static extern int Fsync(int fd);
    [DllImport("libc", EntryPoint = "close", SetLastError = true)] static extern int Close(int fd);
    [DllImport("libc", EntryPoint = "renameat2", SetLastError = true)] static extern int RenameNoReplace(int oldDirectory, string oldPath, int newDirectory, string newPath, uint flags);
    void AtomicMove(string source, string destination)
    {
        if (OperatingSystem.IsWindows()) { File.Move(source,destination,false); return; }
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException("archive_atomic_rename_unsupported");
        if (binding is not null)
        {
            using var from = PinDirectory(Path.GetDirectoryName(source)!);
            using var to = PinDirectory(Path.GetDirectoryName(destination)!);
            ArchiveLinuxIo.Move(from, Path.GetFileName(source), to, Path.GetFileName(destination));
            return;
        }
        // Do not permit File.Move's cross-device copy/delete fallback. EXDEV and unsupported
        // kernel/filesystem primitives fail closed, leaving the durable staging object intact.
        if (RenameNoReplace(-100,source,-100,destination,1) != 0)
            throw new IOException("archive_atomic_rename_failed errno=" + Marshal.GetLastPInvokeError());
    }
    static void Sync(string path)
    {
        if (OperatingSystem.IsWindows()) return;
        int fd = Open(path, 0);
        if (fd < 0) throw new IOException("archive_directory_sync_failed");
        try { if (Fsync(fd) != 0) throw new IOException("archive_directory_sync_failed"); } finally { _ = Close(fd); }
    }
}
