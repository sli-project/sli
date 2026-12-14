using Microsoft.Win32.SafeHandles;
using System.Runtime.InteropServices;

namespace Sli.Server.Storage.Archive;

// Native Linux amd64. Every operation on a bound archive is relative to an
// open directory. An unmount between checks must not redirect a create/rename.
internal static class ArchiveLinuxIo
{
    internal static bool Supported => OperatingSystem.IsLinux() && RuntimeInformation.ProcessArchitecture == Architecture.X64;
    const int NoFollow = 0x20000, Directory = 0x10000, CloseOnExec = 0x80000, NonBlock = 0x800,
        WriteNew = 1 | 0x40 | 0x80;
    const int DirectoryFlags = Directory | NoFollow | CloseOnExec;

    static SafeFileHandle Handle(int fd) => fd < 0
        ? throw new IOException("archive_file_unavailable")
        : new SafeFileHandle((nint)fd, ownsHandle: true);

    internal static SafeFileHandle Pin(string root, ArchiveDirectory identity)
    {
        if (!Supported) throw new PlatformNotSupportedException("archive_linux_handles_required");
        var current = Handle(Open("/", DirectoryFlags));
        try
        {
            foreach (string name in root.Split('/', StringSplitOptions.RemoveEmptyEntries))
            {
                RequireLeaf(name);
                var next = Handle(OpenAt(current, name, DirectoryFlags, 0));
                current.Dispose();
                current = next;
            }
            if (ArchiveDirectory.InspectLinux(current, true) != identity)
                throw new IOException("archive_medium_changed");
            return current;
        }
        catch { current.Dispose(); throw; }
    }

    internal static SafeFileHandle Child(SafeFileHandle root, string name, ArchiveDirectory identity)
    {
        RequireLeaf(name);
        var child = Handle(OpenAt(root, name, DirectoryFlags, 0));
        try
        {
            if (ArchiveDirectory.InspectLinux(child, true) != identity)
                throw new IOException("archive_directory_changed");
            return child;
        }
        catch { child.Dispose(); throw; }
    }

    static void RequireLeaf(string name)
    {
        if (name is "" or "." or ".." || name.Contains('/') || name.Contains('\0'))
            throw new IOException("archive_component_invalid");
    }

    internal static FileStream File(SafeFileHandle directory, string name, bool create = false)
    {
        RequireLeaf(name);
        var parent = ArchiveDirectory.InspectLinux(directory, true);
        var expected = create ? default : ArchiveDirectory.InspectLinux(directory, false, name);
        if (!create) parent.RequireSameVolume(expected);
        var file = Handle(OpenAt(directory, name, NoFollow | NonBlock | CloseOnExec | (create ? WriteNew : 0), 0x1a0)); // 0640
        try
        {
            var opened = ArchiveDirectory.InspectLinux(file, false);
            parent.RequireSameVolume(opened);
            if (!create && opened != expected) throw new IOException("archive_file_changed");
            return new FileStream(file, create ? FileAccess.Write : FileAccess.Read);
        }
        catch { file.Dispose(); throw; }
    }

    internal static void CreateDirectory(SafeFileHandle parent, string name)
    {
        RequireLeaf(name);
        if (MkdirAt(parent, name, 0x1f8) != 0 && Marshal.GetLastPInvokeError() != 17) // 0770, EEXIST
            throw new IOException("archive_directory_unavailable");
    }

    internal static void Move(SafeFileHandle from, string source, SafeFileHandle to, string destination)
    {
        RequireLeaf(source);
        RequireLeaf(destination);
        if (RenameAt(from, source, to, destination, 1) != 0) throw new IOException("archive_atomic_rename_failed");
    }

    internal static void Sync(SafeFileHandle directory)
    {
        if (Fsync(directory) != 0) throw new IOException("archive_directory_sync_failed");
    }

    [DllImport("libc", EntryPoint = "open")] static extern int Open(string path, int flags);
    [DllImport("libc", EntryPoint = "openat")] static extern int OpenAt(SafeFileHandle directory, string path, int flags, int mode);
    [DllImport("libc", EntryPoint = "mkdirat", SetLastError = true)] static extern int MkdirAt(SafeFileHandle directory, string path, int mode);
    [DllImport("libc", EntryPoint = "renameat2")] static extern int RenameAt(SafeFileHandle from, string source, SafeFileHandle to, string target, uint flags);
    [DllImport("libc", EntryPoint = "fsync")] static extern int Fsync(SafeFileHandle directory);
}
