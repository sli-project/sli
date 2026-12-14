using Microsoft.Win32.SafeHandles;
using Sli.Server.Storage.Lifecycle;
using System.Runtime.InteropServices;

namespace Sli.Server.Storage.Archive;

// Process-local change detector, not a durable volume authorization. The mount
// ID and inode must never be persisted or compared across restarts.
internal readonly record struct ArchiveDirectory(ulong Device, ulong Inode, ulong Mount)
{
    internal static ArchiveDirectory Inspect(string path)
    {
        if (!Directory.Exists(path)) throw new DirectoryNotFoundException("archive_directory_unavailable");
        if (OperatingSystem.IsLinux())
        {
            // AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT. Use the actual mount as
            // well as the device, because a bind mount may share that device.
            const uint typeAndInode = 0x101, mount = 0x1000;
            if (Stat(-100, path, 0x900, typeAndInode | mount, out var s) != 0 ||
                (s.Mask & typeAndInode) != typeAndInode || (s.Mode & 0xf000) != 0x4000)
                throw new IOException("archive_directory_unavailable");
            return new(((ulong)s.Major << 32) | s.Minor, s.Inode, (s.Mask & mount) == 0 ? 0 : s.Mount);
        }
        if (OperatingSystem.IsWindows())
        {
            // Read attributes only. Reparse ancestors are rejected separately.
            using var handle = OpenDirectory(path, 0x80, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
            if (handle.IsInvalid || (File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint))
                != FileAttributes.Directory) throw new IOException("archive_directory_unavailable");
            var info = StorageLifecycleBoundedIo.FileIdentity(handle);
            return new(info.Device, info.Inode, 0);
        }
        throw new PlatformNotSupportedException("archive_directory_metadata_unsupported");
    }

    internal static void RequireRegularFile(string path)
    {
        if (!OperatingSystem.IsLinux()) return;
        // A replaced special file must not turn a readiness check into a
        // blocking stream read. The archive itself consists of regular files.
        if (Stat(-100, path, 0x900, 1, out var s) != 0)
        {
            if (Marshal.GetLastPInvokeError() == 2) throw new FileNotFoundException("archive_file_unavailable");
            throw new IOException("archive_file_unavailable");
        }
        if ((s.Mask & 1) == 0 || (s.Mode & 0xf000) != 0x8000)
            throw new IOException("archive_file_type_invalid");
    }

    internal void RequireSameVolume(ArchiveDirectory other)
    {
        if (Device != other.Device || Mount != other.Mount) throw new IOException("archive_medium_changed");
    }

    // A pathname check cannot attest an already opened object or distinguish
    // a nested file bind mount which happens to have the same st_dev.
    internal static ArchiveDirectory InspectLinux(SafeFileHandle handle, bool directory, string name = "")
    {
        const uint typeInodeAndMount = 0x1101, links = 4;
        // AT_EMPTY_PATH for a pinned descriptor, otherwise inspect the leaf
        // relative to its parent without following a symlink or automount.
        if (StatHandle(handle, name, name.Length == 0 ? 0x1000 : 0x900, typeInodeAndMount | links, out var s) != 0 ||
            (s.Mask & typeInodeAndMount) != typeInodeAndMount || s.Mount == 0 ||
            (s.Mode & 0xf000) != (directory ? 0x4000 : 0x8000) ||
            !directory && ((s.Mask & links) == 0 || s.Links != 1))
            throw new IOException("archive_handle_invalid");
        return new(((ulong)s.Major << 32) | s.Minor, s.Inode, s.Mount);
    }

    [StructLayout(LayoutKind.Explicit, Size = 256)]
    private struct Statx
    {
        [FieldOffset(0)] public uint Mask;
        [FieldOffset(16)] public uint Links;
        [FieldOffset(28)] public ushort Mode;
        [FieldOffset(32)] public ulong Inode;
        [FieldOffset(136)] public uint Major;
        [FieldOffset(140)] public uint Minor;
        [FieldOffset(144)] public ulong Mount;
    }
    [DllImport("libc", EntryPoint = "statx", SetLastError = true)]
    private static extern int Stat(int descriptor, string path, int flags, uint mask, out Statx info);
    [DllImport("libc", EntryPoint = "statx", SetLastError = true)]
    private static extern int StatHandle(SafeFileHandle descriptor, string path, int flags, uint mask, out Statx info);
    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle OpenDirectory(string path, uint access, uint share, IntPtr security, uint creation,
        uint flags, IntPtr template);
}
