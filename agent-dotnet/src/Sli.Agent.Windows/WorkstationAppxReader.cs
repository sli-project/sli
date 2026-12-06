using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Sli.Agent.Windows;

// Minimal in-process WinRT binding. .NET's portable target does not project
// these types. Slots and interface IDs follow the public Windows SDK headers.
[SupportedOSPlatform("windows")]
internal static class WorkstationAppxReader
{
    private const int FirstMethod = 6; // IUnknown and IInspectable occupy slots 0–5.
    private const int SystemSignature = 4; // PackageSignatureKind.System
    private static readonly Guid PackageManagerId = new("9a7d4b65-5e8f-4fc7-a2e5-7f6925cb8b53");
    private static readonly Guid Package2Id = new("a6612fb6-7688-4ace-95fb-359538e7aa01");
    private static readonly Guid Package4Id = new("65aed1ae-b95b-450c-882b-6255187f397e");
    private static readonly Guid StorageItemId = new("4207a996-ca2f-42f7-bde8-8b10457a7f30");

    internal static IReadOnlyList<AppxSoftware> FindPackagesForUser(string sid, CancellationToken ct)
    {
        Check(RoInitialize(1)); // RO_INIT_MULTITHREADED. The reader runs on a worker thread.
        try
        {
            using var name = new HString("Windows.Management.Deployment.PackageManager");
            Check(RoActivateInstance(name.Handle, out var instance));
            using var activation = new Reference(instance);
            using var manager = activation.Query(PackageManagerId);
            using var user = new HString(sid);
            // IPackageManager::FindPackagesByUserSecurityId projects as FindPackagesForUser(sid).
            Check(manager.Method<FindForUser>(FirstMethod + 6)(manager.Handle, user.Handle, out var collection));
            using var packages = new Reference(collection);
            using var iterator = packages.ReferenceAt(FirstMethod); // IIterable<Package>::First
            var result = new List<AppxSoftware>();
            var hasCurrent = iterator.BooleanAt(FirstMethod + 1);
            while (hasCurrent)
            {
                ct.ThrowIfCancellationRequested();
                using var package = iterator.ReferenceAt(FirstMethod); // IIterator<Package>::Current
                if (ReadPackage(package) is { } product) result.Add(product);
                hasCurrent = iterator.BooleanAt(FirstMethod + 2); // MoveNext
            }
            return result;
        }
        finally { RoUninitialize(); }
    }

    private static AppxSoftware? ReadPackage(Reference package)
    {
        if (package.BooleanAt(FirstMethod + 2)) return null; // IPackage::IsFramework
        using var metadata = package.Query(Package2Id);
        if (metadata.BooleanAt(FirstMethod + 4)) return null; // IPackage2::IsResourcePackage
        using var signature = package.Query(Package4Id);
        Check(signature.Method<GetInteger>(FirstMethod)(signature.Handle, out var kind));
        if (kind == SystemSignature) return null;

        using var id = package.ReferenceAt(FirstMethod); // IPackage::Id
        Check(id.Method<GetVersion>(FirstMethod + 1)(id.Handle, out var version));
        using var folder = package.ReferenceAt(FirstMethod + 1); // IPackage::InstalledLocation
        using var item = folder.Query(StorageItemId);
        return new AppxSoftware(id.StringAt(FirstMethod + 7), id.StringAt(FirstMethod),
            metadata.StringAt(FirstMethod), new Version(version.Major, version.Minor, version.Build, version.Revision),
            metadata.StringAt(FirstMethod + 1), item.StringAt(FirstMethod + 6), // IStorageItem::Path
            Bundle: metadata.BooleanAt(FirstMethod + 5));
    }

    private static void Check(int result)
    {
        if (result < 0) Marshal.ThrowExceptionForHR(result, new IntPtr(-1));
    }

    private sealed class Reference(IntPtr handle) : IDisposable
    {
        internal IntPtr Handle { get; } = handle != IntPtr.Zero ? handle : throw new COMException();

        internal T Method<T>(int slot) where T : Delegate =>
            Marshal.GetDelegateForFunctionPointer<T>(Marshal.ReadIntPtr(Marshal.ReadIntPtr(Handle), slot * IntPtr.Size));

        internal Reference Query(Guid iid)
        {
            Check(Marshal.QueryInterface(Handle, in iid, out var result));
            return new Reference(result);
        }

        internal Reference ReferenceAt(int slot) => new(GetPointerAt(slot));

        internal string StringAt(int slot)
        {
            var handle = GetPointerAt(slot);
            if (handle == IntPtr.Zero) return "";
            try
            {
                var buffer = WindowsGetStringRawBuffer(handle, out var length);
                return Marshal.PtrToStringUni(buffer, checked((int)length)) ?? "";
            }
            finally { WindowsDeleteString(handle); }
        }

        private IntPtr GetPointerAt(int slot)
        {
            Check(Method<GetPointer>(slot)(Handle, out var value));
            return value;
        }

        internal bool BooleanAt(int slot)
        {
            Check(Method<GetBoolean>(slot)(Handle, out var value));
            return value != 0;
        }

        public void Dispose() => Marshal.Release(Handle);
    }

    private sealed class HString : IDisposable
    {
        internal HString(string text)
        {
            Check(WindowsCreateString(text, (uint)text.Length, out var handle));
            Handle = handle;
        }

        internal IntPtr Handle { get; }

        public void Dispose() => WindowsDeleteString(Handle);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PackageVersion
    {
        public ushort Major, Minor, Build, Revision;
    }

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int FindForUser(IntPtr self, IntPtr sid, out IntPtr packages);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int GetPointer(IntPtr self, out IntPtr value);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int GetBoolean(IntPtr self, out byte value);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int GetInteger(IntPtr self, out int value);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int GetVersion(IntPtr self, out PackageVersion value);

    [DllImport("combase.dll", ExactSpelling = true)]
    private static extern int RoInitialize(uint mode);
    [DllImport("combase.dll", ExactSpelling = true)]
    private static extern void RoUninitialize();
    [DllImport("combase.dll", ExactSpelling = true)]
    private static extern int RoActivateInstance(IntPtr type, out IntPtr instance);
    [DllImport("combase.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int WindowsCreateString(string source, uint length, out IntPtr handle);
    [DllImport("combase.dll", ExactSpelling = true)]
    private static extern int WindowsDeleteString(IntPtr handle);
    [DllImport("combase.dll", ExactSpelling = true)]
    private static extern IntPtr WindowsGetStringRawBuffer(IntPtr handle, out uint length);
}
