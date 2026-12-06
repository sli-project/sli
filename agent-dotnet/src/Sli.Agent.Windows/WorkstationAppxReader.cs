using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Sli.Agent.Windows;

internal sealed record AppxReadFailure(string Step, string ExceptionType, int HResult)
{
    internal static AppxReadFailure From(string step, Exception error) => new(step, error.GetType().Name, error.HResult);
}

internal sealed record AppxReadResult(IReadOnlyList<AppxSoftware> Packages, int Skipped, AppxReadFailure? Failure);

// Minimal in-process WinRT binding. .NET's portable target does not project
// these types. Slots and interface IDs follow the public Windows SDK headers.
internal static class WorkstationAppxReader
{
    private const uint RoInitMultithreaded = 1;
    private const int ChangedMode = unchecked((int)0x80010106); // RPC_E_CHANGED_MODE
    private const int FirstMethod = 6; // IUnknown and IInspectable occupy slots 0–5.
    private const int SystemSignature = 4; // PackageSignatureKind.System
    private static readonly Guid PackageManagerId = new("9a7d4b65-5e8f-4fc7-a2e5-7f6925cb8b53");
    private static readonly Guid Package2Id = new("a6612fb6-7688-4ace-95fb-359538e7aa01");
    private static readonly Guid Package4Id = new("65aed1ae-b95b-450c-882b-6255187f397e");
    private static readonly Guid StorageItemId = new("4207a996-ca2f-42f7-bde8-8b10457a7f30");

    [SupportedOSPlatform("windows")]
    internal static AppxReadResult FindPackagesForUser(string sid, CancellationToken ct)
    {
        try
        {
            return ReadInMta(() => ReadPackages(Activate, manager => Find(manager, sid), Iterate, ReadPackage, ct));
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            return new([], 0, AppxReadFailure.From("activate", error));
        }
    }

    [SupportedOSPlatform("windows")]
    internal static T ReadInMta<T>(Func<T> read, Func<int>? initialize = null, Action? uninitialize = null)
    {
        initialize ??= () => RoInitialize(RoInitMultithreaded);
        uninitialize ??= RoUninitialize;
        var result = initialize();
        if (result != ChangedMode) return ReadInitialized(result);

        // Keep all WinRT interfaces on the thread that initializes the apartment.
        var completion = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
        var worker = new Thread(() =>
        {
            try { completion.SetResult(ReadInitialized(initialize())); }
            catch (Exception error) { completion.SetException(error); }
        }) { IsBackground = true };
        worker.SetApartmentState(ApartmentState.MTA);
        worker.Start();
        return completion.Task.GetAwaiter().GetResult();

        T ReadInitialized(int status)
        {
            Check(status);
            try { return read(); }
            finally { uninitialize(); } // Both S_OK and S_FALSE require RoUninitialize.
        }
    }

    internal static AppxReadResult ReadPackages<TManager, TCollection, TPackage>(Func<TManager> activate,
        Func<TManager, TCollection> find, Func<TCollection, IEnumerable<TPackage>> iterate,
        Func<TPackage, AppxSoftware?> readPackage, CancellationToken ct)
        where TManager : IDisposable where TCollection : IDisposable
    {
        var step = "activate";
        var skipped = 0;
        AppxReadFailure? firstPackageFailure = null;
        var packages = new List<AppxSoftware>();
        try
        {
            ct.ThrowIfCancellationRequested();
            using var manager = activate();
            step = "find";
            using var collection = find(manager);
            step = "iterate";
            foreach (var package in iterate(collection))
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    if (readPackage(package) is { } product) packages.Add(product);
                }
                catch (Exception error) when (error is not OperationCanceledException)
                {
                    skipped++;
                    firstPackageFailure ??= AppxReadFailure.From("package", error);
                }
            }
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            return new([], skipped, AppxReadFailure.From(step, error));
        }
        return new(packages, skipped, firstPackageFailure);
    }

    private static Reference Activate()
    {
        using var name = new HString("Windows.Management.Deployment.PackageManager");
        Check(RoActivateInstance(name.Handle, out var instance));
        using var activation = new Reference(instance);
        return activation.Query(PackageManagerId);
    }

    private static Reference Find(Reference manager, string sid)
    {
        using var user = new HString(sid);
        // IPackageManager::FindPackagesByUserSecurityId projects as FindPackagesForUser(sid).
        Check(manager.Method<FindForUser>(FirstMethod + 6)(manager.Handle, user.Handle, out var collection));
        return new Reference(collection);
    }

    private static IEnumerable<Reference> Iterate(Reference packages)
    {
        using var iterator = packages.ReferenceAt(FirstMethod); // IIterable<Package>::First
        var hasCurrent = iterator.BooleanAt(FirstMethod + 1); // IIterator<Package>::HasCurrent
        while (hasCurrent)
        {
            using (var package = iterator.ReferenceAt(FirstMethod)) // IIterator<Package>::Current
                yield return package;
            hasCurrent = iterator.BooleanAt(FirstMethod + 2); // MoveNext
        }
    }

    private static AppxSoftware? ReadPackage(Reference package)
    {
        if (Optional(() => package.BooleanAt(FirstMethod + 2))) return null; // IPackage::IsFramework
        using var metadata = Optional(() => package.Query(Package2Id));
        if (Optional(() => metadata?.BooleanAt(FirstMethod + 4)) == true) return null; // IPackage2::IsResourcePackage

        Reference? id = null;
        try
        {
            return ReadPackage(ReadIdentity, () => id!.StringAt(FirstMethod),
                () => metadata?.StringAt(FirstMethod), () => metadata?.StringAt(FirstMethod + 1),
                ReadLocation, IsSystemSigned, () => metadata?.BooleanAt(FirstMethod + 5) == true);
        }
        finally { id?.Dispose(); }

        (string Family, Version Version) ReadIdentity()
        {
            id = package.ReferenceAt(FirstMethod); // IPackage::Id
            Check(id.Method<GetVersion>(FirstMethod + 1)(id.Handle, out var version));
            return (id.StringAt(FirstMethod + 7), new Version(version.Major, version.Minor, version.Build, version.Revision));
        }

        string ReadLocation()
        {
            using var folder = package.ReferenceAt(FirstMethod + 1); // IPackage::InstalledLocation
            using var item = folder.Query(StorageItemId);
            return item.StringAt(FirstMethod + 6); // IStorageItem::Path
        }

        bool IsSystemSigned()
        {
            using var signature = package.Query(Package4Id);
            Check(signature.Method<GetInteger>(FirstMethod)(signature.Handle, out var kind));
            return kind == SystemSignature;
        }
    }

    internal static AppxSoftware? ReadPackage(Func<(string Family, Version Version)> identity, Func<string> name,
        Func<string?> displayName, Func<string?> publisher, Func<string?> location, Func<bool> systemSigned, Func<bool> bundle)
    {
        if (Optional(systemSigned)) return null;
        var (family, version) = identity();
        if (string.IsNullOrWhiteSpace(family)) throw new COMException("Package family name is empty.");
        var packageName = Optional(name);
        return new(family, string.IsNullOrWhiteSpace(packageName) ? family : packageName,
            Optional(displayName), version, Optional(publisher), Optional(location),
            Bundle: Optional(bundle));
    }

    private static T? Optional<T>(Func<T> read)
    {
        try { return read(); }
        catch (Exception error) when (error is not OperationCanceledException) { return default; }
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
