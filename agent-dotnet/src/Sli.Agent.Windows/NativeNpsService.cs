using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace Sli.Agent.Windows;

[SupportedOSPlatform("windows")]
public static class NativeNpsService
{
    public static string ReadState() => NativeServiceState.Query("IAS");
}

[SupportedOSPlatform("windows")]
internal static class NativeServiceState
{
    internal static string Query(string name, bool distinguishPending = false)
    {
        using var manager = OpenSCManagerW(null, null, 1); // SC_MANAGER_CONNECT
        if (manager.IsInvalid) return "unknown";
        using var service = OpenServiceW(manager, name, 4); // SERVICE_QUERY_STATUS
        if (service.IsInvalid) return Marshal.GetLastWin32Error() == 1060 ? "missing" : "unknown";
        if (!QueryServiceStatus(service, out var status)) return "unknown";
        return status.CurrentState == 4 ? "running" : status.CurrentState == 1 || !distinguishPending ? "stopped" : "unknown";
    }

    private sealed class ServiceHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public ServiceHandle() : base(true) { }
        protected override bool ReleaseHandle() => CloseServiceHandle(handle);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint ServiceType, CurrentState, ControlsAccepted, Win32ExitCode, ServiceSpecificExitCode, CheckPoint, WaitHint;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern ServiceHandle OpenSCManagerW(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern ServiceHandle OpenServiceW(ServiceHandle manager, string name, uint access);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatus(ServiceHandle service, out ServiceStatus status);
    [DllImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr handle);
}
