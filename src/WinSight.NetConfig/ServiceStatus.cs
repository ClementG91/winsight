using System.Runtime.InteropServices;

namespace WinSight.NetConfig;

/// <summary>Whether a service runs now, as the service manager says.</summary>
public enum ServiceRunState
{
    /// <summary>The service manager knows no service of that name.</summary>
    NotInstalled,

    /// <summary>Stopped.</summary>
    Stopped,

    /// <summary>Running, starting, stopping or paused: its process is there.</summary>
    Running,

    /// <summary>The service manager refused to say.</summary>
    Unknown,
}

/// <summary>
/// Asks the service manager whether a service runs now. Read only: the manager is opened with connect
/// access alone and the service with query-status access alone, as <c>sc.exe query</c> does, which any
/// signed-in account may do for the services Windows ships. Nothing is started, stopped or changed.
/// </summary>
/// <remarks>
/// A running service does not prove that anyone can connect to it: the firewall and the service's own
/// settings decide that. It only proves that it is not "off".
/// </remarks>
public static class ServiceStatus
{
    private const uint ScManagerConnect = 0x0001;
    private const uint ServiceQueryStatus = 0x0004;
    private const int ScStatusProcessInfo = 0;
    private const int ErrorServiceDoesNotExist = 1060;
    private const uint ServiceStopped = 1;

    public static ServiceRunState Read(string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        var manager = OpenSCManagerW(null, null, ScManagerConnect);
        if (manager == IntPtr.Zero)
        {
            return ServiceRunState.Unknown;
        }
        try
        {
            var service = OpenServiceW(manager, name, ServiceQueryStatus);
            if (service == IntPtr.Zero)
            {
                return Marshal.GetLastPInvokeError() == ErrorServiceDoesNotExist
                    ? ServiceRunState.NotInstalled
                    : ServiceRunState.Unknown;
            }
            try
            {
                if (!QueryServiceStatusEx(
                    service, ScStatusProcessInfo, out var status, Marshal.SizeOf<ServiceStatusProcess>(), out _))
                {
                    return ServiceRunState.Unknown;
                }
                return status.CurrentState == ServiceStopped ? ServiceRunState.Stopped : ServiceRunState.Running;
            }
            finally
            {
                _ = CloseServiceHandle(service);
            }
        }
        finally
        {
            _ = CloseServiceHandle(manager);
        }
    }

    /// <summary>SERVICE_STATUS_PROCESS.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
        public uint ProcessId;
        public uint ServiceFlags;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr OpenSCManagerW(string? machineName, string? databaseName, uint desiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr OpenServiceW(IntPtr manager, string serviceName, uint desiredAccess);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(
        IntPtr service, int infoLevel, out ServiceStatusProcess buffer, int bufferSize, out int bytesNeeded);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr handle);
}
