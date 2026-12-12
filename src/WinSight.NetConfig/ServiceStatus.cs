using System.Runtime.InteropServices;

namespace WinSight.NetConfig;

/// <summary>Whether a service runs now, as the service manager says.</summary>
public enum ServiceRunState
{
    /// <summary>The service manager knows no service of that name.</summary>
    NotInstalled,

    /// <summary>Stopped.</summary>
    Stopped,

    /// <summary>Running.</summary>
    Running,

    /// <summary>Starting, stopping, or on its way in or out of a pause: not proof that it answers.</summary>
    Changing,

    /// <summary>Paused: its process is there, and it may accept nobody.</summary>
    Paused,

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
/// settings decide that.
/// </remarks>
public static class ServiceStatus
{
    private const uint ScManagerConnect = 0x0001;
    private const uint ServiceQueryStatus = 0x0004;
    private const int ScStatusProcessInfo = 0;
    private const int ErrorServiceDoesNotExist = 1060;
    private const uint ServiceStopped = 1;
    private const uint ServiceRunning = 4;
    private const uint ServicePaused = 7;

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
                return FromNative(status.CurrentState);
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

    /// <summary>
    /// The state of SERVICE_STATUS_PROCESS: 2, 3, 5 and 6 are on the way to another one, and a number
    /// Windows does not document is not a state.
    /// </summary>
    internal static ServiceRunState FromNative(uint state) => state switch
    {
        ServiceStopped => ServiceRunState.Stopped,
        ServiceRunning => ServiceRunState.Running,
        ServicePaused => ServiceRunState.Paused,
        2 or 3 or 5 or 6 => ServiceRunState.Changing,
        _ => ServiceRunState.Unknown,
    };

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
