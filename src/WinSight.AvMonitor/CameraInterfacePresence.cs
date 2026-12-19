using System.Runtime.InteropServices;

namespace WinSight.AvMonitor;

/// <summary>Whether a camera still exists, asked of Windows by the symbolic link its reports carry.</summary>
/// <remarks>
/// The link is a device interface. Measured on Windows 11 build 26300 with a Phone Link virtual camera: the
/// interface is gone as soon as the camera is, while the sensor monitor often sends no closing report.
/// Read-only, documented and available without elevation.
/// </remarks>
internal static class CameraInterfacePresence
{
    /// <summary>CR_NO_SUCH_DEVICE_INTERFACE (cfgmgr32.h).</summary>
    internal const int NoSuchDeviceInterface = 0x37;

    private const int Success = 0;

    // DEVPKEY_DeviceInterface_Enabled (devpkey.h), a DEVPROP_BOOLEAN: one byte, 0 for false.
    private static readonly DevicePropertyKey InterfaceEnabled = new()
    {
        Category = new Guid("026e516e-b814-414b-83cd-856d6fef4822"),
        Id = 3,
    };

    /// <summary>False only when Windows says the camera is gone or disabled; true when it cannot tell.</summary>
    internal static bool IsPresent(string symbolicLink)
    {
        uint size = 1;
        var result = CM_Get_Device_Interface_PropertyW(
            symbolicLink, in InterfaceEnabled, out _, out var enabled, ref size, flags: 0);
        return IsPresent(result, enabled != 0);
    }

    /// <summary>The decision, apart from the call. An unknown failure never hides a use in progress.</summary>
    internal static bool IsPresent(int result, bool enabled) => result switch
    {
        Success => enabled,
        NoSuchDeviceInterface => false,
        _ => true,
    };

    [StructLayout(LayoutKind.Sequential)]
    private struct DevicePropertyKey
    {
        public Guid Category;
        public uint Id;
    }

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int CM_Get_Device_Interface_PropertyW(
        string deviceInterface, in DevicePropertyKey key, out uint type, out byte value, ref uint size, uint flags);
}
