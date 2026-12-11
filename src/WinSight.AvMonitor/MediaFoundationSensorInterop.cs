using System.Runtime.InteropServices;

namespace WinSight.AvMonitor;

/// <summary>
/// The Media Foundation sensor-activity declarations the camera source needs (mfidl.h, Windows 10 1703+,
/// desktop apps). Read-only: the monitor reports which processes use a camera, it controls nothing.
/// </summary>
internal static class MediaFoundationSensorInterop
{
    internal const int MfVersion = 0x00020070;
    internal const int MfStartupLite = 0x1;
    internal const int SOk = 0;

    [DllImport("mfplat.dll", ExactSpelling = true)]
    internal static extern int MFStartup(int version, int flags);

    [DllImport("mfplat.dll", ExactSpelling = true)]
    internal static extern int MFShutdown();

    [DllImport("mfsensorgroup.dll", ExactSpelling = true)]
    internal static extern int MFCreateSensorActivityMonitor(
        IMFSensorActivitiesReportCallback callback, out IMFSensorActivityMonitor monitor);

    [ComImport, Guid("DE5072EE-DBE3-46DC-8A87-B6F631194751"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IMFSensorActivitiesReportCallback
    {
        [PreserveSig] int OnActivitiesReport(IMFSensorActivitiesReport report);
    }

    [ComImport, Guid("683F7A5E-4A19-43CD-B1A9-DBF4AB3F7777"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IMFSensorActivitiesReport
    {
        [PreserveSig] int GetCount(out uint count);
        [PreserveSig] int GetActivityReport(uint index, out IMFSensorActivityReport report);
    }

    [ComImport, Guid("3E8C4BE1-A8C2-4528-90DE-2851BDE5FEAD"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IMFSensorActivityReport
    {
        [PreserveSig] int GetFriendlyName(IntPtr buffer, uint capacity, out uint written);
        [PreserveSig] int GetSymbolicLink(IntPtr buffer, uint capacity, out uint written);
        [PreserveSig] int GetProcessCount(out uint count);
        [PreserveSig] int GetProcessActivity(uint index, out IMFSensorProcessActivity activity);
    }

    [ComImport, Guid("39DC7F4A-B141-4719-813C-A7F46162A2B8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IMFSensorProcessActivity
    {
        [PreserveSig] int GetProcessId(out uint processId);
        [PreserveSig] int GetStreamingState([MarshalAs(UnmanagedType.Bool)] out bool streaming);
    }

    [ComImport, Guid("D0CEF145-B3F4-4340-A2E5-7A5080CA05CB"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IMFSensorActivityMonitor
    {
        [PreserveSig] int Start();
        [PreserveSig] int Stop();
    }

    /// <summary>
    /// Reads a string that a report method writes into a caller buffer: empty when the call fails or writes
    /// nothing. Never reads past the buffer, whether or not the method terminated the string.
    /// </summary>
    internal static string ReadString(Func<IntPtr, uint, (int Hr, uint Written)> read)
    {
        const int Capacity = 512;
        var buffer = Marshal.AllocHGlobal(Capacity * sizeof(char));
        try
        {
            Marshal.WriteInt16(buffer, 0); // a call that succeeds without writing reads as empty
            var (hr, _) = read(buffer, Capacity);
            if (hr < 0)
            {
                return string.Empty;
            }
            var chars = new char[Capacity];
            Marshal.Copy(buffer, chars, 0, Capacity);
            var end = Array.IndexOf(chars, '\0');
            return new string(chars, 0, end < 0 ? Capacity : end);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }
}
