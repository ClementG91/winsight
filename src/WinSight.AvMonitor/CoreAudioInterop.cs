using System.Runtime.InteropServices;

namespace WinSight.AvMonitor;

/// <summary>
/// The few Core Audio (MMDevice API and audio session) COM declarations the microphone source needs.
/// Read-only: no volume, no format and no device setting is ever touched.
/// </summary>
internal static class CoreAudioInterop
{
    internal const int ECapture = 1;
    internal const int DeviceStateActive = 0x1;
    internal const int ClsctxInprocServer = 0x1;
    internal const int AudioSessionStateActive = 1;
    internal const int SOk = 0;
    internal const int AudclntSNoSingleProcess = 0x0889000D;

    internal static readonly Guid IidAudioSessionManager2 = typeof(IAudioSessionManager2).GUID;

    [ComImport, Guid("BCDE0395-E52F-467C-8E3D-C4579291692E")]
    internal class MMDeviceEnumerator
    {
    }

    [ComImport, Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IMMDeviceEnumerator
    {
        [PreserveSig] int EnumAudioEndpoints(int dataFlow, int stateMask, out IMMDeviceCollection devices);
    }

    [ComImport, Guid("0BD7A1BE-7A1A-44DB-8397-CC5392387B5E"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IMMDeviceCollection
    {
        [PreserveSig] int GetCount(out uint count);
        [PreserveSig] int Item(uint index, out IMMDevice device);
    }

    [ComImport, Guid("D666063F-1587-4E43-81F1-B948E807363F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IMMDevice
    {
        [PreserveSig]
        int Activate(ref Guid iid, int clsCtx, IntPtr activationParams,
            [MarshalAs(UnmanagedType.IUnknown)] out object instance);

        [PreserveSig] int OpenPropertyStore(int access, out IntPtr properties);
        [PreserveSig] int GetId([MarshalAs(UnmanagedType.LPWStr)] out string id);
    }

    [ComImport, Guid("77AA99A0-1BD6-484F-8BC7-2C654C9A9B6F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IAudioSessionManager2
    {
        [PreserveSig] int GetAudioSessionControl(IntPtr sessionGuid, int flags, out IntPtr control);
        [PreserveSig] int GetSimpleAudioVolume(IntPtr sessionGuid, int flags, out IntPtr volume);
        [PreserveSig] int GetSessionEnumerator(out IAudioSessionEnumerator sessions);
        [PreserveSig] int RegisterSessionNotification(IAudioSessionNotification notification);
        [PreserveSig] int UnregisterSessionNotification(IAudioSessionNotification notification);
    }

    [ComImport, Guid("E2F5BB11-0570-40CA-ACDD-3AA01277DEE8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IAudioSessionEnumerator
    {
        [PreserveSig] int GetCount(out int count);
        [PreserveSig] int GetSession(int index, out IAudioSessionControl2 session);
    }

    // IAudioSessionControl2 repeats the IAudioSessionControl slots first, as its vtable does.
    [ComImport, Guid("BFB7FF88-7239-4FC9-8FA2-07C950BE9C6D"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IAudioSessionControl2
    {
        [PreserveSig] int GetState(out int state);
        [PreserveSig] int GetDisplayName(out IntPtr name);
        [PreserveSig] int SetDisplayName(IntPtr name, IntPtr eventContext);
        [PreserveSig] int GetIconPath(out IntPtr path);
        [PreserveSig] int SetIconPath(IntPtr path, IntPtr eventContext);
        [PreserveSig] int GetGroupingParam(out Guid grouping);
        [PreserveSig] int SetGroupingParam(IntPtr grouping, IntPtr eventContext);
        [PreserveSig] int RegisterAudioSessionNotification(IAudioSessionEvents events);
        [PreserveSig] int UnregisterAudioSessionNotification(IAudioSessionEvents events);
        [PreserveSig] int GetSessionIdentifier(out IntPtr id);
        [PreserveSig] int GetSessionInstanceIdentifier([MarshalAs(UnmanagedType.LPWStr)] out string id);
        [PreserveSig] int GetProcessId(out uint processId);
        [PreserveSig] int IsSystemSoundsSession();
    }

    [ComImport, Guid("641DD20B-4D41-49CC-ABA3-174B9477BB08"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IAudioSessionNotification
    {
        [PreserveSig] int OnSessionCreated(IntPtr newSession);
    }

    [ComImport, Guid("24918ACC-64B3-37C1-8CA9-74A66E9957A8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IAudioSessionEvents
    {
        [PreserveSig] int OnDisplayNameChanged(IntPtr newDisplayName, IntPtr eventContext);
        [PreserveSig] int OnIconPathChanged(IntPtr newIconPath, IntPtr eventContext);
        [PreserveSig] int OnSimpleVolumeChanged(float newVolume, int newMute, IntPtr eventContext);
        [PreserveSig] int OnChannelVolumeChanged(uint channelCount, IntPtr newChannelVolumes, uint changedChannel, IntPtr eventContext);
        [PreserveSig] int OnGroupingParamChanged(IntPtr newGroupingParam, IntPtr eventContext);
        [PreserveSig] int OnStateChanged(int newState);
        [PreserveSig] int OnSessionDisconnected(int disconnectReason);
    }

    /// <summary>Releases a runtime callable wrapper now instead of at the next garbage collection.</summary>
    internal static void Release(object? comObject)
    {
        if (comObject is not null && Marshal.IsComObject(comObject))
        {
            Marshal.ReleaseComObject(comObject);
        }
    }

    /// <summary>
    /// Throws <see cref="CoreAudioCallException"/> for a failed HRESULT. Not
    /// <see cref="Marshal.ThrowExceptionForHR(int)"/>: it maps well-known HRESULTs to framework exceptions
    /// (E_ACCESSDENIED to <see cref="UnauthorizedAccessException"/>, E_POINTER to
    /// <see cref="NullReferenceException"/>...), which <see cref="IsFailure"/> would not recognise; one of
    /// them escaping the audio session thread would end the process.
    /// </summary>
    internal static void Check(int hr)
    {
        if (hr < 0)
        {
            throw new CoreAudioCallException(hr);
        }
    }

    /// <summary>A Core Audio call that returned a failure HRESULT.</summary>
    internal sealed class CoreAudioCallException(int hr)
        : COMException($"A Core Audio call failed (0x{hr:X8}).", hr);

    /// <summary>The active capture endpoints, each with its session manager. The caller releases both.</summary>
    internal static List<(string Id, IAudioSessionManager2 Manager)> CaptureSessionManagers()
    {
        var managers = new List<(string, IAudioSessionManager2)>();
        object? enumeratorObject = null;
        IMMDeviceCollection? collection = null;
        try
        {
            enumeratorObject = new MMDeviceEnumerator();
            var enumerator = (IMMDeviceEnumerator)enumeratorObject;
            Check(enumerator.EnumAudioEndpoints(ECapture, DeviceStateActive, out collection));
            Check(collection.GetCount(out var count));
            for (uint i = 0; i < count; i++)
            {
                IMMDevice? device = null;
                try
                {
                    Check(collection.Item(i, out device));
                    Check(device.GetId(out var id));
                    var iid = IidAudioSessionManager2;
                    Check(device.Activate(ref iid, ClsctxInprocServer, IntPtr.Zero, out var manager));
                    managers.Add((id, (IAudioSessionManager2)manager));
                }
                finally
                {
                    Release(device);
                }
            }
            return managers;
        }
        catch
        {
            foreach (var (_, manager) in managers)
            {
                Release(manager);
            }
            throw;
        }
        finally
        {
            Release(collection);
            Release(enumeratorObject);
        }
    }

    internal static bool IsFailure(Exception ex) =>
        ex is COMException or InvalidCastException or InvalidComObjectException;
}
