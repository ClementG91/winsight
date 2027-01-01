using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;
using WinSight.Firewall;

namespace WinSight.FirewallService;

public static partial class WfpProvisioning
{
    private const int EventTypeClassifyDrop = 3;
    private const int EngineCollectNetEvents = 0;
    private const uint EventRemoteAddressSet = 0x00000004;
    private const uint EventRemotePortSet = 0x00000010;
    private const uint EventApplicationSet = 0x00000020;
    private const uint EventIpVersionSet = 0x00000100;

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmNetEventSubscription0
    {
        public IntPtr EnumTemplate;
        public uint Flags;
        public Guid SessionKey;
    }

    private static partial class NativeMethods
    {
        [LibraryImport("fwpuclnt.dll")]
        internal static partial uint FwpmEngineGetOption0(IntPtr engineHandle, int option, out IntPtr value);

        [LibraryImport("fwpuclnt.dll")]
        internal static partial uint FwpmNetEventSubscribe1(
            IntPtr engineHandle,
            ref FwpmNetEventSubscription0 subscription,
            IntPtr callback,
            IntPtr context,
            out IntPtr eventsHandle);

        [LibraryImport("fwpuclnt.dll")]
        internal static partial uint FwpmNetEventUnsubscribe0(IntPtr engineHandle, IntPtr eventsHandle);
    }

    /// <summary>The runtime ids of the two filters that block unknown applications.</summary>
    internal static IReadOnlySet<ulong> UnknownBlockFilterIds()
    {
        var (keyV4, keyV6) = FilterKeys(new OutboundFilter(OutboundFilterRole.BlockUnknown));
        var ids = new HashSet<ulong>();
        var engine = OpenEngine();
        try
        {
            foreach (var wanted in new[] { keyV4, keyV6 })
            {
                var key = wanted;
                var result = NativeMethods.FwpmFilterGetByKey0(engine, ref key, out var pointer);
                try
                {
                    if (InterpretLookupResult(result, FwpEFilterNotFound))
                    {
                        ids.Add(Marshal.PtrToStructure<FwpmFilter0>(pointer).FilterId);
                    }
                }
                finally
                {
                    if (pointer != IntPtr.Zero)
                    {
                        NativeMethods.FwpmFreeMemory0(ref pointer);
                    }
                }
            }
            return ids;
        }
        finally
        {
            _ = NativeMethods.FwpmEngineClose0(engine);
        }
    }

    /// <summary>
    /// Copies what WinSight needs out of a network event, or null when it is not a blocked
    /// connection. Offsets are those of <c>FWPM_NET_EVENT2</c> on 64-bit Windows, the only
    /// architecture WinSight ships for (x64 and Arm64 share them).
    /// </summary>
    internal static BlockedConnection? ReadBlockedConnection(IntPtr netEvent)
    {
        if (netEvent == IntPtr.Zero || Marshal.ReadInt32(netEvent, 104) != EventTypeClassifyDrop)
        {
            return null;
        }
        var drop = Marshal.ReadIntPtr(netEvent, 112);
        if (drop == IntPtr.Zero)
        {
            return null;
        }

        var flags = unchecked((uint)Marshal.ReadInt32(netEvent, 8));
        byte[]? application = null;
        var size = Marshal.ReadInt32(netEvent, 64);
        var data = Marshal.ReadIntPtr(netEvent, 72);
        if ((flags & EventApplicationSet) != 0 && data != IntPtr.Zero
            && size is > 0 and <= WfpApplicationId.MaxAppIdBytes)
        {
            application = new byte[size];
            Marshal.Copy(data, application, 0, size);
        }
        return new BlockedConnection(
            unchecked((ulong)Marshal.ReadInt64(drop)), application, ReadRemote(netEvent, flags));
    }

    private static string ReadRemote(IntPtr netEvent, uint flags)
    {
        const uint needed = EventIpVersionSet | EventRemoteAddressSet;
        if ((flags & needed) != needed)
        {
            return "?";
        }
        var bytes = new byte[Marshal.ReadInt32(netEvent, 12) == 0 ? 4 : 16];
        Marshal.Copy(netEvent + 36, bytes, 0, bytes.Length);
        if (bytes.Length == 4)
        {
            // IPv4 arrives as a number in host order, IPv6 as bytes in network order.
            BinaryPrimitives.WriteInt32BigEndian(bytes, BitConverter.ToInt32(bytes));
        }
        var address = new IPAddress(bytes);
        return (flags & EventRemotePortSet) == 0
            ? address.ToString()
            : new IPEndPoint(address, unchecked((ushort)Marshal.ReadInt16(netEvent, 54))).ToString();
    }

    /// <summary>
    /// Windows' report of blocked connections, on a session of its own so that a slow or dead
    /// subscription cannot hold the session that owns the filters.
    /// </summary>
    internal sealed class DropSubscription : IBlockedConnectionSource
    {
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate void NetEventCallback(IntPtr context, IntPtr netEvent);

        private readonly NetEventCallback _callback;
        private IntPtr _engine;
        private IntPtr _events;

        internal DropSubscription(Action<BlockedConnection> onBlocked)
        {
            // Held in a field: Windows keeps the pointer for as long as the subscription lives.
            _callback = (_, netEvent) =>
            {
                try
                {
                    if (ReadBlockedConnection(netEvent) is { } blocked)
                    {
                        onBlocked(blocked);
                    }
                }
                catch (Exception)
                {
                    // An exception must never cross into the Windows thread that called us. The
                    // application stays blocked and its next attempt is reported again.
                }
            };
            _engine = OpenEngine();
            try
            {
                var subscription = new FwpmNetEventSubscription0();
                var result = NativeMethods.FwpmNetEventSubscribe1(
                    _engine, ref subscription, Marshal.GetFunctionPointerForDelegate(_callback),
                    IntPtr.Zero, out _events);
                if (result != 0)
                {
                    throw new Win32Exception((int)result);
                }
            }
            catch
            {
                Dispose();
                throw;
            }
        }

        /// <summary>
        /// False when the machine stopped recording network events or the session is gone. WinSight
        /// does not turn the recording back on: that is a setting of the whole machine.
        /// </summary>
        public bool IsReporting
        {
            get
            {
                if (_engine == IntPtr.Zero
                    || NativeMethods.FwpmEngineGetOption0(_engine, EngineCollectNetEvents, out var value) != 0
                    || value == IntPtr.Zero)
                {
                    return false;
                }
                try
                {
                    return Marshal.ReadInt32(value, 8) != 0;
                }
                finally
                {
                    NativeMethods.FwpmFreeMemory0(ref value);
                }
            }
        }

        public void Dispose()
        {
            if (_events != IntPtr.Zero)
            {
                _ = NativeMethods.FwpmNetEventUnsubscribe0(_engine, _events);
                _events = IntPtr.Zero;
            }
            if (_engine != IntPtr.Zero)
            {
                _ = NativeMethods.FwpmEngineClose0(_engine);
                _engine = IntPtr.Zero;
            }
            GC.KeepAlive(_callback);
        }
    }
}

/// <summary>One connection Windows blocked, whoever owns the filter that did it.</summary>
internal sealed record BlockedConnection(ulong FilterId, byte[]? ApplicationId, string Remote);

/// <summary>Where blocked connections come from; replaced by a fake in tests.</summary>
internal interface IBlockedConnectionSource : IDisposable
{
    bool IsReporting { get; }
}
