// C# 5 on purpose: the qualification guest compiles this with the compiler Windows ships.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

namespace WinSight.AskFirewall
{
    /// <summary>One planned filter, as data: what it matches, what it does, and its priority.</summary>
    internal sealed class FilterPlan
    {
        internal string Name;
        internal bool Permit;
        internal byte? Weight;
        internal byte[] ApplicationId;
        internal uint AnyFlag;
        internal uint NoneOfFlags;
    }

    /// <summary>The filter set an "ask before connecting" mode would use.</summary>
    internal static class AskPlan
    {
        internal const uint Loopback = 0x00000001;
        internal const uint Reauthorize = 0x00000004;
        internal const string DefaultBlockName = "default block";

        internal static List<FilterPlan> Build(
            IEnumerable<byte[]> windowsApplications, bool exemptLoopback, bool exemptOpenConnections)
        {
            var plan = new List<FilterPlan>();
            if (exemptLoopback)
            {
                plan.Add(new FilterPlan { Name = "permit loopback", Permit = true, Weight = 14, AnyFlag = Loopback });
            }
            foreach (var application in windowsApplications)
            {
                plan.Add(new FilterPlan { Name = "permit Windows", Permit = true, Weight = 13, ApplicationId = application });
            }
            // Both exemptions share one condition: WFP combines conditions on the same field with OR,
            // so two separate "not set" conditions would each be defeated by the other.
            plan.Add(new FilterPlan
            {
                Name = DefaultBlockName,
                Weight = 1,
                NoneOfFlags = (exemptLoopback ? Loopback : 0) | (exemptOpenConnections ? Reauthorize : 0),
            });
            return plan;
        }

        internal static FilterPlan Allow(byte[] application)
        {
            return new FilterPlan { Name = "permit allowed application", Permit = true, Weight = 12, ApplicationId = application };
        }

        /// <summary>The shape the shipped service gives a blocked application: no flag, automatic weight.</summary>
        internal static FilterPlan ShippedBlock(byte[] application)
        {
            return new FilterPlan { Name = "shipped application block", ApplicationId = application };
        }
    }

    internal sealed class DropEvent
    {
        internal long Timestamp;
        /// <summary>From the block, as Windows dated it, to this callback.</summary>
        internal double DeliveryMilliseconds;
        internal ulong FilterId;
        internal ushort RemotePort;
        internal byte[] ApplicationId;
    }

    internal interface IFirewall : IDisposable
    {
        /// <summary>Adds each filter on IPv4 and IPv6 in one transaction and returns the runtime ids.</summary>
        ulong[] Add(IEnumerable<FilterPlan> plan);
        void Remove(IEnumerable<ulong> ids);
        void Subscribe(Action<DropEvent> onDrop);
        uint? CollectsNetEvents();
    }

    /// <summary>Filters nothing. Rehearsals use it: every measurement must then notice that nothing is blocked.</summary>
    internal sealed class NoFirewall : IFirewall
    {
        public ulong[] Add(IEnumerable<FilterPlan> plan) { return new ulong[0]; }
        public void Remove(IEnumerable<ulong> ids) { }
        public void Subscribe(Action<DropEvent> onDrop) { }
        public uint? CollectsNetEvents() { return null; }
        public void Dispose() { }
    }

    /// <summary>A dynamic WFP session: Windows removes every object it added when it closes or its process dies.</summary>
    internal sealed class WfpSession : IFirewall
    {
        internal const uint DynamicSession = 1;
        private const uint ActionBlock = 0x1001;
        private const uint ActionPermit = 0x1002;
        private const uint TypeUInt8 = 1;
        private const uint TypeUInt32 = 3;
        private const uint TypeByteBlob = 12;
        private const uint MatchEqual = 0;
        private const uint MatchFlagsAnySet = 7;
        private const uint MatchFlagsNoneSet = 8;
        private const uint EventApplicationSet = 0x20;
        private const int EventTypeClassifyDrop = 3;

        private static readonly Guid ConnectV4 = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82");
        private static readonly Guid ConnectV6 = new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
        private static readonly Guid FieldApplication = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
        private static readonly Guid FieldFlags = new Guid("632ce23b-5167-435c-86d7-e903684aa80c");

        private readonly Guid _sublayer = Guid.NewGuid();
        private IntPtr _engine;
        private IntPtr _subscription;
        private Native.NetEventCallback _callback;

        internal WfpSession()
        {
            if (!Machine.IsHyperVGuest()) { throw new InvalidOperationException("Filters are only added inside a Hyper-V guest."); }
            using (var memory = new NativeMemory())
            {
                var session = new Native.Session { DisplayData = memory.Display("WinSight ask-mode measurement"), Flags = DynamicSession };
                Check(Native.FwpmEngineOpen0(null, 10, IntPtr.Zero, ref session, out _engine), "open a dynamic session");
                var sublayer = new Native.Sublayer
                {
                    Key = _sublayer,
                    DisplayData = memory.Display("WinSight ask-mode measurement"),
                    Weight = 0x8000,
                };
                Check(Native.FwpmSubLayerAdd0(_engine, ref sublayer, IntPtr.Zero), "add the sublayer");
            }
        }

        public ulong[] Add(IEnumerable<FilterPlan> plan)
        {
            var ids = new List<ulong>();
            Transaction(delegate
            {
                foreach (var filter in plan)
                {
                    ids.Add(AddOne(filter, ConnectV4));
                    ids.Add(AddOne(filter, ConnectV6));
                }
            });
            return ids.ToArray();
        }

        public void Remove(IEnumerable<ulong> ids)
        {
            Transaction(delegate
            {
                foreach (var id in ids) { Check(Native.FwpmFilterDeleteById0(_engine, id), "remove a filter"); }
            });
        }

        public void Subscribe(Action<DropEvent> onDrop)
        {
            _callback = delegate (IntPtr context, IntPtr native)
            {
                var drop = Read(native);
                if (drop != null) { onDrop(drop); }
            };
            var subscription = new Native.NetEventSubscription();
            Check(Native.FwpmNetEventSubscribe1(_engine, ref subscription, _callback, IntPtr.Zero, out _subscription), "subscribe to network events");
        }

        public uint? CollectsNetEvents()
        {
            IntPtr value;
            if (Native.FwpmEngineGetOption0(_engine, 0, out value) != 0 || value == IntPtr.Zero) { return null; }
            try { return (uint)Marshal.ReadInt32(value, 8); }
            finally { Native.FwpmFreeMemory0(ref value); }
        }

        public void Dispose()
        {
            if (_subscription != IntPtr.Zero) { Native.FwpmNetEventUnsubscribe0(_engine, _subscription); _subscription = IntPtr.Zero; }
            if (_engine != IntPtr.Zero) { Native.FwpmEngineClose0(_engine); _engine = IntPtr.Zero; }
        }

        internal static byte[] ApplicationId(string path)
        {
            IntPtr blob;
            Check(Native.FwpmGetAppIdFromFileName0(path, out blob), "read the application id of " + path);
            try
            {
                var bytes = new byte[Marshal.ReadInt32(blob)];
                Marshal.Copy(Marshal.ReadIntPtr(blob, 8), bytes, 0, bytes.Length);
                return bytes;
            }
            finally { Native.FwpmFreeMemory0(ref blob); }
        }

        /// <summary>The kernel has no image path: WFP names it "System".</summary>
        internal static byte[] KernelApplicationId() { return Encoding.Unicode.GetBytes("System\0"); }

        internal static string ApplicationName(byte[] id)
        {
            return id == null ? "" : Encoding.Unicode.GetString(id).TrimEnd('\0').ToLowerInvariant();
        }

        // Offsets checked against the Windows SDK 10.0.26100 headers (64-bit).
        internal static DropEvent Read(IntPtr native)
        {
            // First: the delay to measure ends when Windows calls back, not after the event is read.
            long received;
            Native.GetSystemTimePreciseAsFileTime(out received);
            if (Marshal.ReadInt32(native, 104) != EventTypeClassifyDrop) { return null; }
            var details = Marshal.ReadIntPtr(native, 112);
            if (details == IntPtr.Zero) { return null; }
            var drop = new DropEvent
            {
                Timestamp = System.Diagnostics.Stopwatch.GetTimestamp(),
                // The header starts with the time Windows dated the block (FILETIME, UTC).
                DeliveryMilliseconds = Math.Round((received - Marshal.ReadInt64(native, 0)) / 10000.0, 1),
                FilterId = (ulong)Marshal.ReadInt64(details, 0),
                RemotePort = (ushort)Marshal.ReadInt16(native, 54),
            };
            var data = Marshal.ReadIntPtr(native, 72);
            if (((uint)Marshal.ReadInt32(native, 8) & EventApplicationSet) != 0 && data != IntPtr.Zero)
            {
                drop.ApplicationId = new byte[Marshal.ReadInt32(native, 64)];
                Marshal.Copy(data, drop.ApplicationId, 0, drop.ApplicationId.Length);
            }
            return drop;
        }

        /// <summary>A drop event as Windows lays it out, dated <paramref name="age"/> ago, read back.</summary>
        internal static DropEvent ReadSynthetic(TimeSpan age, ulong filterId, ushort remotePort)
        {
            var native = Marshal.AllocHGlobal(128);
            var details = Marshal.AllocHGlobal(16);
            try
            {
                for (var offset = 0; offset < 128; offset += 8) { Marshal.WriteInt64(native, offset, 0); }
                Marshal.WriteInt64(details, 0, (long)filterId);
                Marshal.WriteInt64(native, 0, DateTime.UtcNow.ToFileTimeUtc() - age.Ticks);
                Marshal.WriteInt16(native, 54, (short)remotePort);
                Marshal.WriteInt32(native, 104, EventTypeClassifyDrop);
                Marshal.WriteIntPtr(native, 112, details);
                return Read(native);
            }
            finally
            {
                Marshal.FreeHGlobal(details);
                Marshal.FreeHGlobal(native);
            }
        }

        internal static void AssertLayouts()
        {
            Expect(typeof(Native.Session), 72);
            Expect(typeof(Native.Sublayer), 72);
            Expect(typeof(Native.Condition), 40);
            Expect(typeof(Native.Filter), 200);
            Expect(typeof(Native.NetEventSubscription), 32);
            ExpectOffset(typeof(Native.Filter), "Weight", 96);
            ExpectOffset(typeof(Native.Filter), "Conditions", 120);
            ExpectOffset(typeof(Native.Filter), "ActionType", 128);
            ExpectOffset(typeof(Native.Filter), "Id", 176);
            ExpectOffset(typeof(Native.Condition), "ValueType", 24);
            ExpectOffset(typeof(Native.Sublayer), "Weight", 64);
        }

        private static void Expect(Type type, int size)
        {
            if (Marshal.SizeOf(type) != size) { throw new InvalidOperationException(type.Name + " is " + Marshal.SizeOf(type) + " bytes, not " + size); }
        }

        private static void ExpectOffset(Type type, string field, int offset)
        {
            var actual = Marshal.OffsetOf(type, field).ToInt32();
            if (actual != offset) { throw new InvalidOperationException(type.Name + "." + field + " is at " + actual + ", not " + offset); }
        }

        private ulong AddOne(FilterPlan plan, Guid layer)
        {
            using (var memory = new NativeMemory())
            {
                var conditions = new List<Native.Condition>();
                if (plan.ApplicationId != null)
                {
                    conditions.Add(new Native.Condition { Field = FieldApplication, Match = MatchEqual, ValueType = TypeByteBlob, Value = memory.Blob(plan.ApplicationId) });
                }
                if (plan.AnyFlag != 0)
                {
                    conditions.Add(new Native.Condition { Field = FieldFlags, Match = MatchFlagsAnySet, ValueType = TypeUInt32, Value = new IntPtr(plan.AnyFlag) });
                }
                if (plan.NoneOfFlags != 0)
                {
                    conditions.Add(new Native.Condition { Field = FieldFlags, Match = MatchFlagsNoneSet, ValueType = TypeUInt32, Value = new IntPtr(plan.NoneOfFlags) });
                }
                var filter = new Native.Filter
                {
                    Key = Guid.NewGuid(),
                    DisplayData = memory.Display("WinSight measurement: " + plan.Name),
                    Layer = layer,
                    Sublayer = _sublayer,
                    Weight = new Native.Value { Type = plan.Weight.HasValue ? TypeUInt8 : 0, Data = plan.Weight.GetValueOrDefault() },
                    ConditionCount = (uint)conditions.Count,
                    Conditions = memory.Array(conditions),
                    ActionType = plan.Permit ? ActionPermit : ActionBlock,
                };
                ulong id;
                Check(Native.FwpmFilterAdd0(_engine, ref filter, IntPtr.Zero, out id), "add the filter: " + plan.Name);
                return id;
            }
        }

        private void Transaction(Action body)
        {
            Check(Native.FwpmTransactionBegin0(_engine, 0), "begin a transaction");
            try { body(); }
            catch { Native.FwpmTransactionAbort0(_engine); throw; }
            Check(Native.FwpmTransactionCommit0(_engine), "commit a transaction");
        }

        private static void Check(uint code, string action)
        {
            if (code != 0) { throw new Win32Exception(unchecked((int)code), "Could not " + action + " (0x" + code.ToString("X8") + ")."); }
        }

        private sealed class NativeMemory : IDisposable
        {
            private readonly List<IntPtr> _blocks = new List<IntPtr>();

            internal Native.Display Display(string name)
            {
                var text = Marshal.StringToHGlobalUni(name);
                _blocks.Add(text);
                return new Native.Display { Name = text };
            }

            internal IntPtr Blob(byte[] bytes)
            {
                var data = Allocate(bytes.Length);
                Marshal.Copy(bytes, 0, data, bytes.Length);
                var blob = Allocate(16);
                Marshal.WriteInt64(blob, 0, 0);
                Marshal.WriteInt32(blob, 0, bytes.Length);
                Marshal.WriteIntPtr(blob, 8, data);
                return blob;
            }

            internal IntPtr Array(List<Native.Condition> conditions)
            {
                if (conditions.Count == 0) { return IntPtr.Zero; }
                var size = Marshal.SizeOf(typeof(Native.Condition));
                var memory = Allocate(size * conditions.Count);
                for (var i = 0; i < conditions.Count; i++) { Marshal.StructureToPtr(conditions[i], memory + i * size, false); }
                return memory;
            }

            private IntPtr Allocate(int size)
            {
                var memory = Marshal.AllocHGlobal(size);
                _blocks.Add(memory);
                return memory;
            }

            public void Dispose()
            {
                foreach (var block in _blocks) { Marshal.FreeHGlobal(block); }
                _blocks.Clear();
            }
        }

        private static class Native
        {
            [StructLayout(LayoutKind.Sequential)]
            internal struct Display { public IntPtr Name; public IntPtr Description; }

            [StructLayout(LayoutKind.Sequential)]
            internal struct Session
            {
                public Guid Key; public Display DisplayData; public uint Flags; public uint TransactionWait;
                public uint ProcessId; public IntPtr Sid; public IntPtr User; public int KernelMode;
            }

            [StructLayout(LayoutKind.Sequential)]
            internal struct Sublayer
            {
                public Guid Key; public Display DisplayData; public uint Flags; public IntPtr Provider;
                public uint DataSize; public IntPtr Data; public ushort Weight;
            }

            [StructLayout(LayoutKind.Sequential)]
            internal struct Value { public uint Type; public ulong Data; }

            [StructLayout(LayoutKind.Sequential)]
            internal struct Condition { public Guid Field; public uint Match; private readonly uint _padding; public uint ValueType; public IntPtr Value; }

            [StructLayout(LayoutKind.Sequential)]
            internal struct Filter
            {
                public Guid Key; public Display DisplayData; public uint Flags; public IntPtr Provider;
                public uint DataSize; public IntPtr Data; public Guid Layer; public Guid Sublayer;
                public Value Weight; public uint ConditionCount; public IntPtr Conditions;
                public uint ActionType; public Guid ActionKey; public Guid Context; public IntPtr Reserved;
                public ulong Id; public Value EffectiveWeight;
            }

            [StructLayout(LayoutKind.Sequential)]
            internal struct NetEventSubscription { public IntPtr Template; public uint Flags; public Guid SessionKey; }

            [UnmanagedFunctionPointer(CallingConvention.StdCall)]
            internal delegate void NetEventCallback(IntPtr context, IntPtr netEvent);

            [DllImport("kernel32.dll")] internal static extern void GetSystemTimePreciseAsFileTime(out long time);
            [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
            internal static extern uint FwpmEngineOpen0(string server, uint authentication, IntPtr identity, ref Session session, out IntPtr engine);
            [DllImport("fwpuclnt.dll")] internal static extern uint FwpmEngineClose0(IntPtr engine);
            [DllImport("fwpuclnt.dll")] internal static extern uint FwpmEngineGetOption0(IntPtr engine, int option, out IntPtr value);
            [DllImport("fwpuclnt.dll")] internal static extern uint FwpmTransactionBegin0(IntPtr engine, uint flags);
            [DllImport("fwpuclnt.dll")] internal static extern uint FwpmTransactionCommit0(IntPtr engine);
            [DllImport("fwpuclnt.dll")] internal static extern uint FwpmTransactionAbort0(IntPtr engine);
            [DllImport("fwpuclnt.dll")] internal static extern uint FwpmSubLayerAdd0(IntPtr engine, ref Sublayer sublayer, IntPtr security);
            [DllImport("fwpuclnt.dll")] internal static extern uint FwpmFilterAdd0(IntPtr engine, ref Filter filter, IntPtr security, out ulong id);
            [DllImport("fwpuclnt.dll")] internal static extern uint FwpmFilterDeleteById0(IntPtr engine, ulong id);
            [DllImport("fwpuclnt.dll")] internal static extern uint FwpmNetEventSubscribe1(IntPtr engine, ref NetEventSubscription subscription, NetEventCallback callback, IntPtr context, out IntPtr handle);
            [DllImport("fwpuclnt.dll")] internal static extern uint FwpmNetEventUnsubscribe0(IntPtr engine, IntPtr handle);
            [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)] internal static extern uint FwpmGetAppIdFromFileName0(string path, out IntPtr blob);
            [DllImport("fwpuclnt.dll")] internal static extern void FwpmFreeMemory0(ref IntPtr memory);
        }
    }
}
