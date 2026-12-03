using System.Runtime.InteropServices;

namespace WinSight.NetMonitor;

/// <summary>
/// Two facts about a process that the kernel gives without a handle to it, hence without elevation.
/// </summary>
/// <remarks>
/// <b>Undocumented, on purpose.</b> <c>QueryFullProcessImageName</c>, the documented call, needs a
/// handle that Windows refuses for services. <c>SystemProcessIdInformation</c> has existed since
/// Vista and is what System Informer and psutil rely on. It may change: every failure returns
/// "unknown", and an unknown path is triaged exactly as it was before this class existed.
/// </remarks>
internal static class NativeProcessTable
{
    private const int SystemProcessInformation = 5;
    private const int SystemProcessIdInformation = 88;
    private const int StatusInfoLengthMismatch = unchecked((int)0xC0000004);

    // SYSTEM_PROCESS_INFORMATION, 64-bit layout (WinSight ships x64 and Arm64 only).
    private const int CreateTimeOffset = 32;
    private const int UniqueProcessIdOffset = 80;
    private const int MinimumEntrySize = 88;

    private const int InitialTableBytes = 1 << 20;
    private const int MaximumTableBytes = 1 << 26;

    /// <summary>The longest even byte count a UNICODE_STRING can hold.</summary>
    private const int MaximumPathBytes = 65534;

    /// <summary>Creation time (FILETIME) by process id; empty when the table cannot be read.</summary>
    public static IReadOnlyDictionary<int, long> ReadStartTimes()
    {
        if (!Environment.Is64BitProcess)
        {
            return new Dictionary<int, long>();
        }
        for (var size = InitialTableBytes; size <= MaximumTableBytes; size *= 2)
        {
            var buffer = Marshal.AllocHGlobal(size);
            try
            {
                var status = NtQuerySystemInformation(SystemProcessInformation, buffer, size, out var written);
                if (status == StatusInfoLengthMismatch)
                {
                    continue;
                }
                return status == 0 ? ParseStartTimes(buffer, Math.Min(written, size)) : new Dictionary<int, long>();
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
            {
                return new Dictionary<int, long>();
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        return new Dictionary<int, long>();
    }

    private static Dictionary<int, long> ParseStartTimes(IntPtr buffer, int length)
    {
        var startTimes = new Dictionary<int, long>();
        var offset = 0;
        while (offset >= 0 && offset <= length - MinimumEntrySize)
        {
            var pid = Marshal.ReadInt64(buffer, offset + UniqueProcessIdOffset);
            startTimes[unchecked((int)pid)] = Marshal.ReadInt64(buffer, offset + CreateTimeOffset);
            var next = Marshal.ReadInt32(buffer, offset);
            if (next <= 0 || next > length - offset)
            {
                break;
            }
            offset += next;
        }
        return startTimes;
    }

    /// <summary>
    /// The image path as the kernel recorded it (<c>\Device\HarddiskVolume3\...</c>), or null.
    /// </summary>
    public static string? ReadKernelImagePath(int pid)
    {
        if (pid <= 0)
        {
            return null;
        }
        var buffer = Marshal.AllocHGlobal(MaximumPathBytes);
        try
        {
            var query = new ProcessIdInformation
            {
                ProcessId = pid,
                MaximumLength = MaximumPathBytes,
                Buffer = buffer,
            };
            var status = NtQuerySystemInformation(
                SystemProcessIdInformation, ref query, Marshal.SizeOf<ProcessIdInformation>(), out _);
            // The System process succeeds with no name at all.
            return status == 0 && query.Buffer == buffer && query.Length > 0
                ? Marshal.PtrToStringUni(buffer, query.Length / sizeof(char))
                : null;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return null;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    /// <summary>SYSTEM_PROCESS_ID_INFORMATION: a process id, then a UNICODE_STRING.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessIdInformation
    {
        public nint ProcessId;
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(
        int informationClass, IntPtr buffer, int length, out int returnLength);

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(
        int informationClass, ref ProcessIdInformation buffer, int length, out int returnLength);
}
