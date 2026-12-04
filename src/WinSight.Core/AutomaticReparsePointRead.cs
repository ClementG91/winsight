using System.Runtime.InteropServices;

using Microsoft.Win32.SafeHandles;

namespace WinSight.Core;

public static partial class AutomaticFileAccess
{
    /// <summary>The tag and data a reparse point carries, read without following it.</summary>
    /// <param name="Tag">The reparse tag, such as <see cref="AppExecutionLinkTag"/>.</param>
    /// <param name="Data">The tag-specific data after the eight-byte header.</param>
    public sealed record ReparsePointData(uint Tag, byte[] Data);

    /// <summary><c>IO_REPARSE_TAG_APPEXECLINK</c>: an app execution alias of a packaged application.</summary>
    public const uint AppExecutionLinkTag = 0x8000001B;

    // FSCTL_GET_REPARSE_POINT: METHOD_BUFFERED, FILE_ANY_ACCESS. A query; the only control code used.
    private const uint FsctlGetReparsePoint = 0x000900A8;

    // MAXIMUM_REPARSE_DATA_BUFFER_SIZE: no reparse point is larger.
    private const int MaximumReparseDataBytes = 16 * 1024;

    private const uint FileNonDirectoryFileOption = 0x00000040;

    // FILE_INFO_BY_HANDLE_CLASS.FileAttributeTagInfo.
    private const int FileAttributeTagInfo = 9;

    [StructLayout(LayoutKind.Sequential)]
    private struct FileAttributeTagInformation
    {
        public uint FileAttributes;
        public uint ReparseTag;
    }

    /// <summary>
    /// Reads the reparse point at the leaf of <paramref name="path"/>, without following it or any
    /// reparse point above it, or null when the path is not a local file carrying a reparse point
    /// tagged <paramref name="expectedTag"/>.
    /// </summary>
    /// <remarks>
    /// The open is the one <see cref="TryAcquire(string?)"/> makes - <c>OBJ_DONT_REPARSE</c> for every
    /// component, <c>FILE_OPEN_REPARSE_POINT</c> for the leaf, no recall - with only
    /// <c>FILE_READ_ATTRIBUTES</c>: the target is never opened, and nothing is downloaded or written.
    /// The data is the reparse point's own; it is evidence of what Windows would do, and is parsed by
    /// the caller as untrusted.
    /// </remarks>
    public static ReparsePointData? TryReadReparsePoint(string? path, uint expectedTag = AppExecutionLinkTag)
    {
        if (!TryNormalize(path, out var fullPath))
        {
            return null;
        }
        using var handle = OpenLeafWithoutReparse(fullPath);
        if (handle is null
            || !GetFileAttributeTag(handle, FileAttributeTagInfo, out var information, Marshal.SizeOf<FileAttributeTagInformation>())
            || (information.FileAttributes & (uint)FileAttributes.ReparsePoint) == 0
            || (information.FileAttributes & (uint)FileAttributes.Directory) != 0
            || information.ReparseTag != expectedTag)
        {
            // The tag comes with the attributes, before any control code is sent: a cloud file's
            // placeholder, a deduplicated file or a link of another kind is never asked for its data,
            // so no file system filter is invited to fetch or rebuild anything.
            return null;
        }
        var buffer = new byte[MaximumReparseDataBytes];
        if (!GetReparsePoint(handle, buffer, out var returned) || returned < 8 || returned > buffer.Length)
        {
            return null;
        }
        var tag = BitConverter.ToUInt32(buffer, 0);
        var length = BitConverter.ToUInt16(buffer, 4);
        if (tag != expectedTag || 8 + length > returned)
        {
            return null;
        }
        return new ReparsePointData(tag, buffer.AsSpan(8, length).ToArray());
    }

    private static SafeFileHandle? OpenLeafWithoutReparse(string fullPath)
    {
        var nativePath = @"\??\" + fullPath;
        var buffer = IntPtr.Zero;
        var namePointer = IntPtr.Zero;
        try
        {
            buffer = Marshal.StringToHGlobalUni(nativePath);
            var name = new UnicodeString
            {
                Length = checked((ushort)(nativePath.Length * sizeof(char))),
                MaximumLength = checked((ushort)((nativePath.Length + 1) * sizeof(char))),
                Buffer = buffer,
            };
            namePointer = Marshal.AllocHGlobal(Marshal.SizeOf<UnicodeString>());
            Marshal.StructureToPtr(name, namePointer, false);
            var attributes = new ObjectAttributes
            {
                Length = Marshal.SizeOf<ObjectAttributes>(),
                ObjectName = namePointer,
                Attributes = ObjCaseInsensitive | ObjDontReparse,
            };
            var status = NtCreateFile(
                out var handle,
                FileReadAttributes | Synchronize,
                ref attributes,
                out _,
                IntPtr.Zero,
                0,
                (uint)(FileShare.ReadWrite | FileShare.Delete),
                FileOpen,
                FileSynchronousIoNonAlert | FileNonDirectoryFileOption | FileOpenReparsePoint | FileOpenNoRecall,
                IntPtr.Zero,
                0);
            if (status < 0 || handle.IsInvalid)
            {
                handle.Dispose();
                return null;
            }
            return handle;
        }
        catch (Exception ex) when (ex is ArgumentException or OverflowException or OutOfMemoryException)
        {
            return null;
        }
        finally
        {
            if (namePointer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(namePointer);
            }
            if (buffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
    }

    /// <summary>The single use of <c>DeviceIoControl</c>, with its one read-only control code.</summary>
    private static bool GetReparsePoint(SafeFileHandle handle, byte[] buffer, out int returned)
    {
        var ok = DeviceIoControl(
            handle, FsctlGetReparsePoint, IntPtr.Zero, 0, buffer, buffer.Length, out var bytes, IntPtr.Zero);
        returned = ok ? (int)Math.Min(bytes, int.MaxValue) : 0;
        return ok;
    }

    [DllImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileAttributeTag(
        SafeFileHandle file,
        int fileInformationClass,
        out FileAttributeTagInformation information,
        int bufferSize);

    [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(
        SafeFileHandle device,
        uint ioControlCode,
        IntPtr inBuffer,
        int inBufferSize,
        [Out] byte[] outBuffer,
        int outBufferSize,
        out uint bytesReturned,
        IntPtr overlapped);
}
