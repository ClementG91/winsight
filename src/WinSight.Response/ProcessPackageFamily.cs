using System.Runtime.InteropServices;

using Microsoft.Win32.SafeHandles;

namespace WinSight.Response;

/// <summary>
/// Reads the package family name of a running process: the identity Windows records for a Store
/// (packaged) app in the camera/microphone consent store, such as
/// <c>Microsoft.WindowsCamera_8wekyb3d8bbwe</c>.
/// </summary>
/// <remarks>
/// Uses only documented Win32: <c>OpenProcess</c> with <c>PROCESS_QUERY_LIMITED_INFORMATION</c>, the
/// same minimum right as <see cref="Win32ProcessInspector"/>, and <c>GetPackageFamilyName</c>. It reads
/// and never modifies. The family comes from the process token, set by Windows at activation, so
/// a process cannot claim one by its file name or folder.
/// </remarks>
public static class ProcessPackageFamily
{
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const int ErrorSuccess = 0;
    private const int ErrorInsufficientBuffer = 122;

    // PACKAGE_FAMILY_NAME_MAX_LENGTH is 64 + 1 + 13 characters; the buffer leaves room for the
    // terminator and is regrown once if Windows asks for more.
    private const int InitialLength = 128;

    /// <summary>
    /// The package family name of <paramref name="pid"/>, or null when the process has no package
    /// identity, has exited, or cannot be opened with the minimum right.
    /// </summary>
    public static string? Of(int pid)
    {
        if (pid <= 0)
        {
            return null;
        }
        using var handle = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (handle.IsInvalid)
        {
            return null;
        }
        var length = (uint)InitialLength;
        var buffer = new char[length];
        var result = GetPackageFamilyName(handle, ref length, buffer);
        if (result == ErrorInsufficientBuffer && length is > InitialLength and <= 1024)
        {
            buffer = new char[length];
            result = GetPackageFamilyName(handle, ref length, buffer);
        }
        // APPMODEL_ERROR_NO_PACKAGE (15700) is the ordinary answer for a desktop process; every
        // other failure means the identity could not be read, which is reported the same way.
        if (result != ErrorSuccess || length <= 1 || length > buffer.Length)
        {
            return null;
        }
        return new string(buffer, 0, (int)length - 1);
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint desiredAccess, bool inheritHandle, int processId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetPackageFamilyName(
        SafeProcessHandle process, ref uint packageFamilyNameLength, [Out] char[] packageFamilyName);
}
