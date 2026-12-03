using WinSight.Core;

namespace WinSight.NetMonitor;

/// <summary>
/// Names the executable of a process whose handle this account may not open, such as
/// <c>svchost.exe</c> seen from an unelevated scan.
/// </summary>
/// <remarks>
/// <b>Why.</b> <see cref="System.Diagnostics.Process.MainModule"/> needs a handle, so every service
/// Windows itself runs had no path, no signature and therefore a "noteworthy" external connection.
/// The kernel answers by process id without a handle (see <see cref="NativeProcessTable"/>).
///
/// <b>A path is not a verdict.</b> What is returned here is verified like any other image. A process
/// this cannot name keeps no path, and stays noteworthy.
///
/// <b>Process ids are reused.</b> The creation times are read before the connection table and again
/// after the paths. A path is kept only when the id carried the same creation time both times, so
/// the process that owned the socket is the one that was named.
/// </remarks>
internal sealed class ProtectedProcessImages
{
    private const string DevicePrefix = @"\Device\";

    private readonly Func<IReadOnlyDictionary<int, long>> _readStartTimes;
    private readonly Func<int, string?> _readKernelPath;
    private readonly Func<IReadOnlyDictionary<string, string>> _readVolumes;
    private readonly IReadOnlyDictionary<int, long> _startTimesBefore;

    internal ProtectedProcessImages(
        Func<IReadOnlyDictionary<int, long>> readStartTimes,
        Func<int, string?> readKernelPath,
        Func<IReadOnlyDictionary<string, string>> readVolumes)
    {
        _readStartTimes = readStartTimes;
        _readKernelPath = readKernelPath;
        _readVolumes = readVolumes;
        _startTimesBefore = readStartTimes();
    }

    /// <summary>Records which processes exist now. Call it before reading the connection table.</summary>
    public static ProtectedProcessImages Begin() =>
        new(NativeProcessTable.ReadStartTimes, NativeProcessTable.ReadKernelImagePath, VolumeMap.Current);

    /// <summary>The executable of each process that can be named with certainty; others are absent.</summary>
    public IReadOnlyDictionary<int, string> Resolve(IReadOnlyCollection<int> pids)
    {
        var resolved = new Dictionary<int, string>();
        if (pids.Count == 0 || _startTimesBefore.Count == 0)
        {
            return resolved;
        }
        var volumes = _readVolumes();
        foreach (var pid in pids)
        {
            if (ToDrivePath(_readKernelPath(pid), volumes) is { } path)
            {
                resolved[pid] = path;
            }
        }
        var startTimesAfter = _readStartTimes();
        return resolved
            .Where(entry => _startTimesBefore.TryGetValue(entry.Key, out var before)
                && startTimesAfter.TryGetValue(entry.Key, out var after)
                && before == after)
            .ToDictionary(entry => entry.Key, entry => entry.Value);
    }

    /// <summary>
    /// <c>\Device\HarddiskVolume3\Windows\x.exe</c> as <c>C:\Windows\x.exe</c>, or null when the
    /// volume has no drive letter or the path is on a network device, which is never followed.
    /// </summary>
    internal static string? ToDrivePath(string? kernelPath, IReadOnlyDictionary<string, string> volumes)
    {
        if (kernelPath is null || !kernelPath.StartsWith(DevicePrefix, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }
        // The device is exactly one segment. A letter mapped to a directory or a share has a longer
        // target, so it can never match here.
        var end = kernelPath.IndexOf('\\', DevicePrefix.Length);
        return end > 0 && end < kernelPath.Length - 1 && volumes.TryGetValue(kernelPath[..end], out var drive)
            ? drive + kernelPath[end..]
            : null;
    }
}
