using WinSight.AvMonitor;
using WinSight.Response;

namespace WinSight.Application;

/// <summary>A running process matched to a capture-device user, captured as an actionable identity.</summary>
public sealed record CaptureDeviceProcess(ProcessIdentity Identity, string ImagePath);

/// <summary>How confidently a device user was mapped to a process.</summary>
public enum DeviceProcessResolution
{
    /// <summary>Exactly one running process matches; it can be offered for a Block (terminate) decision.</summary>
    Resolved,

    /// <summary>Several processes share the image or the package; the operator picks, none is auto-actioned.</summary>
    Ambiguous,

    /// <summary>
    /// No running process could be identified as the app: it has exited, or none of its processes
    /// could be opened with the minimum right.
    /// </summary>
    NotRunning,
}

/// <summary>The processes (if any) behind a device usage, and how sure the mapping is.</summary>
public sealed record CaptureDeviceProcessMatch(
    DeviceProcessResolution Resolution,
    IReadOnlyList<CaptureDeviceProcess> Processes,
    string Reason);

/// <summary>Enumerates the running processes as (pid, image path), behind an interface for testing.</summary>
public interface IRunningImageSource
{
    IReadOnlyList<RunningImage> All();
}

/// <summary>One running process reduced to what device-user matching needs.</summary>
/// <param name="PackageFamily">
/// The package family name when the process runs with package identity (a Store or MSIX app),
/// otherwise null.
/// </param>
public sealed record RunningImage(int Pid, string ImagePath, string? PackageFamily = null);

/// <summary>
/// Turns "this application used the webcam/microphone" into "these are the processes it is running
/// as, captured as identities we can act on". This is the OverSight-parity step from naming an
/// application to naming a process, so a Block can terminate the right process through the response
/// layer (with the usual revalidation and protected-process refusal).
/// </summary>
/// <remarks>
/// <para>
/// The consent store names a desktop app by its image path and a packaged (Store or MSIX) app by
/// its package family name, so each is matched on that identity: a desktop app by the image path
/// of running processes, a packaged app by the package family each running process carries.
/// </para>
/// <para>
/// A package family comes from the process token, not from a file name or folder, so a look-alike
/// executable outside the package is never taken for the app. Every candidate is then captured
/// afresh and must still have the image path it was enumerated with, so a pid recycled to another
/// program in between is not offered as the device user. Naming the wrong process would be worse
/// than naming none.
/// </para>
/// <para>
/// The identities carry no image hash: naming a process does not need it, and hashing every process
/// of a large package held the live watch for seconds. A caller that acts on one captures it again
/// with the hash first.
/// </para>
/// </remarks>
public sealed class CaptureDeviceProcessLocator
{
    /// <summary>
    /// The Windows permission broker. It runs with the identity of the Store app it serves and can
    /// be running when the app is not, but it is never the app. Only this exact file is left out: other system hosts,
    /// such as <c>backgroundTaskHost.exe</c>, can run the package's own code.
    /// </summary>
    private static readonly string RuntimeBrokerPath =
        Path.Combine(Environment.SystemDirectory, "RuntimeBroker.exe");

    private readonly IRunningImageSource _processes;
    private readonly IProcessInspector _inspector;

    private readonly Func<int, string?> _packageFamilyOf;

    public CaptureDeviceProcessLocator(IRunningImageSource processes, IProcessInspector inspector)
        : this(processes, inspector, ProcessPackageFamily.Of)
    {
    }

    /// <summary>Creates a locator with its own package family lookup, for tests.</summary>
    internal CaptureDeviceProcessLocator(
        IRunningImageSource processes, IProcessInspector inspector, Func<int, string?> packageFamilyOf)
    {
        _processes = processes ?? throw new ArgumentNullException(nameof(processes));
        _inspector = inspector ?? throw new ArgumentNullException(nameof(inspector));
        _packageFamilyOf = packageFamilyOf ?? throw new ArgumentNullException(nameof(packageFamilyOf));
    }

    /// <summary>Finds the running processes behind <paramref name="usage"/>.</summary>
    public CaptureDeviceProcessMatch Locate(DeviceUsage usage)
    {
        ArgumentNullException.ThrowIfNull(usage);
        if (string.IsNullOrWhiteSpace(usage.App))
        {
            return new CaptureDeviceProcessMatch(DeviceProcessResolution.NotRunning, [],
                usage.Packaged ? "no package family recorded" : "no image path recorded");
        }

        // A live source names the process it saw. It is taken only after the same checks the search
        // applies: still running with the image (or package) of the app, so a pid recycled to another
        // program in between falls through to the search instead of being offered as the device user.
        if (usage.ProcessId is { } pid && Confirm(usage, pid) is { } seen)
        {
            return new CaptureDeviceProcessMatch(DeviceProcessResolution.Resolved, [seen],
                "the process a live source saw using the device");
        }

        Func<RunningImage, bool> belongs = usage.Packaged
            ? candidate => string.Equals(candidate.PackageFamily, usage.App, StringComparison.OrdinalIgnoreCase)
                && !string.Equals(candidate.ImagePath, RuntimeBrokerPath, StringComparison.OrdinalIgnoreCase)
            : candidate => string.Equals(candidate.ImagePath, usage.App, StringComparison.OrdinalIgnoreCase);
        var matched = new List<CaptureDeviceProcess>();
        foreach (var candidate in _processes.All())
        {
            if (!belongs(candidate))
            {
                continue;
            }
            var identity = _inspector.Capture(candidate.Pid);
            if (identity is not null
                && string.Equals(
                    identity.ImagePath,
                    candidate.ImagePath,
                    StringComparison.OrdinalIgnoreCase))
            {
                matched.Add(new CaptureDeviceProcess(identity, identity.ImagePath));
            }
        }

        return matched.Count switch
        {
            0 => new CaptureDeviceProcessMatch(DeviceProcessResolution.NotRunning, matched,
                usage.Packaged
                    ? "no running process of this package could be identified"
                    : "the application that used the device is no longer running"),
            1 => new CaptureDeviceProcessMatch(DeviceProcessResolution.Resolved, matched,
                "one running process matches the device user"),
            _ => new CaptureDeviceProcessMatch(DeviceProcessResolution.Ambiguous, matched,
                usage.Packaged
                    ? $"{matched.Count} running processes belong to this package"
                    : $"{matched.Count} running processes share this image"),
        };
    }

    /// <summary>The process with this pid when it is still the app of <paramref name="usage"/>; otherwise null.</summary>
    private CaptureDeviceProcess? Confirm(DeviceUsage usage, int pid)
    {
        var identity = _inspector.Capture(pid);
        if (identity is null || string.IsNullOrEmpty(identity.ImagePath))
        {
            return null;
        }
        var isTheApp = usage.Packaged
            ? string.Equals(_packageFamilyOf(pid), usage.App, StringComparison.OrdinalIgnoreCase)
                && !string.Equals(identity.ImagePath, RuntimeBrokerPath, StringComparison.OrdinalIgnoreCase)
            : string.Equals(identity.ImagePath, usage.App, StringComparison.OrdinalIgnoreCase);
        return isTheApp ? new CaptureDeviceProcess(identity, identity.ImagePath) : null;
    }
}
