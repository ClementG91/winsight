using WinSight.AvMonitor;
using WinSight.NetMonitor;
using WinSight.Response;

namespace WinSight.Application;

/// <summary>One camera/microphone transition, ready to journal and to announce.</summary>
/// <param name="Journal">The entry to record: full path, every candidate process.</param>
/// <param name="AppLabel">The application as a balloon shows it, without its folder.</param>
/// <param name="ProcessLabel">The processes as a balloon shows them, or null when none was named.</param>
public sealed record CaptureDeviceAlert(SecurityAlert Journal, string AppLabel, string? ProcessLabel);

/// <summary>
/// Builds the dashboard's camera/microphone alert, adding what can be known about the application:
/// its readable name and the processes it is running as.
/// </summary>
/// <remarks>
/// Runs on the detection thread, never on the UI thread. Both additions are best effort: the alert is
/// built whether or not they succeed, and a lookup that named nothing says why in the journal instead
/// of leaving a gap that reads as "no process".
/// </remarks>
public sealed class CaptureDeviceAlertComposer
{
    /// <summary>What a balloon has room for; the journal lists them all.</summary>
    private const int BalloonProcesses = 3;

    /// <summary>Far above any real application, and well under the journal's field limit.</summary>
    private const int JournalProcesses = 100;

    private readonly Func<DeviceUsage, CaptureDeviceProcessMatch> _locate;
    private readonly PackageNameResolver _names;

    public CaptureDeviceAlertComposer(
        Func<DeviceUsage, CaptureDeviceProcessMatch> locate,
        PackageNameResolver names)
    {
        _locate = locate ?? throw new ArgumentNullException(nameof(locate));
        _names = names ?? throw new ArgumentNullException(nameof(names));
    }

    public static CaptureDeviceAlertComposer CreateDefault() => new(
        new CaptureDeviceProcessLocator(new RunningImageSource(), new Win32ProcessInspector()).Locate,
        new PackageNameResolver(new InstalledPackageNameSource()));

    /// <param name="deviceEvent">What the watch saw.</param>
    /// <param name="when">When it saw it.</param>
    /// <param name="allowedBy">The rule that silences this alert; the journal names it.</param>
    public CaptureDeviceAlert Compose(DeviceEvent deviceEvent, DateTimeOffset when, ResponseRule? allowedBy = null)
    {
        ArgumentNullException.ThrowIfNull(deviceEvent);
        var usage = deviceEvent.Usage;
        var appName = _names.NameOf(usage);
        // Released: the process may already be gone, and the activation entry named it.
        var match = deviceEvent.Kind == AvEventKind.Activated ? Locate(usage) : null;
        var named = match is { Processes.Count: > 0 };
        var detail = new CameraMicJournalDetail(
            usage.App,
            appName,
            named ? ProcessList(match!.Processes, JournalProcesses) : null,
            named ? null : match?.Reason,
            allowedBy?.Id.ToString());
        return new CaptureDeviceAlert(
            new SecurityAlert(
                when, CameraMicJournalDetail.Source, $"{usage.Kind}{deviceEvent.Kind}", detail.Format()),
            AvPresenter.Label(AvPresenter.DisplayName(usage), appName),
            named ? ProcessList(match!.Processes, BalloonProcesses) : null);
    }

    private CaptureDeviceProcessMatch Locate(DeviceUsage usage)
    {
        try
        {
            return _locate(usage);
        }
        catch (Exception ex) when (!EtwFailure.IsCatastrophic(ex))
        {
            return new CaptureDeviceProcessMatch(
                DeviceProcessResolution.NotRunning, [], "the process lookup failed");
        }
    }

    /// <summary>
    /// <c>chrome.exe (pid 10, 30), helper.exe (pid 20)</c>. Every candidate up to
    /// <paramref name="limit"/>, then how many more there are.
    /// </summary>
    public static string ProcessList(IReadOnlyList<CaptureDeviceProcess> processes, int limit)
    {
        var listed = processes
            .Select(process => (Name: Path.GetFileName(process.ImagePath), process.Identity.Pid))
            .OrderBy(process => process.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(process => process.Pid)
            .Take(limit)
            .GroupBy(process => process.Name, StringComparer.OrdinalIgnoreCase)
            .Select(group => $"{group.Key} (pid {string.Join(", ", group.Select(process => process.Pid))})");
        var more = processes.Count - limit;
        return string.Join(", ", listed) + (more > 0 ? $" +{more}" : string.Empty);
    }
}
