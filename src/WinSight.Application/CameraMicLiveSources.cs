using WinSight.AvMonitor;
using WinSight.Core;
using WinSight.Response;

namespace WinSight.Application;

/// <summary>
/// The production camera/microphone sources: the Windows consent store for history, Core Audio sessions
/// and the Media Foundation camera monitor for what is capturing now.
/// </summary>
/// <remarks>
/// On Windows 11 builds 26200 and 26300 the consent store stopped being written in October 2026, and a
/// monitor reading only it saw nothing. The live sources are documented, read-only and unelevated. The
/// camera monitor runs for as long as this object lives, so one instance is kept per watch.
/// </remarks>
public sealed class CameraMicLiveSources : IDisposable
{
    /// <summary>Webcam and microphone in HKCU and HKLM, plus the microphone sessions and the camera monitor.</summary>
    public const int Surfaces = 6;

    /// <summary>How long a one-shot read waits for the camera monitor's first report.</summary>
    public static readonly TimeSpan CameraSettle = TimeSpan.FromSeconds(1.5);

    private readonly CameraSensorActivitySource _camera;

    public CameraMicLiveSources()
    {
        var inspector = new Win32ProcessInspector();
        // The camera monitor keeps a report until the next one; each process it names is bound to its
        // start time when seen, so a pid given to another process meanwhile is not taken for it.
        _camera = new CameraSensorActivitySource(pid => inspector.Capture(pid)?.StartTimestampUtcTicks);
        Reader = new CompositeCapabilityAccessReader(
            new CapabilityAccessReader(),
            new LiveCaptureReader([new AudioCaptureSessionSource(), _camera], new Win32CaptureProcessResolver(inspector)));
    }

    /// <summary>The consent store and the live sources, read as one. Reuse it across reads.</summary>
    public ICapabilityAccessReader Reader { get; }

    /// <summary>A fresh wake source for one watch run: consent store, microphone sessions and camera reports.</summary>
    public IChangeSignal CreateChangeSignal() =>
        new CompositeChangeSignal(new ConsentStoreChangeSignal(), new AudioSessionChangeSignal(), _camera.CreateChangeSignal());

    /// <summary>One read for a report that looks once: the camera monitor is given a moment to report first.</summary>
    public AcquisitionSnapshot<DeviceUsage> ReadOnce()
    {
        if (_camera.Start())
        {
            _camera.WaitForReport(CameraSettle);
        }
        return Reader.ReadWithCoverage();
    }

    public void Dispose() => _camera.Dispose();
}

/// <summary>Resolves a pid to the image path and package family the consent store would use for its app.</summary>
public sealed class Win32CaptureProcessResolver : ICaptureProcessResolver
{
    private readonly IProcessInspector _inspector;

    public Win32CaptureProcessResolver(IProcessInspector? inspector = null) =>
        _inspector = inspector ?? new Win32ProcessInspector();

    public CaptureProcessIdentity? Resolve(int processId)
    {
        if (processId <= 0)
        {
            return null; // no single owner (a shared session) or the idle process
        }
        var identity = _inspector.Capture(processId);
        if (identity is null || string.IsNullOrEmpty(identity.ImagePath))
        {
            return null;
        }
        var family = ProcessPackageFamily.Of(processId);
        // The package is read in a second call: it belongs to this process only if the pid still names
        // the process that started then.
        return _inspector.Capture(processId)?.StartTimestampUtcTicks == identity.StartTimestampUtcTicks
            ? new CaptureProcessIdentity(identity.ImagePath, family) { StartTicks = identity.StartTimestampUtcTicks }
            : null;
    }
}
