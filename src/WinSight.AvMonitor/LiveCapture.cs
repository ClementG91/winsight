namespace WinSight.AvMonitor;

/// <summary>One process holding a capture device, as a live source reports it.</summary>
/// <param name="ProcessId">The process the source attributes the use to.</param>
/// <param name="Capturing">
/// True while the process is actually recording or streaming. A camera can be opened without streaming
/// (device enumeration does that every few minutes on an ordinary desktop); only a capture is a use.
/// </param>
public sealed record LiveCaptureSession(int ProcessId, bool Capturing)
{
    /// <summary>
    /// When the process seen started, for a source that keeps what it saw until told otherwise (the
    /// camera monitor). A pid is given to another process once its owner exits, so a kept observation
    /// is named only while the process holding the pid is the one that started then. Null for a source
    /// read afresh each time, whose pid is current by construction.
    /// </summary>
    public ProcessStartBinding? Start { get; init; }
}

/// <summary>The start time of the process a source saw, or why it is not known.</summary>
/// <param name="Ticks">Its creation time as a Windows file time (UTC); null when it could not be read.</param>
public sealed record ProcessStartBinding(long? Ticks);

/// <summary>What a live source saw on one read.</summary>
/// <param name="Sessions">The processes holding the device.</param>
/// <param name="Failed">The source could not look. Never to be read as "nothing in use".</param>
public sealed record LiveCaptureRead(IReadOnlyList<LiveCaptureSession> Sessions, bool Failed = false)
{
    /// <summary>A read that could not be made.</summary>
    public static LiveCaptureRead Unavailable { get; } = new([], Failed: true);
}

/// <summary>
/// A source that says which processes are capturing from a kind of device right now.
/// </summary>
/// <remarks>
/// On Windows 11 builds 26200 and 26300, since the October 2026 cumulative updates, Windows no longer
/// writes the consent store's LastUsedTimeStart/Stop values for any capability; the history moved to a
/// database only SYSTEM can read. A monitor that relied on the consent store alone saw nothing on those
/// builds. The live sources are documented, read-only and need no elevation.
/// </remarks>
public interface ILiveCaptureSource
{
    /// <summary>The device kind this source watches.</summary>
    DeviceKind Kind { get; }

    /// <summary>The store its observations are tagged with.</summary>
    CapabilityStore Store { get; }

    /// <summary>Reads the current holders. Must not throw for an ordinary failure to look: return <see cref="LiveCaptureRead.Unavailable"/>.</summary>
    LiveCaptureRead Read();
}

/// <summary>The identity the consent store would give the app behind a process.</summary>
/// <param name="ImagePath">The full image path of the process.</param>
/// <param name="PackageFamily">The package family name for a Store or MSIX app; null for a desktop app.</param>
public sealed record CaptureProcessIdentity(string ImagePath, string? PackageFamily)
{
    /// <summary>When the process started, as a Windows file time (UTC); null when it could not be read.</summary>
    public long? StartTicks { get; init; }
}

/// <summary>Resolves a process id to the identity the consent store would use for its app.</summary>
public interface ICaptureProcessResolver
{
    /// <summary>The identity, or null when the process has exited or cannot be opened.</summary>
    CaptureProcessIdentity? Resolve(int processId);
}
