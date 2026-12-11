namespace WinSight.AvMonitor;

/// <summary>Where an observation of a capture device came from.</summary>
public enum CapabilityStore
{
    /// <summary>The CapabilityAccessManager consent store of the signed-in user (HKCU).</summary>
    CurrentUser,

    /// <summary>The machine-wide CapabilityAccessManager consent store (HKLM).</summary>
    LocalMachine,

    /// <summary>A live Core Audio capture session: the process is recording from a microphone now.</summary>
    AudioSession,

    /// <summary>A live Media Foundation sensor report: the process is streaming from a camera now.</summary>
    CameraSensor,
}

/// <summary>What a <see cref="CapabilityStore"/> is.</summary>
public static class CapabilityStores
{
    /// <summary>
    /// True for the Windows consent store, which keeps a start/stop history; false for the live sources,
    /// which only say what is capturing right now.
    /// </summary>
    public static bool IsConsentStore(this CapabilityStore store) =>
        store is CapabilityStore.CurrentUser or CapabilityStore.LocalMachine;
}

/// <summary>A privacy-sensitive capture device WinSight watches.</summary>
public enum DeviceKind
{
    Webcam,
    Microphone,
}

/// <summary>
/// One application's recorded use of a capture device, as Windows tracks it in the
/// CapabilityAccessManager. <see cref="Active"/> means the device is in use RIGHT NOW
/// by this app (a start with no matching stop), the OverSight-style "you're being
/// watched/heard" signal.
/// </summary>
/// <param name="Kind">Webcam or microphone.</param>
/// <param name="App">The app: a packaged app id, or a resolved desktop exe path.</param>
/// <param name="Packaged">True for a Store/packaged app, false for a desktop exe.</param>
/// <param name="LastStart">When the app last began using the device (UTC), if known.</param>
/// <param name="LastStop">When it last stopped (UTC); null while still in use.</param>
/// <param name="Active">True when the device is currently in use by this app.</param>
public sealed record DeviceUsage(
    DeviceKind Kind,
    string App,
    bool Packaged,
    DateTime? LastStart,
    DateTime? LastStop,
    bool Active)
{
    /// <summary>The consent store this observation was read from; null when the reader does not say.</summary>
    public CapabilityStore? Store { get; init; }

    /// <summary>
    /// The one process a live source saw capturing, when exactly one was seen. The consent store never
    /// knows it; null there and whenever several processes of the app capture at once.
    /// </summary>
    public int? ProcessId { get; init; }
}
