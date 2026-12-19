using static WinSight.AvMonitor.CoreAudioInterop;

namespace WinSight.AvMonitor;

/// <summary>
/// Which processes are recording from a microphone now, from the Core Audio session of every active
/// capture endpoint. Documented, read-only and available without elevation.
/// </summary>
/// <remarks>
/// <para>Measured on Windows 11 build 26300: a 2 s waveIn capture showed as an active session owned by the
/// capturing process, and as inactive once it stopped, while the consent store recorded nothing.</para>
/// <para>The system sounds session is not a use and is left out. A capture in exclusive mode has a
/// session too: measured on the same build, one that locked the microphone against other recorders was seen
/// with its process.</para>
/// </remarks>
public sealed class AudioCaptureSessionSource : ILiveCaptureSource
{
    private readonly Func<List<(string Id, IAudioSessionManager2 Manager)>> _endpoints;

    public AudioCaptureSessionSource()
        : this(CaptureSessionManagers)
    {
    }

    /// <summary>A source over the given capture endpoints, for tests: Core Audio is never touched.</summary>
    internal AudioCaptureSessionSource(Func<List<(string Id, IAudioSessionManager2 Manager)>> endpoints) =>
        _endpoints = endpoints;

    public DeviceKind Kind => DeviceKind.Microphone;

    public CapabilityStore Store => CapabilityStore.AudioSession;

    public LiveCaptureRead Read()
    {
        List<(string Id, IAudioSessionManager2 Manager)>? managers = null;
        try
        {
            managers = _endpoints();
            var sessions = new List<LiveCaptureSession>();
            foreach (var (_, manager) in managers)
            {
                ReadSessions(manager, sessions);
            }
            return new LiveCaptureRead(sessions);
        }
        catch (Exception ex) when (IsFailure(ex))
        {
            return LiveCaptureRead.Unavailable;
        }
        finally
        {
            foreach (var (_, manager) in managers ?? [])
            {
                Release(manager);
            }
        }
    }

    private static void ReadSessions(IAudioSessionManager2 manager, List<LiveCaptureSession> sessions)
    {
        IAudioSessionEnumerator? enumerator = null;
        try
        {
            Check(manager.GetSessionEnumerator(out enumerator));
            Check(enumerator.GetCount(out var count));
            for (var i = 0; i < count; i++)
            {
                IAudioSessionControl2? session = null;
                try
                {
                    Check(enumerator.GetSession(i, out session));
                    if (session.IsSystemSoundsSession() == SOk)
                    {
                        continue;
                    }
                    Check(session.GetState(out var state));
                    // A session shared by several processes returns a success code with no single owner;
                    // its pid is then not attributable and resolves to an unidentified process.
                    var hr = session.GetProcessId(out var processId);
                    Check(hr);
                    var owner = hr == AudclntSNoSingleProcess ? 0 : unchecked((int)processId);
                    sessions.Add(new LiveCaptureSession(owner, state == AudioSessionStateActive));
                }
                finally
                {
                    Release(session);
                }
            }
        }
        finally
        {
            Release(enumerator);
        }
    }
}
