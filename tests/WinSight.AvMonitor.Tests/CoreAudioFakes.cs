using static WinSight.AvMonitor.CoreAudioInterop;

namespace WinSight.AvMonitor.Tests;

/// <summary>
/// Managed stand-ins for the Core Audio session objects, so the microphone source and its change signal
/// run their real logic without an audio device. Each call returns the HRESULT the test gave it.
/// </summary>
internal static class CoreAudioFakes
{
    internal const int EFail = unchecked((int)0x80004005);
    private const int ENotImpl = unchecked((int)0x80004001);
    private const int SFalse = 1;

    internal sealed class Endpoint : IAudioSessionManager2
    {
        private readonly Lock _gate = new();
        private readonly List<Session> _sessions = [];
        private IAudioSessionNotification? _registered;
        private int _unregistrations;

        public Endpoint(params Session[] sessions) => _sessions.AddRange(sessions);

        public int EnumeratorResult { get; init; }

        public IAudioSessionNotification? Registered
        {
            get { lock (_gate) { return _registered; } }
        }

        public int Unregistrations
        {
            get { lock (_gate) { return _unregistrations; } }
        }

        public void Add(Session session)
        {
            lock (_gate)
            {
                _sessions.Add(session);
            }
        }

        public void Remove(Session session)
        {
            lock (_gate)
            {
                _sessions.Remove(session);
            }
        }

        public int GetAudioSessionControl(IntPtr sessionGuid, int flags, out IntPtr control)
        {
            control = IntPtr.Zero;
            return ENotImpl;
        }

        public int GetSimpleAudioVolume(IntPtr sessionGuid, int flags, out IntPtr volume)
        {
            volume = IntPtr.Zero;
            return ENotImpl;
        }

        public int GetSessionEnumerator(out IAudioSessionEnumerator sessions)
        {
            lock (_gate)
            {
                sessions = new Enumerator([.. _sessions]);
            }
            return EnumeratorResult;
        }

        public int RegisterSessionNotification(IAudioSessionNotification notification)
        {
            lock (_gate)
            {
                _registered = notification;
            }
            return 0;
        }

        public int UnregisterSessionNotification(IAudioSessionNotification notification)
        {
            lock (_gate)
            {
                _registered = null;
                _unregistrations++;
            }
            return 0;
        }
    }

    private sealed class Enumerator(IReadOnlyList<Session> sessions) : IAudioSessionEnumerator
    {
        public int GetCount(out int count)
        {
            count = sessions.Count;
            return 0;
        }

        public int GetSession(int index, out IAudioSessionControl2 session)
        {
            session = sessions[index];
            return 0;
        }
    }

    internal sealed class Session(string instance, int processId, bool active = true) : IAudioSessionControl2
    {
        private readonly Lock _gate = new();
        private IAudioSessionEvents? _registered;
        private int _unregistrations;

        public bool SystemSounds { get; init; }

        public int StateResult { get; init; }

        public int ProcessIdResult { get; init; }

        public int InstanceResult { get; init; }

        public int RegisterResult { get; init; }

        public bool ThrowsOnUnregister { get; init; }

        public IAudioSessionEvents? Registered
        {
            get { lock (_gate) { return _registered; } }
        }

        public int Unregistrations
        {
            get { lock (_gate) { return _unregistrations; } }
        }

        public int GetState(out int state)
        {
            state = active ? AudioSessionStateActive : 0;
            return StateResult;
        }

        public int GetDisplayName(out IntPtr name)
        {
            name = IntPtr.Zero;
            return ENotImpl;
        }

        public int SetDisplayName(IntPtr name, IntPtr eventContext) => ENotImpl;

        public int GetIconPath(out IntPtr path)
        {
            path = IntPtr.Zero;
            return ENotImpl;
        }

        public int SetIconPath(IntPtr path, IntPtr eventContext) => ENotImpl;

        public int GetGroupingParam(out Guid grouping)
        {
            grouping = Guid.Empty;
            return ENotImpl;
        }

        public int SetGroupingParam(IntPtr grouping, IntPtr eventContext) => ENotImpl;

        public int RegisterAudioSessionNotification(IAudioSessionEvents events)
        {
            if (RegisterResult >= 0)
            {
                lock (_gate)
                {
                    _registered = events;
                }
            }
            return RegisterResult;
        }

        public int UnregisterAudioSessionNotification(IAudioSessionEvents events)
        {
            lock (_gate)
            {
                _registered = null;
                _unregistrations++;
            }
            if (ThrowsOnUnregister)
            {
                throw new CoreAudioCallException(EFail); // gone with its stream
            }
            return 0;
        }

        public int GetSessionIdentifier(out IntPtr id)
        {
            id = IntPtr.Zero;
            return ENotImpl;
        }

        public int GetSessionInstanceIdentifier(out string id)
        {
            id = instance;
            return InstanceResult;
        }

        public int GetProcessId(out uint id)
        {
            id = unchecked((uint)processId);
            return ProcessIdResult;
        }

        public int IsSystemSoundsSession() => SystemSounds ? 0 : SFalse;
    }

    /// <summary>Waits for a condition another thread makes true; false when it never does.</summary>
    internal static bool Eventually(Func<bool> condition)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(10);
        while (DateTime.UtcNow < deadline)
        {
            if (condition())
            {
                return true;
            }
            Thread.Sleep(10);
        }
        return condition();
    }
}
