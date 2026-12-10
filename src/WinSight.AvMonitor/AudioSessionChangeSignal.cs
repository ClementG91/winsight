using System.Runtime.InteropServices;

using static WinSight.AvMonitor.CoreAudioInterop;

namespace WinSight.AvMonitor;

/// <summary>
/// Wakes the camera/mic watch the moment a microphone capture session appears, starts or stops, so the
/// loop keeps its slow fallback poll on Windows builds whose consent store no longer changes.
/// </summary>
/// <remarks>
/// <para>Every registration and release happens on one dedicated MTA thread, never inside a Core Audio
/// callback: the callbacks only set events. A new session is registered for its state changes by that
/// thread, woken by the session-created notification. A capture endpoint plugged in later is found by a
/// rescan every 30 seconds; the watch's own reads see it at once, only its wake-up waits for the rescan.</para>
/// <para>Read-only: the notifications report state, nothing is set on any device or session.</para>
/// </remarks>
public sealed class AudioSessionChangeSignal : IChangeSignal
{
    private static readonly TimeSpan DefaultEndpointRescan = TimeSpan.FromSeconds(30);

    private readonly Func<List<(string Id, IAudioSessionManager2 Manager)>> _endpoints;
    private readonly TimeSpan _endpointRescan;
    private readonly AutoResetEvent _changed = new(false);
    private readonly AutoResetEvent _rescan = new(false);
    private readonly ManualResetEvent _stop = new(false);
    private readonly ManualResetEvent _armedOnce = new(false);
    private readonly Sink _sink;
    private Thread? _worker;
    private volatile bool _observing;
    private bool _disposed;

    public AudioSessionChangeSignal()
        : this(CaptureSessionManagers, DefaultEndpointRescan)
    {
    }

    /// <summary>A signal over the given capture endpoints, for tests: Core Audio is never touched.</summary>
    internal AudioSessionChangeSignal(
        Func<List<(string Id, IAudioSessionManager2 Manager)>> endpoints, TimeSpan endpointRescan)
    {
        _endpoints = endpoints;
        _endpointRescan = endpointRescan;
        _sink = new Sink(_changed, _rescan);
    }

    public bool IsObserving => _observing && !Volatile.Read(ref _disposed);

    public WaitHandle? Start()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_worker is null)
        {
            var worker = new Thread(Run) { IsBackground = true, Name = "winsight-audio-sessions" };
            worker.SetApartmentState(ApartmentState.MTA);
            _worker = worker;
            worker.Start();
            // Give the first arming a moment, so the first wait already knows whether it may be slow.
            _armedOnce.WaitOne(TimeSpan.FromSeconds(2));
        }
        return _changed;
    }

    private void Run()
    {
        var endpoints = new Dictionary<string, IAudioSessionManager2>(StringComparer.Ordinal);
        var sessions = new Dictionary<string, IAudioSessionControl2>(StringComparer.Ordinal);
        try
        {
            while (true)
            {
                try
                {
                    Arm(endpoints, sessions);
                    _observing = true;
                }
                catch (Exception ex) when (IsFailure(ex))
                {
                    _observing = false;
                    Disarm(endpoints, sessions);
                }
                _armedOnce.Set();
                if (WaitHandle.WaitAny([_stop, _rescan], _endpointRescan) == 0)
                {
                    return;
                }
            }
        }
        catch (Exception)
        {
            // Last resort: an exception leaving this thread would end the dashboard or the MCP server.
            // The signal stops vouching (IsObserving false) and the watch loop goes back to its 1 s poll.
        }
        finally
        {
            _observing = false;
            Disarm(endpoints, sessions);
        }
    }

    /// <summary>Registers for new sessions on every active capture endpoint and for state changes on each session.</summary>
    private void Arm(Dictionary<string, IAudioSessionManager2> endpoints, Dictionary<string, IAudioSessionControl2> sessions)
    {
        var current = _endpoints();
        var currentIds = current.Select(c => c.Id).ToHashSet(StringComparer.Ordinal);
        if (!currentIds.SetEquals(endpoints.Keys))
        {
            // The endpoint set changed: start over rather than track which registration belongs where.
            Disarm(endpoints, sessions);
            _changed.Set();
        }
        var pending = new Queue<(string Id, IAudioSessionManager2 Manager)>(current);
        try
        {
            while (pending.TryPeek(out var next))
            {
                var (id, manager) = next;
                if (endpoints.ContainsKey(id))
                {
                    pending.Dequeue();
                    Release(manager);
                    continue;
                }
                // The session enumerator has to be obtained once before the session-created notification works.
                Check(manager.GetSessionEnumerator(out var first));
                Release(first);
                Check(manager.RegisterSessionNotification(_sink));
                endpoints[id] = manager;
                pending.Dequeue();
            }
        }
        finally
        {
            foreach (var (_, manager) in pending)
            {
                Release(manager); // not armed: the failure is reported by the caller
            }
        }
        var present = new HashSet<string>(StringComparer.Ordinal);
        var added = false;
        foreach (var manager in endpoints.Values)
        {
            added |= ArmSessions(manager, sessions, present);
        }
        Prune(sessions, present);
        if (added)
        {
            // A session created and started before its state notification was registered sends no
            // OnStateChanged; read once more now that it is observed.
            _changed.Set();
        }
    }

    /// <summary>Unregisters and releases the sessions no endpoint lists any more.</summary>
    private void Prune(Dictionary<string, IAudioSessionControl2> sessions, HashSet<string> present)
    {
        foreach (var instance in sessions.Keys.Where(id => !present.Contains(id)).ToList())
        {
            var session = sessions[instance];
            sessions.Remove(instance);
            try
            {
                session.UnregisterAudioSessionNotification(_sink);
            }
            catch (Exception ex) when (IsFailure(ex))
            {
                // Already gone with its stream.
            }
            Release(session);
        }
    }

    /// <summary>Registers for state changes on the endpoint's new sessions. Returns true when one was added.</summary>
    private bool ArmSessions(
        IAudioSessionManager2 manager, Dictionary<string, IAudioSessionControl2> sessions, HashSet<string> present)
    {
        var added = false;
        Check(manager.GetSessionEnumerator(out var enumerator));
        try
        {
            Check(enumerator.GetCount(out var count));
            for (var i = 0; i < count; i++)
            {
                Check(enumerator.GetSession(i, out var session));
                if (session.GetSessionInstanceIdentifier(out var instance) < 0)
                {
                    Release(session);
                    continue;
                }
                present.Add(instance);
                if (sessions.ContainsKey(instance))
                {
                    Release(session);
                    continue;
                }
                var hr = session.RegisterAudioSessionNotification(_sink);
                if (hr < 0)
                {
                    Release(session);
                    Check(hr); // a session that cannot be observed means the signal cannot vouch
                }
                sessions[instance] = session;
                added = true;
            }
        }
        finally
        {
            Release(enumerator);
        }
        return added;
    }

    private void Disarm(Dictionary<string, IAudioSessionManager2> endpoints, Dictionary<string, IAudioSessionControl2> sessions)
    {
        foreach (var session in sessions.Values)
        {
            try
            {
                session.UnregisterAudioSessionNotification(_sink);
            }
            catch (Exception ex) when (IsFailure(ex))
            {
                // The session is already gone with its endpoint.
            }
            Release(session);
        }
        sessions.Clear();
        foreach (var manager in endpoints.Values)
        {
            try
            {
                manager.UnregisterSessionNotification(_sink);
            }
            catch (Exception ex) when (IsFailure(ex))
            {
                // The endpoint is already gone.
            }
            Release(manager);
        }
        endpoints.Clear();
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }
        Volatile.Write(ref _disposed, true);
        _stop.Set();
        if (_worker is { } worker && !worker.Join(TimeSpan.FromSeconds(5)))
        {
            return; // the worker still holds the events; leave them to the finalizer rather than fault it
        }
        _changed.Dispose();
        _rescan.Dispose();
        _stop.Dispose();
        _armedOnce.Dispose();
    }

    /// <summary>The COM callback object. Its methods only set events: no Core Audio call is made from a callback.</summary>
    [ComVisible(true)]
    private sealed class Sink(AutoResetEvent changed, AutoResetEvent rescan) : IAudioSessionNotification, IAudioSessionEvents
    {
        public int OnSessionCreated(IntPtr newSession)
        {
            Set(changed);
            Set(rescan);
            return SOk;
        }

        public int OnStateChanged(int newState)
        {
            Set(changed);
            return SOk;
        }

        public int OnSessionDisconnected(int disconnectReason)
        {
            Set(changed);
            Set(rescan);
            return SOk;
        }

        public int OnDisplayNameChanged(IntPtr newDisplayName, IntPtr eventContext) => SOk;

        public int OnIconPathChanged(IntPtr newIconPath, IntPtr eventContext) => SOk;

        public int OnSimpleVolumeChanged(float newVolume, int newMute, IntPtr eventContext) => SOk;

        public int OnChannelVolumeChanged(uint channelCount, IntPtr newChannelVolumes, uint changedChannel, IntPtr eventContext) => SOk;

        public int OnGroupingParamChanged(IntPtr newGroupingParam, IntPtr eventContext) => SOk;

        private static void Set(AutoResetEvent signal)
        {
            try
            {
                signal.Set();
            }
            catch (ObjectDisposedException)
            {
                // A late callback after disposal: nobody is waiting any more.
            }
        }
    }
}
