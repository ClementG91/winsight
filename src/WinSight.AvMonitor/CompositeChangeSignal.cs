namespace WinSight.AvMonitor;

/// <summary>Several change signals as one: wakes on any of them, observes only while all of them do.</summary>
/// <remarks>
/// The watch loop may slow its poll only when nothing can change unseen. With the consent store frozen on
/// recent Windows builds, its own signal can be armed and never fire, so the live sources' signals have
/// to vouch as well: one part that cannot observe keeps the loop on its fast poll.
/// </remarks>
public sealed class CompositeChangeSignal : IChangeSignal
{
    private readonly IChangeSignal[] _parts;
    private readonly AutoResetEvent _changed = new(false);
    private readonly List<RegisteredWaitHandle> _registrations = [];
    private readonly Lock _gate = new();
    private bool _allStarted;
    private bool _disposed;

    public CompositeChangeSignal(params IChangeSignal[] parts)
    {
        ArgumentNullException.ThrowIfNull(parts);
        _parts = parts;
    }

    public bool IsObserving
    {
        get
        {
            lock (_gate)
            {
                if (_disposed || !_allStarted)
                {
                    return false;
                }
            }
            foreach (var part in _parts)
            {
                try
                {
                    if (!part.IsObserving)
                    {
                        return false;
                    }
                }
                catch (Exception ex) when (ex is not (OutOfMemoryException or StackOverflowException))
                {
                    return false; // a part that cannot answer is not vouching for anything
                }
            }
            return true;
        }
    }

    public WaitHandle? Start()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var started = 0;
            foreach (var part in _parts)
            {
                WaitHandle? handle;
                try
                {
                    handle = part.Start();
                }
                catch (Exception ex) when (ex is not (OutOfMemoryException or StackOverflowException))
                {
                    handle = null; // this part only removes latency; the others still wake the loop
                }
                if (handle is null)
                {
                    continue;
                }
                _registrations.Add(ThreadPool.RegisterWaitForSingleObject(
                    handle, static (state, _) => Forward((AutoResetEvent)state!), _changed,
                    Timeout.Infinite, executeOnlyOnce: false));
                started++;
            }
            _allStarted = started == _parts.Length;
            return started == 0 ? null : _changed;
        }
    }

    private static void Forward(AutoResetEvent changed)
    {
        try
        {
            changed.Set();
        }
        catch (ObjectDisposedException)
        {
            // A part fired while the composite was being disposed: nobody is waiting any more.
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            foreach (var registration in _registrations)
            {
                registration.Unregister(null);
            }
            _registrations.Clear();
        }
        foreach (var part in _parts)
        {
            part.Dispose();
        }
        _changed.Dispose();
    }
}
