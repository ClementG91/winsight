using System.Runtime.CompilerServices;
using WinSight.Persistence;

namespace WinSight.Application;

/// <summary>
/// UI-thread FIFO for unsuppressed arrivals missing from the journal. Ordinary arrivals
/// retain the dashboard's balloon batching policy. No item here acknowledges delivery.
/// </summary>
public sealed class GuardianDecisionQueue
{
    private readonly Queue<PersistenceEvent> _waiting = [];
    private readonly HashSet<PersistenceIdentity> _queued = [];
    // The monitor reuses the event object on retries. Remember it only while it is alive,
    // so "Later" survives retries without suppressing a later reappearance of the same identity.
    private readonly ConditionalWeakTable<PersistenceEvent, object> _routed = new();

    public int Count => _waiting.Count;
    public long OverflowCount { get; private set; }

    /// <summary>True when the decision path handles this event. False requests the usual fallback.</summary>
    public bool Route(PersistenceEvent arrival, bool journaled)
    {
        ArgumentNullException.ThrowIfNull(arrival);
        if (_routed.TryGetValue(arrival, out _))
        {
            return true;
        }
        if (journaled)
        {
            return false;
        }
        if (!_queued.Contains(arrival.Identity))
        {
            if (_waiting.Count >= PersistenceChangeLog.MaxChanges)
            {
                OverflowCount++;
                return false;
            }
            _queued.Add(arrival.Identity);
            _waiting.Enqueue(arrival);
        }
        _routed.Add(arrival, new object());
        return true;
    }

    /// <summary>One attempt per waiting item at most. A failed window cannot starve the next one.</summary>
    public void Drain(int slots, Func<PersistenceEvent, bool> show)
    {
        ArgumentNullException.ThrowIfNull(show);
        for (var remaining = _waiting.Count; remaining > 0 && slots > 0; remaining--)
        {
            // Keep the head in place until the presenter returns, even if it throws.
            var next = _waiting.Peek();
            if (show(next))
            {
                _waiting.Dequeue();
                _queued.Remove(next.Identity);
                slots--;
            }
            else
            {
                _waiting.Enqueue(_waiting.Dequeue());
            }
        }
    }
}
