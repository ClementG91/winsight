namespace WinSight.Firewall;

/// <summary>What the user answers about one blocked application.</summary>
public enum FirewallAnswer
{
    AllowUntilRestart,
    BlockUntilRestart,
    AllowAlways,
    BlockAlways,
}

/// <summary>An unknown application that was just blocked and is waiting for an answer.</summary>
/// <param name="Ticket">
/// Issued by the service. An answer carries it instead of a path, so a caller can only decide about
/// an application the service really saw.
/// </param>
public sealed record FirewallPrompt(
    Guid Ticket,
    string ExecutablePath,
    string Remote,
    DateTimeOffset FirstSeenUtc,
    int Attempts);

/// <summary>
/// Shared by the pipe, which lists and answers prompts, and by the service loop, which fills them
/// and decides whether asking is still safe. In memory only: a restart forgets everything.
/// </summary>
public sealed class AskMonitor
{
    /// <summary>Each distinct program costs one entry, so a program that renames itself must not grow it.</summary>
    public const int MaxPrompts = 32;

    private readonly object _gate = new();
    private readonly Dictionary<string, FirewallPrompt> _prompts = new(StringComparer.OrdinalIgnoreCase);
    private readonly TimeProvider _time;
    private DateTimeOffset? _lastContact;
    private bool _blocksReported;
    private bool _filtersExact = true;
    private bool _filtersConfirmed = true;
    private int _unshown;

    public AskMonitor(TimeProvider? time = null) => _time = time ?? TimeProvider.System;

    /// <summary>Blocked connections nobody could be asked about: no usable path, or too many at once.</summary>
    public int UnshownBlocks
    {
        get { lock (_gate) return _unshown; }
    }

    public (FirewallAskState State, FirewallAskPause Pause) Evaluate(bool armed)
    {
        lock (_gate)
        {
            return AskFailOpenPolicy.Evaluate(
                armed, _lastContact, _time.GetUtcNow(), _blocksReported, _filtersExact, _filtersConfirmed);
        }
    }

    /// <summary>A dashboard asked for the prompts, so somebody can answer.</summary>
    public void NoteDashboard()
    {
        lock (_gate) _lastContact = _time.GetUtcNow();
    }

    public void SetBlocksReported(bool reported)
    {
        lock (_gate) _blocksReported = reported;
    }

    /// <summary>Stays false until the user arms Ask again: a filter set that drifted once is not retried.</summary>
    public void SetFiltersExact(bool exact)
    {
        lock (_gate) _filtersExact = exact;
    }

    /// <summary>
    /// Whether Windows still says which filters it holds. Unlike a set that was changed, silence
    /// ends by itself, so asking resumes with the next answer.
    /// </summary>
    public bool FiltersConfirmed
    {
        get { lock (_gate) return _filtersConfirmed; }
        set { lock (_gate) _filtersConfirmed = value; }
    }

    /// <summary>Records a blocked connection. False when it could not be added to the prompts.</summary>
    public bool Observe(string executablePath, string remote)
    {
        var path = OutboundPolicyEvaluator.CanonicalPath(executablePath);
        lock (_gate)
        {
            if (_prompts.TryGetValue(path, out var known))
            {
                _prompts[path] = known with
                {
                    Attempts = known.Attempts == int.MaxValue ? int.MaxValue : known.Attempts + 1,
                };
                return true;
            }
            if (_prompts.Count >= MaxPrompts)
            {
                CountUnshown(1);
                return false;
            }
            _prompts[path] = new FirewallPrompt(Guid.NewGuid(), path, remote, _time.GetUtcNow(), 1);
            return true;
        }
    }

    public void RecordUnshown(int count = 1)
    {
        lock (_gate) CountUnshown(count);
    }

    /// <summary>The prompts waiting, oldest first, so an answer never reorders the others.</summary>
    public IReadOnlyList<FirewallPrompt> Prompts()
    {
        lock (_gate)
        {
            return [.. _prompts.Values
                .OrderBy(prompt => prompt.FirstSeenUtc)
                .ThenBy(prompt => prompt.ExecutablePath, StringComparer.OrdinalIgnoreCase)];
        }
    }

    public FirewallPrompt? Find(Guid ticket)
    {
        lock (_gate) return _prompts.Values.FirstOrDefault(prompt => prompt.Ticket == ticket);
    }

    /// <summary>Removes the prompt once the application has a rule, whoever made it.</summary>
    public void Resolve(string executablePath)
    {
        var path = OutboundPolicyEvaluator.CanonicalPath(executablePath);
        lock (_gate) _prompts.Remove(path);
    }

    public void Clear()
    {
        lock (_gate) _prompts.Clear();
    }

    private void CountUnshown(int count) =>
        _unshown = (int)Math.Min(int.MaxValue, (long)_unshown + Math.Max(0, count));
}
