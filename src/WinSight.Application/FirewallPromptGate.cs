using WinSight.Firewall;

namespace WinSight.Application;

/// <summary>
/// Keeps firewall windows few: one per application, and never a pile. The others wait in the list of
/// the outbound firewall page.
/// </summary>
public sealed class FirewallPromptGate
{
    public const int MaxOpen = 3;

    /// <summary>How long a window closed without an answer stays away.</summary>
    public static readonly TimeSpan Quiet = TimeSpan.FromMinutes(5);

    /// <summary>The service lets unknown applications pass after 30 seconds without being asked.</summary>
    public static readonly TimeSpan PollWhileOn = TimeSpan.FromSeconds(2);
    public static readonly TimeSpan PollWhileOff = TimeSpan.FromSeconds(15);

    private readonly HashSet<Guid> _open = [];
    private readonly Dictionary<Guid, (DateTimeOffset At, int Attempts)> _closed = [];

    /// <summary>How long to wait before asking the service again.</summary>
    public static TimeSpan NextPoll(FirewallAskView? view) =>
        view is { State: not FirewallAskState.Off } ? PollWhileOn : PollWhileOff;

    /// <summary>The prompts that deserve a window now, oldest first. They count as open from here on.</summary>
    public IReadOnlyList<FirewallPrompt> TakeNext(IReadOnlyList<FirewallPrompt> prompts, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(prompts);
        var waiting = prompts.Select(prompt => prompt.Ticket).ToHashSet();
        foreach (var gone in _closed.Keys.Where(ticket => !waiting.Contains(ticket)).ToArray())
        {
            _closed.Remove(gone);
        }
        var next = prompts
            .Where(prompt => !_open.Contains(prompt.Ticket) && !IsQuiet(prompt, now))
            .Take(Math.Max(0, MaxOpen - _open.Count))
            .ToArray();
        _open.UnionWith(next.Select(prompt => prompt.Ticket));
        return next;
    }

    public void Closed(Guid ticket, int attempts, DateTimeOffset now)
    {
        _open.Remove(ticket);
        _closed[ticket] = (now, attempts);
    }

    /// <summary>An application that stopped trying is not shown again: nobody is waiting for it.</summary>
    private bool IsQuiet(FirewallPrompt prompt, DateTimeOffset now) =>
        _closed.TryGetValue(prompt.Ticket, out var closed)
        && (now - closed.At < Quiet || prompt.Attempts <= closed.Attempts);
}
