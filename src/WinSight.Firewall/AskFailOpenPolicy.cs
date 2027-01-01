namespace WinSight.Firewall;

/// <summary>Whether unknown applications are being stopped right now.</summary>
public enum FirewallAskState
{
    /// <summary>Nobody turned Ask on.</summary>
    Off,

    /// <summary>Ask is on, but unknown applications pass because WinSight could not ask safely.</summary>
    Paused,

    /// <summary>Unknown applications are blocked until someone answers.</summary>
    Asking,
}

/// <summary>Why unknown applications pass although Ask is on.</summary>
public enum FirewallAskPause
{
    None,

    /// <summary>Ask was just turned on, or is coming back; the filters are being installed.</summary>
    Starting,

    /// <summary>No dashboard has asked for prompts recently, so nobody could answer.</summary>
    NobodyToAsk,

    /// <summary>Windows no longer reports blocked connections, so nothing could be asked.</summary>
    BlocksNotReported,

    /// <summary>The filters in Windows were not the ones WinSight installed.</summary>
    FiltersNotExact,

    /// <summary>Windows has not said in time which filters it holds. Asking resumes once it does.</summary>
    FiltersNotConfirmed,
}

/// <summary>
/// Ask must never leave a machine offline with nobody able to answer. Any doubt means unknown
/// applications pass again; applications the user blocked stay blocked.
/// </summary>
public static class AskFailOpenPolicy
{
    public static readonly TimeSpan DashboardSilence = TimeSpan.FromSeconds(30);

    public static (FirewallAskState State, FirewallAskPause Pause) Evaluate(
        bool armed,
        DateTimeOffset? lastDashboardContact,
        DateTimeOffset now,
        bool blocksReported,
        bool filtersExact,
        bool filtersConfirmed)
    {
        if (!armed)
        {
            return (FirewallAskState.Off, FirewallAskPause.None);
        }
        if (!filtersExact)
        {
            return (FirewallAskState.Paused, FirewallAskPause.FiltersNotExact);
        }
        if (!filtersConfirmed)
        {
            return (FirewallAskState.Paused, FirewallAskPause.FiltersNotConfirmed);
        }
        if (!blocksReported)
        {
            return (FirewallAskState.Paused, FirewallAskPause.BlocksNotReported);
        }
        // A contact in the future means the clock went back: the silence cannot be measured.
        return lastDashboardContact is { } contact && now >= contact && now - contact < DashboardSilence
            ? (FirewallAskState.Asking, FirewallAskPause.None)
            : (FirewallAskState.Paused, FirewallAskPause.NobodyToAsk);
    }
}
