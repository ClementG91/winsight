using WinSight.Core;

namespace WinSight.NetUsage;

/// <summary>Bytes in each direction.</summary>
public readonly record struct UsageAmount(ulong Received, ulong Sent)
{
    public ulong Total => Received + Sent;

    public static UsageAmount operator +(UsageAmount left, UsageAmount right) => Add(left, right);

    public static UsageAmount Add(UsageAmount left, UsageAmount right) =>
        new(left.Received + right.Received, left.Sent + right.Sent);
}

/// <summary>What Windows attributed traffic to, judged from the identifier alone.</summary>
public enum UsageAppKind
{
    /// <summary>An executable, named by its kernel path.</summary>
    Executable,

    /// <summary>Anything Windows names without a path: a Store package, for instance.</summary>
    Named,

    /// <summary>The Windows kernel.</summary>
    System,

    /// <summary>Traffic Windows counted without naming anything.</summary>
    Unattributed,
}

/// <summary>One application's traffic over a period.</summary>
/// <param name="Id">The identifier exactly as Windows gave it; empty when it named nothing.</param>
/// <param name="Kind">What that identifier is.</param>
/// <param name="Path">The drive path of an executable, or null when its volume has no letter.</param>
/// <param name="Amount">The traffic over the whole period.</param>
public sealed record AppUsage(string Id, UsageAppKind Kind, string? Path, UsageAmount Amount);

/// <summary>The traffic of one slice of a period.</summary>
public sealed record UsagePoint(UsageBucket Bucket, UsageAmount Amount);

/// <summary>Traffic per application and over time, for one period.</summary>
/// <param name="Period">What was asked.</param>
/// <param name="Apps">Largest first. Its unreadable sources are connections left out of everything here.</param>
/// <param name="Timeline">One point per slice of the period, all applications together.</param>
public sealed record NetworkUsageHistory(
    UsagePeriod Period,
    AcquisitionSnapshot<AppUsage> Apps,
    IReadOnlyList<UsagePoint> Timeline)
{
    /// <summary>The connections that carried something, kept so a later question skips the idle ones.</summary>
    internal IReadOnlyList<INetworkUsageConnection> Active { get; init; } = [];

    /// <summary>
    /// The connections that carried at least a hundredth of everything. More than one is worth saying:
    /// a VPN is a connection of its own, so its traffic is counted once for the application and once
    /// for the VPN program that carried it. Virtual switches see a few stray bytes, hence the share.
    /// </summary>
    public int ConnectionsWithTraffic { get; internal init; }
}

/// <summary>Every application's traffic over time.</summary>
public sealed class AppTimelines
{
    private readonly UsagePeriod _period;
    private readonly IReadOnlyList<IReadOnlyDictionary<string, UsageAmount>> _bySlice;

    internal AppTimelines(
        UsagePeriod period,
        IReadOnlyList<IReadOnlyDictionary<string, UsageAmount>> bySlice,
        int unreadableWindows)
    {
        _period = period;
        _bySlice = bySlice;
        UnreadableWindows = unreadableWindows;
    }

    /// <summary>Slices that could not be read, whose traffic is missing from every timeline.</summary>
    public int UnreadableWindows { get; }

    /// <summary>One application over the whole period; zero where it did nothing.</summary>
    public IReadOnlyList<UsagePoint> Of(string appId)
    {
        ArgumentNullException.ThrowIfNull(appId);
        return _period.Buckets
            .Select((bucket, index) => new UsagePoint(bucket, _bySlice[index].GetValueOrDefault(appId)))
            .ToList();
    }
}
