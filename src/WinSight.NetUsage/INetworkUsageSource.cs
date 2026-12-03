namespace WinSight.NetUsage;

/// <summary>What one application moved over one connection, as Windows identifies it.</summary>
public sealed record AttributedUsage(string AttributionId, ulong Received, ulong Sent);

/// <summary>The usage history of one network connection.</summary>
public interface INetworkUsageConnection
{
    Task<IReadOnlyList<AttributedUsage>> ReadAppsAsync(
        UsageBucket window, CancellationToken cancellationToken);

    /// <summary>The connection's total for each hour counted from the start of <paramref name="window"/>.</summary>
    Task<IReadOnlyList<UsageAmount>> ReadHoursAsync(
        UsageBucket window, CancellationToken cancellationToken);
}

/// <summary>The network connections this machine keeps a usage history for.</summary>
public interface INetworkUsageSource
{
    IReadOnlyList<INetworkUsageConnection> Connections();
}
