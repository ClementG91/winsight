using Windows.Networking.Connectivity;

namespace WinSight.NetUsage;

/// <summary>
/// The history behind Settings &gt; Network &gt; Data usage, read through the Windows Runtime.
/// </summary>
/// <remarks>
/// Windows records this by itself; nothing is captured, no driver or service is involved, and no
/// elevation is needed. Only totals are kept there: no address, no content. The connection's name,
/// which for Wi-Fi is the network's name, is never read.
/// </remarks>
internal sealed class WindowsNetworkUsageSource : INetworkUsageSource
{
    public IReadOnlyList<INetworkUsageConnection> Connections() =>
        NetworkInformation.GetConnectionProfiles()
            .Select(profile => (INetworkUsageConnection)new Connection(profile))
            .ToList();

    private sealed class Connection(ConnectionProfile profile) : INetworkUsageConnection
    {
        private static NetworkUsageStates Everything =>
            new() { Roaming = TriStates.DoNotCare, Shared = TriStates.DoNotCare };

        public async Task<IReadOnlyList<AttributedUsage>> ReadAppsAsync(
            UsageBucket window, CancellationToken cancellationToken)
        {
            var apps = await profile.GetAttributedNetworkUsageAsync(window.Start, window.End, Everything)
                .AsTask(cancellationToken).ConfigureAwait(false);
            return apps
                .Select(app => new AttributedUsage(app.AttributionId, app.BytesReceived, app.BytesSent))
                .ToList();
        }

        public async Task<IReadOnlyList<UsageAmount>> ReadHoursAsync(
            UsageBucket window, CancellationToken cancellationToken)
        {
            var hours = await profile.GetNetworkUsageAsync(window.Start, window.End, DataUsageGranularity.PerHour, Everything)
                .AsTask(cancellationToken).ConfigureAwait(false);
            return hours.Select(hour => new UsageAmount(hour.BytesReceived, hour.BytesSent)).ToList();
        }
    }
}
