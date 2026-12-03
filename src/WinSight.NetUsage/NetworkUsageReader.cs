using System.Collections.Concurrent;

using WinSight.Core;

namespace WinSight.NetUsage;

/// <summary>
/// Adds up the usage history of every network connection, per application and over time.
/// </summary>
/// <remarks>
/// <b>A connection counts whole or not at all.</b> One whose applications could be read but not its
/// hours would make a list and a chart that disagree, so it is left out and counted as unreadable.
/// </remarks>
public sealed class NetworkUsageReader
{
    /// <summary>One question to Windows takes about a second on a busy machine.</summary>
    private static readonly TimeSpan DefaultReadTimeout = TimeSpan.FromSeconds(30);

    /// <summary>Windows answers several questions faster together, up to a point.</summary>
    private const int ParallelReads = 4;

    private const string DevicePrefix = @"\device\";
    private const string SystemId = "System";

    private readonly INetworkUsageSource _source;
    private readonly Func<IReadOnlyDictionary<string, string>> _volumes;
    private readonly TimeSpan _readTimeout;

    public NetworkUsageReader(
        INetworkUsageSource source,
        Func<IReadOnlyDictionary<string, string>> volumes,
        TimeSpan? readTimeout = null)
    {
        _source = source ?? throw new ArgumentNullException(nameof(source));
        _volumes = volumes ?? throw new ArgumentNullException(nameof(volumes));
        _readTimeout = readTimeout ?? DefaultReadTimeout;
    }

    public static NetworkUsageReader CreateDefault() => new(new WindowsNetworkUsageSource(), VolumeMap.Current);

    public async Task<NetworkUsageHistory> ReadAsync(UsagePeriod period, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(period);
        cancellationToken.ThrowIfCancellationRequested();

        IReadOnlyList<INetworkUsageConnection> connections;
        try
        {
            connections = _source.Connections();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return new NetworkUsageHistory(
                period, new AcquisitionSnapshot<AppUsage>([], unreadableSources: 1), Slice(period, []));
        }

        var reads = await Task.WhenAll(connections.Select(connection =>
            ReadConnectionAsync(connection, period, cancellationToken))).ConfigureAwait(false);
        var read = reads.OfType<ConnectionHistory>().ToList();
        var everything = read.Sum(history => history.Total);
        return new NetworkUsageHistory(
            period,
            new AcquisitionSnapshot<AppUsage>(
                Apps(read.SelectMany(history => history.Apps)), unreadableSources: reads.Length - read.Count),
            Slice(period, read.Select(history => history.Hours)))
        {
            Active = read
                .Where(history => history.Total > 0)
                .Select(history => history.Connection)
                .ToList(),
            ConnectionsWithTraffic = read.Count(history => history.Total > 0 && history.Total >= everything / 100),
        };
    }

    /// <summary>
    /// Only which applications used the network in a window, without the hours a chart needs. Every
    /// connection that answered counts here, since there is no chart to disagree with.
    /// </summary>
    public async Task<AcquisitionSnapshot<AppUsage>> ReadAppsAsync(
        UsageBucket window, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        IReadOnlyList<INetworkUsageConnection> connections;
        try
        {
            connections = _source.Connections();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return new AcquisitionSnapshot<AppUsage>([], unreadableSources: 1);
        }
        var reads = await Task.WhenAll(connections.Select(connection => TryAsync(
            () => connection.ReadAppsAsync(window, cancellationToken), cancellationToken))).ConfigureAwait(false);
        return new AcquisitionSnapshot<AppUsage>(
            Apps(reads.OfType<IReadOnlyList<AttributedUsage>>().SelectMany(apps => apps)),
            unreadableSources: reads.Count(read => read is null));
    }

    /// <summary>
    /// Every application over time. Windows has no such question, so each slice is asked separately:
    /// about a second for a week, several for a day by the hour.
    /// </summary>
    /// <param name="history">The report the timelines belong to.</param>
    /// <param name="progress">The share of slices read, from 0 to 100.</param>
    /// <param name="cancellationToken">Stops the remaining questions.</param>
    public async Task<AppTimelines> ReadAppTimelinesAsync(
        NetworkUsageHistory history, IProgress<int>? progress, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(history);
        var slices = history.Period.Buckets;
        var bySlice = slices
            .Select(_ => new ConcurrentDictionary<string, UsageAmount>(StringComparer.OrdinalIgnoreCase))
            .ToList();
        var unreadable = 0;
        var done = 0;
        var total = slices.Count * history.Active.Count;

        await Parallel.ForEachAsync(
            history.Active.SelectMany(connection => slices.Select((slice, index) => (connection, slice, index))),
            new ParallelOptions { MaxDegreeOfParallelism = ParallelReads, CancellationToken = cancellationToken },
            async (window, token) =>
            {
                var apps = await TryAsync(
                    () => window.connection.ReadAppsAsync(window.slice, token), token)
                    .ConfigureAwait(false);
                if (apps is null)
                {
                    Interlocked.Increment(ref unreadable);
                }
                foreach (var app in apps ?? [])
                {
                    var amount = new UsageAmount(app.Received, app.Sent);
                    bySlice[window.index].AddOrUpdate(app.AttributionId, amount, (_, known) => known + amount);
                }
                progress?.Report(Interlocked.Increment(ref done) * 100 / total);
            }).ConfigureAwait(false);

        return new AppTimelines(history.Period, bySlice, unreadable);
    }

    private async Task<ConnectionHistory?> ReadConnectionAsync(
        INetworkUsageConnection connection, UsagePeriod period, CancellationToken cancellationToken)
    {
        var whole = new UsageBucket(period.From, period.To);
        var apps = TryAsync(() => connection.ReadAppsAsync(whole, cancellationToken), cancellationToken);
        var hours = TryAsync(() => connection.ReadHoursAsync(whole, cancellationToken), cancellationToken);
        await Task.WhenAll(apps, hours).ConfigureAwait(false);
        return await apps.ConfigureAwait(false) is { } knownApps && await hours.ConfigureAwait(false) is { } knownHours
            ? new ConnectionHistory(connection, knownApps, knownHours)
            : null;
    }

    /// <summary>
    /// The answer, or null when Windows refused or did not answer in time. Only the caller's own
    /// cancellation leaves as one.
    /// </summary>
    private async Task<T?> TryAsync<T>(Func<Task<T>> read, CancellationToken cancellationToken)
        where T : class
    {
        try
        {
            return await read().WaitAsync(_readTimeout, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested && ex is not OutOfMemoryException)
        {
            return null;
        }
    }

    private List<AppUsage> Apps(IEnumerable<AttributedUsage> usages)
    {
        var volumes = _volumes();
        return usages
            .GroupBy(usage => usage.AttributionId, StringComparer.OrdinalIgnoreCase)
            .Select(app => new AppUsage(
                app.Key,
                KindOf(app.Key),
                VolumeMap.ToDrivePath(app.Key, volumes),
                app.Aggregate(default(UsageAmount), (sum, usage) => sum + new UsageAmount(usage.Received, usage.Sent))))
            .Where(app => app.Amount.Total > 0)
            .OrderByDescending(app => app.Amount.Total)
            .ThenBy(app => app.Id, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static UsageAppKind KindOf(string id) =>
        id.Length == 0 ? UsageAppKind.Unattributed
        : id.StartsWith(DevicePrefix, StringComparison.OrdinalIgnoreCase) ? UsageAppKind.Executable
        : id.Equals(SystemId, StringComparison.OrdinalIgnoreCase) ? UsageAppKind.System
        : UsageAppKind.Named;

    /// <summary>The hours of every connection added into the period's slices.</summary>
    private static List<UsagePoint> Slice(
        UsagePeriod period, IEnumerable<IReadOnlyList<UsageAmount>> connections)
    {
        var amounts = new UsageAmount[period.Buckets.Count];
        foreach (var hours in connections)
        {
            var slice = 0;
            for (var hour = 0; hour < hours.Count; hour++)
            {
                var start = period.From.AddHours(hour);
                while (slice + 1 < amounts.Length && start >= period.Buckets[slice].End)
                {
                    slice++;
                }
                amounts[slice] += hours[hour];
            }
        }
        return period.Buckets.Select((bucket, index) => new UsagePoint(bucket, amounts[index])).ToList();
    }

    private sealed record ConnectionHistory(
        INetworkUsageConnection Connection,
        IReadOnlyList<AttributedUsage> Apps,
        IReadOnlyList<UsageAmount> Hours)
    {
        public double Total { get; } = Apps.Sum(app => (double)app.Received + app.Sent);
    }
}
