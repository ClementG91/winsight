using WinSight.Core;
using WinSight.NetUsage;
using WinSight.Reporting;

namespace WinSight.Application;

/// <summary>
/// One reading of the network usage history: the reports every surface shows, and the history they
/// came from, which the dashboard needs to follow one application over time.
/// </summary>
public sealed record NetworkUsageScan(NetworkUsageHistory History, IReadOnlyList<ToolReport> Reports)
{
    /// <summary>The application a report line is about, or null for a line that is a day or an hour.</summary>
    public AppUsage? AppOf(ReportItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        return item.Fields.GetValueOrDefault("app") is { } key
            ? History.Apps.Items.FirstOrDefault(app => NetworkUsageReports.AppKey(app) == key)
            : null;
    }
}

public static partial class Adapters
{
    /// <summary>The days <c>winsight usage</c> covers when none are asked for.</summary>
    public const int DefaultUsageDays = 7;

    /// <summary>
    /// What each application received and sent over the last days, from the history Windows keeps.
    /// </summary>
    /// <remarks>
    /// Not one of the snapshot commands: it takes a period, and it makes two reports. No network lookup
    /// is made and nothing is written.
    /// </remarks>
    /// <param name="days">Today and the days before it, up to <see cref="UsagePeriod.MaxDays"/>.</param>
    /// <param name="cancellationToken">Stops the reading.</param>
    public static NetworkUsageScan NetworkUsage(
        int days = DefaultUsageDays, CancellationToken cancellationToken = default)
    {
        var period = UsagePeriod.Create(days, DateTimeOffset.Now, TimeZoneInfo.Local);
        // Every caller runs scans off the UI thread, and the reader never resumes on a captured
        // context, so waiting here cannot deadlock.
        var history = Task.Run(
                () => NetworkUsageReader.CreateDefault().ReadAsync(period, cancellationToken), cancellationToken)
            .GetAwaiter().GetResult();
        return new NetworkUsageScan(
            history,
            NetworkUsageReports.Build(
                history,
                // Not the shared cache: it hashes each file twice more to keep the verdict, and the
                // programs that use the network most are often hundreds of megabytes. Measured over
                // 59 of them: 6.5 s this way, 19 s through the cache.
                new NativeSignatureVerifier(),
                new PackageNameResolver(new InstalledPackageNameSource()),
                cancellationToken));
    }
}
