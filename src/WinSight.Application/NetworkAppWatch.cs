using WinSight.Core;
using WinSight.NetMonitor;
using WinSight.NetUsage;

namespace WinSight.Application;

/// <summary>What one look at the history found that was not known.</summary>
/// <param name="Apps">The new applications, the ones most worth a look first.</param>
/// <param name="Learned">
/// How many were taken as known without being announced, because there was nothing to compare with.
/// Null when there was.
/// </param>
public sealed record NetworkAppNews(IReadOnlyList<NetworkApp> Apps, int? Learned);

/// <summary>
/// Announces an application the first time it uses the network.
/// </summary>
/// <remarks>
/// <b>Why the history and not the connection table.</b> A table read now and then misses a connection
/// that lasted a second. Windows adds every application to its history; measured with five new programs,
/// each appeared there within a minute, the smallest for 577 bytes.
///
/// <b>The first time.</b> The last sixty days are learned in silence and that is said once. After that
/// the look goes back to the last one, so what connected while WinSight was not running is announced too.
///
/// <b>It blocks nothing.</b> The outbound firewall does that.
/// </remarks>
public sealed class NetworkAppWatch : IDisposable
{
    internal static readonly TimeSpan Interval = TimeSpan.FromMinutes(1);

    /// <summary>Windows writes its history late, so each look overlaps the one before.</summary>
    private static readonly TimeSpan Overlap = TimeSpan.FromHours(1);

    /// <summary>How long the date of the last look may stay only in memory.</summary>
    private static readonly TimeSpan SaveEvery = TimeSpan.FromMinutes(15);

    private readonly string _path;
    private readonly Func<UsageBucket, CancellationToken, Task<AcquisitionSnapshot<AppUsage>>> _read;
    private readonly Func<IReadOnlyList<AppUsage>, CancellationToken, IReadOnlyList<NetworkApp>> _identify;
    private readonly Func<string, object?> _fileState;
    private readonly Action<NetworkAppNews> _announce;
    private readonly Dictionary<string, object?> _seen = new(StringComparer.OrdinalIgnoreCase);
    private readonly CancellationTokenSource _stop = new();

    private KnownNetworkApps? _known;
    private DateTimeOffset _savedAt;
    private Task? _worker;
    private volatile bool _incomplete;
    private volatile Exception? _failure;

    /// <param name="path">Where the known applications are kept.</param>
    /// <param name="read">The applications that used the network in a window.</param>
    /// <param name="identify">Says which application each one is. Slow: it checks signatures.</param>
    /// <param name="fileState">Changes when the file at a path is replaced. Null when there is none.</param>
    /// <param name="announce">
    /// Called on the watching thread, before anything is taken as known: when it throws, the same news
    /// comes again at the next look.
    /// </param>
    internal NetworkAppWatch(
        string path,
        Func<UsageBucket, CancellationToken, Task<AcquisitionSnapshot<AppUsage>>> read,
        Func<IReadOnlyList<AppUsage>, CancellationToken, IReadOnlyList<NetworkApp>> identify,
        Func<string, object?> fileState,
        Action<NetworkAppNews> announce)
    {
        _path = path;
        _read = read;
        _identify = identify;
        _fileState = fileState;
        _announce = announce;
    }

    public static NetworkAppWatch CreateDefault(Action<NetworkAppNews> announce)
    {
        ArgumentNullException.ThrowIfNull(announce);
        return new NetworkAppWatch(
            Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "WinSight",
                "known-network-apps.json"),
            NetworkUsageReader.CreateDefault().ReadAppsAsync,
            NetworkAppIdentifier.CreateDefault().Identify,
            FileState,
            announce);
    }

    // Set before the worker is asked to stop. Dispose waits two seconds at most, and a look that
    // outlives the wait (a slow disk, a busy runner) must not keep the badge saying "on".
    private volatile bool _stopped;

    internal bool IsWatching => !_stopped && _worker is { IsCompleted: false };

    /// <summary>The worker, for a test that has to wait for a look it released.</summary>
    internal Task? Worker => _worker;

    /// <summary>Starts looking, at once and then every minute, until disposed.</summary>
    public void Start() => _worker ??= Task.Run(WatchAsync);

    /// <summary>
    /// One source, the history. A look that failed shows as a failure, and one that missed a connection
    /// as a partial one.
    /// </summary>
    public static MonitorHealth Health(NetworkAppWatch? watch) => MonitorHealth.For(
        "Network apps",
        enabled: watch is not null,
        armed: watch is { IsWatching: true, _failure: null } ? 1 : 0,
        requested: 1,
        lostObservations: watch is { _incomplete: true });

    private async Task WatchAsync()
    {
        try
        {
            while (true)
            {
                try
                {
                    await LookAsync(DateTimeOffset.Now, _stop.Token).ConfigureAwait(false);
                    _failure = null;
                }
                catch (Exception ex) when (!_stop.IsCancellationRequested && !EtwFailure.IsCatastrophic(ex))
                {
                    // Shown in the protection badge, and tried again a minute later.
                    _failure = ex;
                }
                await Task.Delay(Interval, _stop.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested)
        {
            // Turned off, or the dashboard is closing.
        }
    }

    /// <summary>One look at the history up to <paramref name="now"/>.</summary>
    internal async Task LookAsync(DateTimeOffset now, CancellationToken cancellationToken)
    {
        _known ??= KnownNetworkApps.Load(_path);
        var firstTime = _known is null;
        var known = _known ?? KnownNetworkApps.Empty(now);

        var acquired = await _read(Window(firstTime ? null : known.CheckedAt, now), cancellationToken)
            .ConfigureAwait(false);
        _incomplete = !acquired.IsComplete;
        if (firstTime && !acquired.IsComplete)
        {
            // Learning from part of the history would announce the rest of it as new.
            return;
        }

        // Checking signatures is the slow part, and the same few programs come back every minute.
        var looked = acquired.Items
            .Where(app => app.Kind is UsageAppKind.Executable or UsageAppKind.Named)
            .Select(app => (App: app, State: app.Path is null ? null : _fileState(app.Path)))
            .Where(app => !_seen.TryGetValue(app.App.Id, out var state) || !Equals(state, app.State))
            .ToList();
        var identified = _identify(looked.Select(app => app.App).ToList(), cancellationToken);
        var news = identified
            .Where(app => !known.Contains(app))
            .DistinctBy(app => app.Key, StringComparer.OrdinalIgnoreCase)
            .OrderBy(app => app.Trust switch
            {
                NetworkAppTrust.Unsigned => 0,
                NetworkAppTrust.Unverified => 1,
                _ => 2,
            })
            .ToList();
        if (firstTime)
        {
            _announce(new NetworkAppNews([], news.Count));
        }
        else if (news.Count > 0)
        {
            _announce(new NetworkAppNews(news, null));
        }

        // Only now: an announcement that failed must come again.
        _known = known;
        var changed = identified.Aggregate(firstTime, (any, app) => known.Add(app) || any);
        looked.ForEach(app => _seen[app.App.Id] = app.State);
        if (acquired.IsComplete)
        {
            // Otherwise the next look goes back over this one: what it missed must not be lost.
            known.CheckedAt = now;
        }
        if ((changed || now - _savedAt >= SaveEvery || now < _savedAt) && known.Save(_path))
        {
            _savedAt = now;
        }
    }

    /// <summary>From a little before the last look, and never more than Windows keeps.</summary>
    private static UsageBucket Window(DateTimeOffset? last, DateTimeOffset now)
    {
        var oldest = UsagePeriod.Create(UsagePeriod.MaxDays, now, TimeZoneInfo.Local).From;
        // A clock set back would otherwise ask for a window that ends before it starts.
        var from = last is { } at ? (at < now ? at : now) - Overlap : oldest;
        return new UsageBucket(from > oldest ? from : oldest, now);
    }

    private static object? FileState(string path)
    {
        using var file = AutomaticFileAccess.TryAcquireReplaceableRead(path);
        return file is null ? null : (file.Identity, file.Length);
    }

    public void Dispose()
    {
        if (_stop.IsCancellationRequested)
        {
            return;
        }
        _stopped = true;
        _stop.Cancel();
        // The source stays undisposed when the worker outlives the wait: it still holds the token.
        if (_worker is null || _worker.Wait(TimeSpan.FromSeconds(2)))
        {
            _stop.Dispose();
        }
    }
}
