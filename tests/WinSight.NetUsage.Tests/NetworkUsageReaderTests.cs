using Xunit;

namespace WinSight.NetUsage.Tests;

/// <summary>
/// Traffic per application from the history Windows keeps. What could not be read is counted, never
/// shown as "no traffic".
/// </summary>
public sealed class NetworkUsageReaderTests
{
    private const string Chrome = @"\device\harddiskvolume3\program files\chrome\chrome.exe";
    private static readonly DateTimeOffset Now = new(2026, 12, 3, 14, 30, 0, TimeSpan.Zero);
    private static readonly UsagePeriod Week = UsagePeriod.Create(7, Now, TimeZoneInfo.Utc);

    private static readonly Dictionary<string, string> Volumes = new(StringComparer.OrdinalIgnoreCase)
    {
        [@"\Device\HarddiskVolume3"] = "C:",
    };

    private static NetworkUsageReader Reader(params INetworkUsageConnection[] connections) =>
        new(new FakeSource(connections), () => Volumes);

    private static Task<NetworkUsageHistory> Read(params INetworkUsageConnection[] connections) =>
        Reader(connections).ReadAsync(Week, CancellationToken.None);

    [Fact]
    public async Task AppsAreAddedUpOverEveryConnection()
    {
        var history = await Read(
            new FakeConnection((Now.AddHours(-1), Chrome, 100, 10)),
            new FakeConnection((Now.AddHours(-2), Chrome.ToUpperInvariant(), 50, 5)));

        var app = Assert.Single(history.Apps.Items);
        Assert.Equal(new UsageAmount(150, 15), app.Amount);
        Assert.True(history.Apps.IsComplete);
        Assert.Equal(2, history.ConnectionsWithTraffic);
    }

    [Fact]
    public async Task TheLargestComesFirst()
    {
        var history = await Read(new FakeConnection(
            (Now.AddHours(-1), "small_8wekyb3d8bbwe", 10, 0), (Now.AddHours(-1), "big_8wekyb3d8bbwe", 5, 20)));

        Assert.Equal(["big_8wekyb3d8bbwe", "small_8wekyb3d8bbwe"], history.Apps.Items.Select(app => app.Id));
    }

    [Theory]
    [InlineData(Chrome, UsageAppKind.Executable, @"C:\program files\chrome\chrome.exe")]
    [InlineData(@"\device\harddiskvolume9\tools\x.exe", UsageAppKind.Executable, null)]
    [InlineData(@"\device\mup\server\share\x.exe", UsageAppKind.Executable, null)]
    [InlineData("System", UsageAppKind.System, null)]
    [InlineData("", UsageAppKind.Unattributed, null)]
    [InlineData("Claude_pzs8sxrjxfjjc", UsageAppKind.Named, null)]
    public async Task EachIdentifierIsReadForWhatItIs(string id, UsageAppKind kind, string? path)
    {
        var app = Assert.Single((await Read(new FakeConnection((Now.AddHours(-1), id, 1, 1)))).Apps.Items);

        Assert.Equal((kind, path), (app.Kind, app.Path));
        Assert.Equal(id, app.Id);
    }

    [Fact]
    public async Task AnAppWithoutTrafficIsNotListed() =>
        Assert.Empty((await Read(new FakeConnection((Now.AddHours(-1), Chrome, 0, 0)))).Apps.Items);

    [Fact]
    public async Task TheHourAtMidnightBelongsToTheDayItStarts()
    {
        var history = await Read(new FakeConnection((Week.Buckets[3].Start, Chrome, 5, 1)));

        Assert.Equal(default, history.Timeline[2].Amount);
        Assert.Equal(new UsageAmount(5, 1), history.Timeline[3].Amount);
    }

    [Fact]
    public async Task HoursAreAddedUpIntoDays()
    {
        var history = await Read(
            new FakeConnection((Now.AddHours(-1), Chrome, 100, 1), (Now.AddHours(-3), Chrome, 10, 2)),
            new FakeConnection((Now.AddDays(-1), Chrome, 7, 3)));

        Assert.Equal(7, history.Timeline.Count);
        Assert.Equal(new UsageAmount(110, 3), history.Timeline[^1].Amount);
        Assert.Equal(new UsageAmount(7, 3), history.Timeline[^2].Amount);
        Assert.Equal(Week.Buckets, history.Timeline.Select(point => point.Bucket));
    }

    [Fact]
    public async Task AConnectionThatCannotBeReadIsCountedAndTheOthersStay()
    {
        var history = await Read(
            new FakeConnection((Now.AddHours(-1), Chrome, 100, 1)),
            new FakeConnection { AppsFailure = _ => new ArgumentException("refused") });

        Assert.Equal(1, history.Apps.UnreadableSources);
        Assert.Single(history.Apps.Items);
    }

    /// <summary>Its apps without its hours would make a total that does not match the list.</summary>
    [Fact]
    public async Task AConnectionReadByHalfIsLeftOutAndCounted()
    {
        var history = await Read(
            new FakeConnection((Now.AddHours(-1), Chrome, 100, 1)) { HoursFailure = new InvalidOperationException("no") });

        Assert.Empty(history.Apps.Items);
        Assert.Equal(1, history.Apps.UnreadableSources);
        Assert.All(history.Timeline, point => Assert.Equal(default, point.Amount));
    }

    [Fact]
    public async Task AConnectionListThatCannotBeReadIsNotAnEmptyHistory()
    {
        var reader = new NetworkUsageReader(new BrokenSource(), () => Volumes);

        var history = await reader.ReadAsync(Week, CancellationToken.None);

        Assert.Equal(1, history.Apps.UnreadableSources);
        Assert.Empty(history.Apps.Items);
        Assert.Equal(7, history.Timeline.Count);
    }

    [Fact]
    public async Task AppsAloneAreReadForAWindow()
    {
        var connection = new FakeConnection((Now.AddMinutes(-30), Chrome, 100, 10), (Now.AddHours(-2), "old_x", 9, 9))
        {
            HoursFailure = new InvalidOperationException("the hours are not needed"),
        };
        var broken = new FakeConnection { AppsFailure = _ => new InvalidOperationException("broken") };

        var apps = await Reader(connection, broken).ReadAppsAsync(new(Now.AddHours(-1), Now), CancellationToken.None);

        Assert.Equal(@"C:\program files\chrome\chrome.exe", Assert.Single(apps.Items).Path);
        Assert.Equal(1, apps.UnreadableSources);
    }

    [Fact]
    public async Task AppsAloneWithoutAConnectionListAreNotAnEmptyHistory()
    {
        var reader = new NetworkUsageReader(new BrokenSource(), () => Volumes);

        Assert.False((await reader.ReadAppsAsync(new(Now.AddHours(-1), Now), CancellationToken.None)).IsComplete);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => reader.ReadAppsAsync(new(Now.AddHours(-1), Now), new CancellationToken(true)));
    }

    [Fact]
    public async Task AReadThatNeverEndsIsGivenUp()
    {
        var reader = new NetworkUsageReader(
            new FakeSource(new StuckConnection()), () => Volumes, TimeSpan.FromMilliseconds(50));

        Assert.Equal(1, (await reader.ReadAsync(Week, CancellationToken.None)).Apps.UnreadableSources);
    }

    [Fact]
    public async Task CancellingIsNotAnUnreadableSource()
    {
        using var cancellation = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            Reader(new StuckConnection()).ReadAsync(Week, cancellation.Token));
    }

    [Fact]
    public async Task AnAppIsFollowedOverTime()
    {
        var reader = Reader(new FakeConnection(
            (Now.AddHours(-1), Chrome, 100, 1), (Now.AddDays(-2), Chrome, 7, 3), (Now.AddDays(-2), "System", 9, 9)));
        var history = await reader.ReadAsync(Week, CancellationToken.None);
        var progress = new CollectedProgress();

        var timelines = await reader.ReadAppTimelinesAsync(history, progress, CancellationToken.None);

        var chrome = timelines.Of(Chrome.ToUpperInvariant());
        Assert.Equal(7, chrome.Count);
        Assert.Equal(new UsageAmount(100, 1), chrome[^1].Amount);
        Assert.Equal(new UsageAmount(7, 3), chrome[^3].Amount);
        Assert.All(timelines.Of("never seen"), point => Assert.Equal(default, point.Amount));
        Assert.Equal(0, timelines.UnreadableWindows);
        Assert.Equal(100, progress.Highest);
    }

    [Fact]
    public async Task AnAppOnTwoConnectionsTheSameDayIsAddedUp()
    {
        var reader = Reader(
            new FakeConnection((Now.AddHours(-1), Chrome, 100, 1)), new FakeConnection((Now.AddHours(-2), Chrome, 10, 2)));
        var history = await reader.ReadAsync(Week, CancellationToken.None);

        var timelines = await reader.ReadAppTimelinesAsync(history, null, CancellationToken.None);

        Assert.Equal(new UsageAmount(110, 3), timelines.Of(Chrome)[^1].Amount);
    }

    [Fact]
    public async Task AnAppTimelineReadByHalfSaysSo()
    {
        var failing = Week.Buckets[2].Start;
        var reader = Reader(new FakeConnection((Now.AddHours(-1), Chrome, 100, 1))
        {
            AppsFailure = from => from == failing ? new InvalidOperationException("no") : null,
        });
        var history = await reader.ReadAsync(Week, CancellationToken.None);

        Assert.Equal(1, (await reader.ReadAppTimelinesAsync(history, null, CancellationToken.None)).UnreadableWindows);
    }

    /// <summary>Virtual adapters answer slowly and carry nothing; asking each of them per day is wasted.</summary>
    [Fact]
    public async Task AConnectionWithoutTrafficIsNotAskedForTimelines()
    {
        var idle = new FakeConnection();
        var reader = Reader(new FakeConnection((Now.AddHours(-1), Chrome, 100, 1)), idle);
        var history = await reader.ReadAsync(Week, CancellationToken.None);

        await reader.ReadAppTimelinesAsync(history, null, CancellationToken.None);

        Assert.Equal(1, idle.AppReads);
        Assert.Equal(1, history.ConnectionsWithTraffic);
    }

    /// <summary>
    /// A virtual switch that saw a few broadcast bytes is not a second path for the traffic. Its bytes
    /// still count, and it is still asked about, so the list and the chart keep agreeing.
    /// </summary>
    [Fact]
    public async Task AFewStrayBytesDoNotMakeASecondConnection()
    {
        var stray = new FakeConnection((Now.AddHours(-1), "System", 94, 0));
        var reader = Reader(new FakeConnection((Now.AddHours(-1), Chrome, 10_000, 0)), stray);

        var history = await reader.ReadAsync(Week, CancellationToken.None);
        await reader.ReadAppTimelinesAsync(history, null, CancellationToken.None);

        Assert.Equal(1, history.ConnectionsWithTraffic);
        Assert.Equal(2, history.Apps.Items.Count);
        Assert.Equal(1 + Week.Buckets.Count, stray.AppReads);
    }

    /// <summary>The real history of the machine running the tests: whatever it holds, it adds up.</summary>
    [Fact]
    public async Task WindowsAnswersAndItsTotalsAgree()
    {
        var period = UsagePeriod.Create(2, DateTimeOffset.Now, TimeZoneInfo.Local);

        var history = await NetworkUsageReader.CreateDefault().ReadAsync(period, CancellationToken.None);

        Assert.Equal(2, history.Timeline.Count);
        Assert.All(history.Apps.Items, app => Assert.True(app.Amount.Total > 0));
        if (history.Apps.Items.Count > 0)
        {
            // Read a moment apart on a machine that is downloading, so close rather than equal.
            var apps = history.Apps.Items.Sum(app => (double)app.Amount.Total);
            var days = history.Timeline.Sum(point => (double)point.Amount.Total);
            Assert.InRange(apps, days * 0.5, (days * 2) + 100_000_000);
        }
    }

    private sealed class CollectedProgress : IProgress<int>
    {
        private int _highest;

        public int Highest => _highest;

        public void Report(int value)
        {
            lock (this)
            {
                _highest = Math.Max(_highest, value);
            }
        }
    }

    private sealed class BrokenSource : INetworkUsageSource
    {
        public IReadOnlyList<INetworkUsageConnection> Connections() =>
            throw new InvalidOperationException("service stopped");
    }

    private sealed class StuckConnection : INetworkUsageConnection
    {
        public Task<IReadOnlyList<AttributedUsage>> ReadAppsAsync(
            UsageBucket window, CancellationToken cancellationToken) =>
            new TaskCompletionSource<IReadOnlyList<AttributedUsage>>().Task;

        public Task<IReadOnlyList<UsageAmount>> ReadHoursAsync(
            UsageBucket window, CancellationToken cancellationToken) =>
            new TaskCompletionSource<IReadOnlyList<UsageAmount>>().Task;
    }
}
