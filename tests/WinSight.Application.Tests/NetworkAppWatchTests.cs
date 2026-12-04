using WinSight.Core;
using WinSight.NetUsage;

using Xunit;

namespace WinSight.Application.Tests;

/// <summary>An application is announced once, the first time it uses the network.</summary>
public sealed class NetworkAppWatchTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 12, 3, 14, 0, 0, TimeSpan.Zero);
    private readonly string _folder = Directory.CreateTempSubdirectory("winsight-watch-").FullName;
    private readonly List<NetworkAppNews> _news = [];
    private readonly List<UsageBucket> _windows = [];
    private readonly List<string> _identified = [];
    private readonly List<string> _using = ["old"];
    private int _unreadable;
    private object? _fileState = 1;
    private Func<NetworkAppTrust> _trust = () => NetworkAppTrust.Signed;
    private Action _whenAnnounced = () => { };
    private Action _whenRead = () => { };

    private string File => Path.Combine(_folder, "known.json");

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    private NetworkAppWatch Watch() => new(
        File,
        (window, _) =>
        {
            _whenRead();
            _windows.Add(window);
            return Task.FromResult(new AcquisitionSnapshot<AppUsage>(
                _using.Select(id => new AppUsage(
                    id,
                    id.Length == 0 ? UsageAppKind.Unattributed : UsageAppKind.Executable,
                    $@"C:\{id}.exe",
                    default)).ToList(),
                _unreadable));
        },
        (apps, _) =>
        {
            _identified.AddRange(apps.Select(app => app.Id));
            return apps.Select(app => new NetworkApp(
                $"{_trust()}|{app.Id}", $"path|{app.Id}", app.Path!, _trust(), null)).ToList();
        },
        _ => _fileState,
        news =>
        {
            _whenAnnounced();
            _news.Add(news);
        });

    private static Task Look(NetworkAppWatch watch, int minutes = 0) =>
        watch.LookAsync(Now.AddMinutes(minutes), CancellationToken.None);

    [Fact]
    public async Task TheFirstLookLearnsSixtyDaysAndSaysItOnce()
    {
        using var watch = Watch();
        _using.Add(string.Empty);
        await Look(watch);
        await Look(watch, 1);

        var news = Assert.Single(_news);
        Assert.Equal(1, news.Learned);
        Assert.Empty(news.Apps);
        Assert.InRange((Now - _windows[0].Start).TotalDays, 58, 60);
        Assert.Equal(Now.AddHours(-1), _windows[1].Start);
        Assert.Equal(Now.AddMinutes(1), _windows[1].End);
    }

    [Fact]
    public async Task ANewApplicationIsAnnouncedOnce()
    {
        using var watch = Watch();
        await Look(watch);
        _using.Add("new");
        await Look(watch, 1);
        await Look(watch, 2);

        Assert.Equal(2, _news.Count);
        Assert.Null(_news[1].Learned);
        Assert.Equal(@"C:\new.exe", Assert.Single(_news[1].Apps).App);
    }

    [Fact]
    public async Task WhatConnectedWhileClosedIsAnnouncedAtTheNextLaunch()
    {
        using (var first = Watch())
        {
            await Look(first);
        }
        _using.Add("new");
        using var second = Watch();
        await Look(second, 60 * 24 * 3);

        Assert.Equal(Now.AddHours(-1), _windows[1].Start);
        Assert.Single(_news[1].Apps);
    }

    [Fact]
    public async Task AfterMonthsAwayTheLookStopsWhereWindowsStops()
    {
        using (var first = Watch())
        {
            await Look(first);
        }
        using var second = Watch();
        await Look(second, 60 * 24 * 200);

        Assert.InRange((_windows[1].End - _windows[1].Start).TotalDays, 58, 60);
    }

    [Fact]
    public async Task AClockSetBackStillLooks()
    {
        using var watch = Watch();
        await Look(watch);
        await Look(watch, -60 * 24 * 10);

        Assert.Equal(TimeSpan.FromHours(1), _windows[1].End - _windows[1].Start);
    }

    [Fact]
    public async Task AnAnnouncementThatFailedComesAgain()
    {
        using var watch = Watch();
        await Look(watch);
        _using.Add("new");
        _whenAnnounced = () => throw new IOException("journal");
        await Assert.ThrowsAsync<IOException>(() => Look(watch, 1));
        _whenAnnounced = () => { };
        await Look(watch, 2);

        Assert.Single(_news[^1].Apps);
    }

    [Fact]
    public async Task AFailedFirstAnnouncementLearnsNothing()
    {
        using var watch = Watch();
        _whenAnnounced = () => throw new IOException("journal");
        await Assert.ThrowsAsync<IOException>(() => Look(watch));
        _whenAnnounced = () => { };
        await Look(watch, 1);

        Assert.Equal(1, Assert.Single(_news).Learned);
    }

    [Fact]
    public async Task AnIncompleteHistoryIsNotLearnedFrom()
    {
        using var watch = Watch();
        _unreadable = 1;
        await Look(watch);
        Assert.Empty(_news);
        Assert.False(System.IO.File.Exists(File));

        _unreadable = 0;
        await Look(watch, 1);
        Assert.Equal(1, Assert.Single(_news).Learned);
    }

    [Fact]
    public async Task AfterThatAnIncompleteLookStillAnnouncesWhatItSaw()
    {
        using var watch = Watch();
        await Look(watch);
        _unreadable = 1;
        _using.Add("new");
        await Look(watch, 1);

        Assert.Single(_news[^1].Apps);
    }

    [Fact]
    public async Task WhatAnIncompleteLookMissedIsStillLookedFor()
    {
        using var watch = Watch();
        await Look(watch);
        _unreadable = 1;
        await Look(watch, 60 * 5);
        _unreadable = 0;
        await Look(watch, 60 * 10);

        Assert.Equal(Now.AddHours(-1), _windows[2].Start);
    }

    [Fact]
    public async Task AFileIsCheckedAgainOnlyWhenItChanges()
    {
        using var watch = Watch();
        await Look(watch);
        await Look(watch, 1);
        Assert.Equal(["old"], _identified);

        // Replaced in place by something unsigned: announced, although its path is known.
        _fileState = 2;
        _trust = () => NetworkAppTrust.Unsigned;
        await Look(watch, 2);

        Assert.Equal(["old", "old"], _identified);
        Assert.Equal(NetworkAppTrust.Unsigned, Assert.Single(_news[^1].Apps).Trust);
    }

    [Fact]
    public async Task UnsignedComesFirst()
    {
        using var watch = Watch();
        await Look(watch);
        var trusts = new Queue<NetworkAppTrust>(
        [
            NetworkAppTrust.Signed, NetworkAppTrust.Signed,
            NetworkAppTrust.Unverified, NetworkAppTrust.Unverified,
            NetworkAppTrust.Unsigned, NetworkAppTrust.Unsigned,
        ]);
        _using.AddRange(["a", "b", "c"]);
        _trust = trusts.Dequeue;
        await Look(watch, 1);

        Assert.Equal(
            [NetworkAppTrust.Unsigned, NetworkAppTrust.Unverified, NetworkAppTrust.Signed],
            _news[^1].Apps.Select(app => app.Trust));
    }

    [Fact]
    public async Task AFileThatCouldNotBeSavedIsTriedAgain()
    {
        Directory.CreateDirectory(File);
        using var watch = Watch();
        await Look(watch);
        Assert.True(Directory.Exists(File));
        Directory.Delete(File);
        await Look(watch, 1);

        Assert.True(System.IO.File.Exists(File));
    }

    [Fact]
    public async Task HealthSaysWhatTheWatchIsDoing()
    {
        Assert.Equal(ProtectionState.Off, NetworkAppWatch.Health(null).State);
        var announced = new SemaphoreSlim(0);
        _whenAnnounced = () => announced.Release();

        var watch = Watch();
        Assert.Equal(ProtectionState.Failed, NetworkAppWatch.Health(watch).State);
        watch.Start();
        watch.Start();
        Assert.True(await announced.WaitAsync(TimeSpan.FromSeconds(30)));
        Assert.Equal(ProtectionState.Active, NetworkAppWatch.Health(watch).State);

        watch.Dispose();
        watch.Dispose();
        Assert.Equal(ProtectionState.Failed, NetworkAppWatch.Health(watch).State);
        Assert.Single(_windows);
    }

    /// <summary>
    /// Found on a CI runner: the look outlived the two seconds Dispose waits, and the watch that had
    /// just been turned off still reported itself active.
    /// </summary>
    [Fact]
    public async Task AWatchTurnedOffDuringASlowLookIsNotActive()
    {
        var reading = new SemaphoreSlim(0);
        using var release = new ManualResetEventSlim();
        _whenRead = () =>
        {
            reading.Release();
            release.Wait(TimeSpan.FromSeconds(30));
        };
        var watch = Watch();
        watch.Start();
        Assert.True(await reading.WaitAsync(TimeSpan.FromSeconds(30)));

        watch.Dispose();

        Assert.Equal(ProtectionState.Failed, NetworkAppWatch.Health(watch).State);
        release.Set();
        await watch.Worker!.WaitAsync(TimeSpan.FromSeconds(30));
    }

    [Fact]
    public async Task ALookThatFailsShowsAndDoesNotEndTheWatch()
    {
        var read = new SemaphoreSlim(0);
        _whenRead = () =>
        {
            read.Release();
            throw new InvalidOperationException("history");
        };
        using var watch = Watch();
        watch.Start();
        Assert.True(await read.WaitAsync(TimeSpan.FromSeconds(30)));

        Assert.True(SpinWait.SpinUntil(
            () => NetworkAppWatch.Health(watch).State == ProtectionState.Failed, TimeSpan.FromSeconds(30)));
        Assert.True(watch.IsWatching);
    }

    [Fact]
    public async Task AnIncompleteLookIsAPartialProtection()
    {
        var read = new SemaphoreSlim(0);
        _whenRead = () => read.Release();
        _unreadable = 1;
        using var watch = Watch();
        watch.Start();
        Assert.True(await read.WaitAsync(TimeSpan.FromSeconds(30)));

        Assert.True(SpinWait.SpinUntil(
            () => NetworkAppWatch.Health(watch).State == ProtectionState.Partial, TimeSpan.FromSeconds(30)));
    }
}
